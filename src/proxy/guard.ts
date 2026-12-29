// The checks every message goes through, in both directions: one place for `proxy` (stdio) and `serve`
// (SSE), which only supply how a message is sent on. Whatever cannot be checked is not passed on.
import chalk from 'chalk';
import type { AuditEntry, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, VedisConfig } from '../types.js';
import { Scanner } from '../middleware/scanner.js';
import { PolicyEngine } from '../middleware/policy.js';
import { OutputFilter } from '../middleware/filter.js';
import { BrainClient } from '../middleware/brain.js';
import type { Forwarder } from './forwarder.js';
import { buildCallEvent, type EventSeed } from './ingest-record.js';
import { isObject, oneLine, mapText } from './message.js';

type Id = string | number;

interface Pending {
  method: string;
  tool?: string;
  startTime: number;
  sent: boolean; // false while the call is still being checked: nothing can answer it yet
  seed?: EventSeed; // request-side decision, held until the answer arrives so one call == one record
}

/** One client and its tool server. */
export interface Link {
  id: string; // session id on the ingest records
  eventTag: string; // start of its event ids
  eventSeq: number;
  pending: Map<Id, Pending>;
  toClient(msg: JsonRpcMessage): void;
  toServer(msg: JsonRpcMessage): void;
}

const isId = (v: unknown): v is Id => typeof v === 'string' || typeof v === 'number';
const isAnswer = (m: JsonRpcRequest | JsonRpcResponse): m is JsonRpcResponse => !('method' in m);
const errorFor = (id: Id, code: number, message: string): JsonRpcResponse => ({ jsonrpc: '2.0', id, error: { code, message } });

/**
 * An answer, or a request/notification, with only the fields that belong to it; null for anything else.
 * A result or error makes it an answer, whatever `method` it also carries.
 */
function read(msg: unknown): JsonRpcRequest | JsonRpcResponse | null {
  if (!isObject(msg)) return null;
  const { id, method, params, error } = msg;
  if (error != null || 'result' in msg) {
    if (!isId(id)) return null;
    if (error == null) return { jsonrpc: '2.0', id, result: msg['result'] };
    const e = isObject(error) ? error : { message: error };
    return { jsonrpc: '2.0', id, error: {
      code: (e['code'] ?? -32000) as number,
      message: typeof e['message'] === 'string' ? e['message'] : JSON.stringify(e['message'] ?? 'error'),
      ...('data' in e && { data: e['data'] }),
    } };
  }
  if (typeof method !== 'string' || ('id' in msg && !isId(id))) return null;
  return { jsonrpc: '2.0', ...(isId(id) && { id }), method, ...('params' in msg && { params: params as JsonRpcRequest['params'] }) };
}

/** Names of things, not text: changing them would break the protocol. */
const NAMES = new Set(['progressToken', 'requestId', 'taskId', 'uri']);

/** Cut the spans out of every text in `value`; overlapping spans go as one. `made` = how many were found. */
export function cutSpans(value: unknown, spans: string[]): { value: unknown; made: number } {
  const found = new Set<string>();
  const cut = (text: string): string => {
    const hits: [number, number][] = [];
    for (const s of spans) {
      let as = s; // the service reads JSON, so it may quote a span the way JSON writes it
      if (!text.includes(s)) try { as = String(JSON.parse(`"${s}"`)); } catch { continue; }
      for (let i = text.indexOf(as); as && i >= 0; i = text.indexOf(as, i + 1)) { hits.push([i, i + as.length]); found.add(s); }
    }
    let out = '', end = 0;
    for (const [from, to] of hits.sort((a, b) => a[0] - b[0])) {
      if (from >= end) out += text.slice(end, from) + '[REDACTED]';
      end = Math.max(end, to);
    }
    return out + text.slice(end);
  };
  return { value: mapText(value, cut), made: found.size };
}

/** Text of an MCP tool result, for the response_digest / response_bytes columns. */
function responseTextOf(result: unknown): string | null {
  if (result === null || result === undefined) return null;
  const content = (result as { content?: unknown }).content;
  if (Array.isArray(content)) {
    return content
      .filter((c) => typeof (c as { text?: unknown })?.text === 'string')
      .map((c) => String((c as { text?: unknown }).text))
      .join('\n');
  }
  try { return JSON.stringify(result); } catch { return null; }
}

/** Coarse injection tier for the record's injection_tier column. */
function tierForScore(score: number): 'low' | 'medium' | 'high' {
  if (score >= 0.7) return 'high';
  if (score >= 0.4) return 'medium';
  return 'low';
}

export class Guard {
  private scanner: Scanner;
  private policy: PolicyEngine;
  private filter: OutputFilter;
  private brain: BrainClient;

  constructor(
    private config: VedisConfig,
    private audit: (entry: AuditEntry) => void,
    private forwarder: Forwarder | null,
  ) {
    this.scanner = new Scanner(config.scanner);
    this.policy = new PolicyEngine(config.policy);
    this.filter = new OutputFilter(config.filter);
    this.brain = new BrainClient(config.brain);
    if (this.brain.isWanted && !this.brain.isEnabled) {
      console.error(chalk.red('[vedis] WARNING: the AI check is on but has no address or token, so it checks NOTHING. The word rules work alone.'));
    }
  }

  /** Client → tool server. */
  async fromClient(link: Link, msg: unknown): Promise<void> {
    let m: JsonRpcRequest | JsonRpcResponse | null = null;
    try {
      if (Array.isArray(msg)) { // MCP has no batches since 2025-06-18, and one would carry calls past the checks
        this.drop('request', 'a batch, send the messages one by one');
        for (const item of msg) {
          if (isObject(item) && isId(item['id']) && 'method' in item) link.toClient(errorFor(item['id'], -32600, 'Vedis: batches are not supported, send the messages one by one'));
        }
        return;
      }
      m = read(msg);
      if (!m) return this.drop('request', 'not a JSON-RPC message');
      if (!isAnswer(m)) {
        if (m.id !== undefined && link.pending.has(m.id)) {
          this.drop('request', 'its id is still in use', m);
          return link.toClient(errorFor(m.id, -32600, 'Vedis: this id is still in use'));
        }
        if (m.method === 'tools/call') {
          if (!await this.checkCall(link, m)) return;
        } else if (m.id !== undefined) {
          link.pending.set(m.id, { method: m.method, startTime: Date.now(), sent: true });
        }
      }
      link.toServer(m);
    } catch { // nested too deep to read, for one
      this.drop('request', 'it could not be checked', m);
      if (m && !isAnswer(m) && m.id !== undefined) {
        link.pending.delete(m.id);
        link.toClient(errorFor(m.id, -32603, 'Vedis could not check this message'));
      }
    }
  }

  /** Tool server → client. */
  async fromServer(link: Link, msg: unknown): Promise<void> {
    let m: JsonRpcRequest | JsonRpcResponse | null = null;
    let pending: Pending | undefined;
    try {
      m = read(msg);
      if (!m) return this.drop('response', Array.isArray(msg) ? 'a batch' : 'not a JSON-RPC message');
      if (isAnswer(m)) {
        const p = link.pending.get(m.id);
        if (!p?.sent) return this.drop('response', 'an answer to no open request');
        pending = p;
        link.pending.delete(m.id); // one request, one answer
        if (p.method === 'tools/call') await this.checkAnswer(link, m, p);
      } else if (!await this.checkServerMessage(link, m)) return;
      link.toClient(m);
    } catch {
      this.drop('response', 'it could not be checked', { method: pending?.method, tool: pending?.tool });
      if (m && pending) link.toClient(errorFor(m.id!, -32603, 'Vedis could not check this answer'));
      else if (m && !isAnswer(m) && m.id !== undefined) link.toServer(errorFor(m.id, -32603, 'Vedis could not check this request'));
    }
  }

  /** The main interception point. True = the call may go to the tool server. */
  private async checkCall(link: Link, req: JsonRpcRequest): Promise<boolean> {
    const startTime = Date.now();
    const { id, method, params } = req;
    const name = isObject(params) ? params['name'] : undefined;
    const tool = oneLine(typeof name === 'string' ? name : 'unknown');
    if (id === undefined) {
      this.drop('request', 'a tool call without an id', { method, tool });
      return false;
    }
    if (!params || typeof name !== 'string') {
      this.drop('request', 'a tool call without a tool name', { method, tool });
      link.toClient(errorFor(id, -32602, 'Vedis: a tool call needs params with the tool name as text'));
      return false;
    }
    const pending: Pending = { method, tool, startTime, sent: false };
    link.pending.set(id, pending);

    const args = (params['arguments'] ?? undefined) as Record<string, unknown> | undefined;
    const base = { timestamp: '', direction: 'request' as const, method, tool, blocked: false, threats: [], filtered: [], latencyMs: 0 };
    const record = (more: Partial<AuditEntry>) =>
      this.audit({ ...base, timestamp: new Date().toISOString(), latencyMs: Date.now() - startTime, ...more });
    const refuse = (by: string, reason: string, code: number, error: string, score?: number) => {
      link.pending.delete(id);
      this.emitCall(link, {
        tool, args, verdict: 'deny', reason, policyHits: [by], latencyMs: Date.now() - startTime,
        ...(score !== undefined && { injectionScore: score, injectionTier: tierForScore(score) }),
      });
      link.toClient(errorFor(id, code, error));
      return false;
    };

    // 1. Policy check
    const policyResult = this.policy.check(name, args);
    if (!policyResult.allowed) {
      const reason = oneLine(policyResult.reason, 300);
      console.error(chalk.red(`[vedis] BLOCKED by policy: ${tool} — ${reason}`));
      record({ blocked: true });
      return refuse('policy', reason, -32001, `Vedis policy: ${reason}`);
    }

    // 2. Input scanning
    const scan = this.scanner.scan(JSON.stringify(params));
    const threatNames = scan.threats.map((t) => t.type).join(', ');
    if (scan.blocked) {
      console.error(chalk.red(`[vedis] BLOCKED by scanner: ${tool} — threats: ${threatNames} (score: ${scan.score})`));
      record({ blocked: true, threats: scan.threats });
      return refuse('scanner', `scanner: ${threatNames}`, -32002, `Vedis scanner: potential injection detected (${threatNames})`, scan.score);
    }
    const flagged = scan.threats.length > 0;
    if (flagged) console.error(chalk.yellow(`[vedis] WARNING on ${tool}: ${threatNames} (score: ${scan.score})`));

    // 3. AI check, in the modes that inspect calls
    const ai = await this.askAi('request', tool, params, flagged);
    if (ai.block) {
      record({ blocked: true });
      return refuse('brain', `brain: ${ai.block}`, -32003, `Vedis brain: ${ai.block}`, scan.score);
    }
    req.params = ai.payload as Record<string, unknown>;
    record({ threats: scan.threats, ...(ai.aiCheck && { aiCheck: ai.aiCheck }) });

    // Allowed (possibly flagged) — the ingest record is completed on the response path, which owns the
    // verdict plus the response digest. A request that gets no response never emits a record.
    pending.seed = {
      tool, args,
      verdict: flagged ? 'flag' : 'allow',
      reason: flagged ? `scanner: ${threatNames}` : '',
      policyHits: flagged ? ['scanner:flag'] : null,
      injectionScore: scan.score,
      injectionTier: tierForScore(scan.score),
      latencyMs: Date.now() - startTime,
      redacted: ai.redacted,
    };
    pending.sent = true;
    return true;
  }

  /** The answer to a tool call, result or error: this is where untrusted EXTERNAL content arrives. */
  private async checkAnswer(link: Link, resp: JsonRpcResponse, pending: Pending): Promise<void> {
    const { tool = 'unknown', seed } = pending;
    const isError = resp.error !== undefined;
    const c = await this.checkContent(tool, isError ? resp.error : resp.result, isError);
    if (c.block) {
      delete resp.result;
      resp.error = { code: -32003, message: `Vedis brain blocked tool output (${c.block})` };
    } else if (isError) resp.error = c.payload as JsonRpcResponse['error'];
    else resp.result = c.payload;

    const latencyMs = Date.now() - pending.startTime;
    this.auditContent(pending.method, tool, c, latencyMs);

    // One ingest record per tool call, carrying the final verdict + response digest.
    this.emitCall(link, {
      tool,
      verdict: c.block ? 'deny' : (seed?.verdict ?? 'allow'),
      reason: c.block ? 'brain blocked tool output' : (seed?.reason ?? ''),
      policyHits: c.block ? ['brain:response'] : (seed?.policyHits ?? null),
      latencyMs,
      redacted: c.filtered.length > 0 || c.redacted || Boolean(seed?.redacted),
      responseText: c.block ? null : responseTextOf(c.payload),
    });
  }

  /** The server's own requests and notifications (sampling, logging, progress). True = pass it on. */
  private async checkServerMessage(link: Link, m: JsonRpcRequest): Promise<boolean> {
    // Bare progress counts and list_changed have no words to check.
    const bare = /^notifications\/(progress|(tools|resources|prompts)\/list_changed)$/.test(m.method)
      && Object.entries(m.params ?? {}).every(([k, v]) => typeof v === 'number' && /^(progressToken|progress|total)$/.test(k));
    if (bare) return true;
    const startTime = Date.now();
    const label = oneLine(m.method);
    const c = await this.checkContent(label, { method: m.method, params: m.params }, true);
    this.auditContent(label, undefined, c, Date.now() - startTime);
    if (c.block) {
      if (m.id !== undefined) link.toServer(errorFor(m.id, -32003, `Vedis brain blocked this request (${c.block})`));
      return false;
    }
    Object.assign(m, c.payload);
    return true;
  }

  /** Local filter (PII / secrets), then the AI check, on something the tool server sent. */
  private async checkContent(label: string, payload: unknown, everyText: boolean) {
    const local = everyText ? this.filter.filterEvery(payload, NAMES) : this.filter.filterResult(payload);
    const { filtered } = local;
    payload = local.result;
    if (filtered.length > 0) console.error(chalk.magenta(`[vedis] Filtered output for ${label}: ${filtered.join(', ')}`));
    return { filtered, ...await this.askAi('response', label, payload, filtered.length > 0) };
  }

  /**
   * The AI check. It fails open: no answer keeps the locally checked payload, so a sleeping engine never
   * hard-breaks the agent. Every time that happens it is said, on screen and in the audit log (`aiCheck`),
   * so it is never mistaken for a pass.
   * Modes: 'all' = everything; 'flagged' = only what the local rules touched; 'external' = responses only.
   */
  private async askAi(direction: 'request' | 'response', label: string, payload: unknown, touched: boolean) {
    const out = { payload, block: '', redacted: false, aiCheck: '' };
    const { mode } = this.brain;
    if (!this.brain.isWanted || !(mode === 'all' || (mode === 'flagged' ? touched : direction === 'response'))) return out;
    const note = (why: string) => {
      out.aiCheck += (out.aiCheck && '; ') + why;
      console.error(chalk.yellow(`[vedis] WARNING: the AI check ${why} (${label}). The word rules alone cover what it missed.`));
    };
    const v = await this.brain.analyze({ direction, payload, context: { tool: label } }, note);
    if (v?.verdict === 'block') {
      out.block = oneLine(v.threats.map((t) => t.type).join(', ') || 'threat detected', 200);
      console.error(chalk.red(`[vedis] BLOCKED by brain: ${label} — ${out.block}`));
    } else if (v?.verdict === 'redact') {
      const spans = [...new Set(v.redactions.filter((r) => r && typeof r === 'string'))];
      const { value, made } = cutSpans(payload, spans);
      if (made > 0) {
        out.payload = value;
        out.redacted = true;
        console.error(chalk.magenta(`[vedis] Brain redacted ${made} span(s) in ${label} ${direction === 'request' ? 'args' : 'output'}`));
      }
      if (made < Math.max(spans.length, 1)) note('asked for a redaction that could not be made');
    }
    return out;
  }

  private auditContent(method: string, tool: string | undefined, c: { block: string; filtered: string[]; aiCheck: string }, latencyMs: number): void {
    this.audit({
      timestamp: new Date().toISOString(), direction: 'response', method, tool, blocked: Boolean(c.block),
      threats: [], filtered: c.filtered, latencyMs, ...(c.aiCheck && { aiCheck: c.aiCheck }),
    });
  }

  /** A message that goes no further because of its shape. */
  private drop(direction: 'request' | 'response', reason: string, about?: object | null): void {
    const { method, tool } = (about ?? {}) as { method?: string; tool?: string };
    const what = oneLine(tool ?? method ?? 'unknown');
    console.error(chalk.red(`[vedis] DROPPED a message from the ${direction === 'request' ? 'client' : 'tool server'}: ${reason} (${what})`));
    this.audit({
      timestamp: new Date().toISOString(), direction, method: oneLine(method ?? 'unknown'), tool,
      blocked: true, threats: [], filtered: [], latencyMs: 0, reason,
    });
  }

  /**
   * Fold a tool call into exactly one ingest record and hand it to the forwarder.
   * Never throws, never awaited: telemetry must not add latency or break a call (§7).
   */
  private emitCall(link: Link, seed: EventSeed): void {
    if (!this.forwarder) return;
    try {
      this.forwarder.enqueue(buildCallEvent(`call_${link.eventTag}_${(link.eventSeq += 1)}`, link.id, {
        agent: this.config.agent,
        ...seed,
      }));
    } catch {
      /* fail open — a telemetry bug must never surface to the agent */
    }
  }
}
