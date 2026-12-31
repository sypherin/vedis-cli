// The checks every message goes through, in both directions: one place for `proxy` (stdio) and `serve`
// (SSE), which only supply how a message is sent on. Whatever cannot be checked is not passed on.
import type { ChildProcess } from 'node:child_process';
import { finished } from 'node:stream/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import chalk from 'chalk';
import type { AuditEntry, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, Threat, VedisConfig, AuditThreat, ScanResult } from '../types.js';
import { Scanner } from '../middleware/scanner.js';
import { isDescribing, markByRules, markTexts, putTogether, takeApart, unmarked, type Finding } from '../middleware/descriptions.js';
import { DescriptionReader } from '../middleware/description-reader.js';
import { PolicyEngine } from '../middleware/policy.js';
import { OutputFilter } from '../middleware/filter.js';
import { BrainClient } from '../middleware/brain.js';
import type { Forwarder } from './forwarder.js';
import { buildCallEvent, type EventSeed } from './ingest-record.js';
import { isObject, oneLine, mapText, allTexts } from './message.js';

type Id = string | number;

interface Pending {
  method: string;
  tool?: string;
  startTime: number;
  sent: boolean; // false while it is still being checked: nothing can answer it yet, and a cancel drops it
  seed?: EventSeed; // request-side decision, held until the answer arrives so one call == one record
}

/** One client and its tool server. */
export interface Link {
  id: string; // session id on the ingest records
  eventTag: string; // start of its event ids
  eventSeq: number;
  pending: Map<Id, Pending>;
  cancelled: Map<Id, Pending>; // cancelled after they were sent: a late answer to one of these is dropped
  turn: Promise<void>; // done when the client's last message has gone on or was refused
  given: Promise<void>; // done when every answer the tool server gave has gone on or was refused
  ended: boolean; // the tool server is gone, and only its last answers are still on their way
  asks: (JsonRpcRequest | null)[]; // the tool server's own requests: the first is being checked, the rest wait; null = withdrawn
  /** Done when the last of `asks` has had its check. */
  asking: Promise<void>;
  /** What Vedis holds of this session while it is checked. */
  held: { count: number; bytes: number };
  toClient(msg: JsonRpcMessage): void;
  toServer(msg: JsonRpcMessage): void;
}

/** A link with nothing on it yet. */
export const newLink = (sessionId: string): Omit<Link, 'toClient' | 'toServer'> => ({
  id: sessionId, eventTag: sessionId.replace(/^sess_/, '').slice(0, 8), eventSeq: 0, pending: new Map(), cancelled: new Map(),
  turn: Promise.resolve(), given: Promise.resolve(), ended: false, asks: [], asking: Promise.resolve(), held: { count: 0, bytes: 0 },
});

/** The limits of what waits: messages and open requests of one session, bytes of one session, bytes of all sessions. */
export const MAX_HELD = 1000;
export const MAX_HELD_BYTES = 32 * 1024 * 1024;
export const MAX_HELD_BYTES_ALL = 2 * MAX_HELD_BYTES;
/** A longer id would be kept, and sent back, for every open request. */
const MAX_ID = 256;

const isId = (v: unknown): v is Id => (typeof v === 'string' && v.length <= MAX_ID) || typeof v === 'number';
const isAnswer = (m: JsonRpcRequest | JsonRpcResponse): m is JsonRpcResponse => !('method' in m);
export const errorFor = (id: Id, code: number, message: string): JsonRpcResponse => ({ jsonrpc: '2.0', id, error: { code, message } });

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

/** How many requests of the tool server's own may wait for the AI check, next to the one being checked. */
const MAX_WAITING = 20;
/** How many messages of a refused batch still get their own error. */
const MAX_BATCH = 100;

/** A name for the audit log. The other side chooses it, so it can hold a sentence or a key: then only that is said. */
const names = new OutputFilter({ enabled: true });
const plainName = (name: string): string =>
  (/^[\w.:/@-]*$/.test(name) && names.filterText(name).filtered.length === 0 ? name : '(not a plain name)');
/** What the audit log keeps of the rules that matched. */
const forAudit = (threats: Threat[]): AuditThreat[] => threats.map(({ type, location, length }) => ({ type, location, length }));

const AI_RULE: Threat = { type: 'ai_check', pattern: '', severity: 'high', match: '', location: '', length: 0 };
const CUT = '[REDACTED]';
/** The AI service reads JSON, so it may quote a span the way JSON writes it. */
const unquote = (span: string): string => { try { return String(JSON.parse(`"${span}"`)); } catch { return span; } };

/** Cut the spans out of every text in `value`; overlapping spans go as one. `made` = how many were found. */
export function cutSpans(value: unknown, spans: string[]): { value: unknown; made: number } {
  const found = new Set<string>();
  const cut = (text: string): string => {
    const hits: [number, number][] = [];
    for (const s of spans) {
      const as = text.includes(s) ? s : unquote(s);
      for (let i = text.indexOf(as); as && i >= 0; i = text.indexOf(as, i + 1)) { hits.push([i, i + as.length]); found.add(s); }
    }
    let out = '', end = 0;
    for (const [from, to] of hits.sort((a, b) => a[0] - b[0])) {
      if (from >= end) out += text.slice(end, from) + CUT;
      end = Math.max(end, to);
    }
    return out + text.slice(end);
  };
  return { value: mapText(value, cut), made: found.size };
}

/** Is any of the spans still somewhere in `value`, in a field name or a number for one? */
const stillThere = (value: unknown, spans: string[]): boolean => {
  const texts = allTexts(value).flatMap((text) => text.split(CUT));
  return spans.some((s) => [s, unquote(s)].some((as) => as && texts.some((text) => text.includes(as))));
};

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
  private describedScanner: Scanner;
  /** How many tools, prompts and resources had an instruction in what is said about them. */
  described = 0;
  private reader: DescriptionReader;
  private saidNoAi = false;
  private policy: PolicyEngine;
  private filter: OutputFilter;
  private brain: BrainClient;
  private audit: (entry: AuditEntry) => void;
  private heldBytes = 0; // of all sessions together

  constructor(
    private config: VedisConfig,
    writeAudit: (entry: AuditEntry) => void,
    private forwarder: Forwarder | null,
  ) {
    this.audit = (entry) => writeAudit({ ...entry, method: plainName(entry.method), ...(entry.tool !== undefined && { tool: plainName(entry.tool) }) });
    this.scanner = new Scanner(config.scanner);
    this.describedScanner = new Scanner(config.scanner, true);
    this.policy = new PolicyEngine(config.policy);
    this.filter = new OutputFilter(config.filter);
    this.brain = new BrainClient(config.brain);
    this.reader = new DescriptionReader(this.brain, config.brain?.listTimeoutMs);
    if (this.brain.isWanted && !this.brain.isEnabled) {
      console.error(chalk.red('[vedis] WARNING: the AI check is on but has no address or token, so it checks NOTHING. Tool calls still go through the word rules. In tool results private data and secrets are cut, and words that look like an attack only get a warning.'));
    }
  }

  /** Takes a message in, unless too much is waiting already. One message alone always has room, whatever its size. */
  private hold(link: Link, bytes: number): boolean {
    const { held } = link;
    if (held.count >= MAX_HELD || (held.count > 0 && held.bytes + bytes > MAX_HELD_BYTES)
      || (this.heldBytes > 0 && this.heldBytes + bytes > MAX_HELD_BYTES_ALL)) return false;
    held.count++;
    held.bytes += bytes;
    this.heldBytes += bytes;
    return true;
  }

  private release(link: Link, bytes: number): void {
    link.held.count--;
    link.held.bytes -= bytes;
    this.heldBytes -= bytes;
  }

  /** Client → tool server. `bytes` = how long the message was. */
  async fromClient(link: Link, msg: unknown, bytes: number): Promise<void> {
    // Messages are checked side by side, but go on in the order they came.
    const before = link.turn;
    let done = () => {};
    link.turn = new Promise((resolve) => { done = resolve; });
    let m: JsonRpcRequest | JsonRpcResponse | null = null;
    let open: Pending | undefined;
    let held = false;
    try {
      if (Array.isArray(msg)) { // MCP has no batches since 2025-06-18, and one would carry calls past the checks
        this.drop('request', 'a batch, send the messages one by one');
        for (const item of msg.slice(0, MAX_BATCH)) {
          if (isObject(item) && isId(item['id']) && 'method' in item) link.toClient(errorFor(item['id'], -32600, 'Vedis: batches are not supported, send the messages one by one'));
        }
        return;
      }
      m = read(msg);
      if (!m) {
        const id = isObject(msg) && 'method' in msg ? msg['id'] : undefined;
        if (typeof id === 'string' && !isId(id)) link.toClient(errorFor(id, -32600, `Vedis: an id can be ${MAX_ID} characters at most`));
        return this.drop('request', 'not a JSON-RPC message');
      }
      if (!isAnswer(m)) {
        if (m.id !== undefined && (link.pending.has(m.id) || link.cancelled.has(m.id))) {
          this.drop('request', 'its id is still in use', m);
          return link.toClient(errorFor(m.id, -32600, 'Vedis: this id is still in use'));
        }
        if (this.withdraw(link, m)) return;
      }
      held = this.hold(link, bytes);
      const asks = !isAnswer(m) && m.id !== undefined;
      if (!held || (asks && link.pending.size >= MAX_HELD)) {
        this.drop('request', 'too much is waiting already', m);
        if (asks) link.toClient(errorFor(m.id!, -32000, 'Vedis: too much is waiting already, try again later'));
        return;
      }
      if (!isAnswer(m)) {
        if (m.method === 'tools/call') {
          if (!await this.checkCall(link, m, before)) return;
        } else if (m.id !== undefined) {
          open = { method: m.method, startTime: Date.now(), sent: false };
          link.pending.set(m.id, open);
        }
      }
      await before;
      if (open) {
        if (link.pending.get((m as { id: Id }).id) !== open) return; // cancelled in the meantime
        open.sent = true;
      }
      link.toServer(m);
    } catch { // nested too deep to read, for one
      this.drop('request', 'it could not be checked', m);
      if (m && !isAnswer(m) && m.id !== undefined) {
        link.pending.delete(m.id);
        link.toClient(errorFor(m.id, -32603, 'Vedis could not check this message'));
      }
    } finally {
      if (held) this.release(link, bytes);
      void before.then(done);
    }
  }

  /**
   * A cancel. Nobody waits for that call any more, so it no longer counts as open. True for one that has not been
   * sent yet: the tool server hears of neither. One that was sent keeps its id for a while, for its late answer.
   */
  private withdraw(link: Link, m: JsonRpcRequest): boolean {
    if (m.method !== 'notifications/cancelled' || m.id !== undefined || !isObject(m.params)) return false;
    const id = m.params['requestId'] as Id;
    const open = link.pending.get(id);
    if (!open) return false;
    link.pending.delete(id);
    if (open.sent) {
      link.cancelled.set(id, { ...open, method: oneLine(open.method), tool: open.tool && oneLine(open.tool), seed: undefined });
      if (link.cancelled.size > MAX_HELD) link.cancelled.delete(link.cancelled.keys().next().value!);
    }
    const method = oneLine(open.method);
    const reason = `cancelled ${open.sent ? 'after' : 'before'} it was sent`;
    const latencyMs = Date.now() - open.startTime;
    console.error(chalk.yellow(`[vedis] ${reason[0].toUpperCase()}${reason.slice(1)}: ${open.tool ?? method}`));
    this.audit({
      timestamp: new Date().toISOString(), direction: 'request', method, tool: open.tool, blocked: false,
      threats: [], filtered: [], latencyMs, reason,
    });
    if (open.sent && open.tool !== undefined) { // its answer will be dropped, so this is the one ingest record of the call
      const { verdict = 'allow', policyHits, redacted, reason: found } = open.seed ?? {};
      this.emitCall(link, { tool: open.tool, verdict, reason: found ? `${found}; ${reason}` : reason, policyHits, latencyMs, redacted });
    }
    return !open.sent;
  }

  /** Tool server → client. `bytes` = how long the message was. */
  async fromServer(link: Link, msg: unknown, bytes: number): Promise<void> {
    let held = false;
    try {
      const m = read(msg);
      if (!m) return this.drop('response', Array.isArray(msg) ? 'a batch' : 'not a JSON-RPC message');
      if (isAnswer(m)) {
        const p = link.pending.get(m.id);
        const late = link.cancelled.get(m.id);
        if (late) {
          link.cancelled.delete(m.id);
          return this.drop('response', 'an answer to a cancelled call', late);
        }
        if (!p?.sent) return this.drop('response', 'an answer to no open request');
        link.pending.delete(m.id); // one request, one answer
        held = this.hold(link, bytes);
        if (!held) {
          this.drop('response', 'too much is waiting already', p);
          return link.toClient(errorFor(m.id, -32000, 'Vedis: too much is waiting already, this answer had no room'));
        }
        const before = link.given;
        const sent = this.passAnswer(link, m, p, before);
        link.given = before.then(() => sent);
        await sent;
      } else if (m.id === undefined) this.passNotice(link, m);
      else {
        held = this.hold(link, bytes);
        if (held) return await this.checkInTurn(link, m);
        this.drop('response', 'too much is waiting already', m);
        link.toServer(errorFor(m.id, -32000, 'Vedis: too much is waiting already, try again later'));
      }
    } catch {
      this.drop('response', 'it could not be checked');
    } finally {
      if (held) this.release(link, bytes);
    }
  }

  /** Checks one answer and passes it on. */
  private async passAnswer(link: Link, m: JsonRpcResponse, pending: Pending, before: Promise<void>): Promise<void> {
    try {
      if (pending.method === 'tools/call') await this.checkAnswer(link, m, pending);
      else if (isDescribing(pending.method) && isObject(m.result)) await this.checkList(link, m, m.result, pending);
      if (link.ended) await before; // until then an answer does not wait for a slower one
      link.toClient(m);
    } catch {
      this.drop('response', 'it could not be checked', pending);
      link.toClient(errorFor(m.id, -32603, 'Vedis could not check this answer'));
    }
  }

  /**
   * The tool server has ended: wait until the answers it already gave have had their check and gone out, in order.
   * Ends at the latest one AI time limit after its output is read, that of a list if there is one.
   */
  async lastAnswers(link: Link, child: ChildProcess): Promise<void> {
    link.ended = true;
    child.kill(); // it may only have stopped reading
    // Its last lines can still be on the way. A program it started can hold its output open for ever, so not for long.
    await Promise.race([finished(child.stdout!, { writable: false }).catch(() => {}), sleep(1000)]);
    child.stdout!.destroy();
    await link.given;
  }

  /** The link is over: every call that is still open gets an error. */
  giveUp(link: Link, why: string): void {
    for (const id of link.pending.keys()) link.toClient(errorFor(id, -32000, `Vedis: ${why}`));
    link.pending.clear();
    link.asks.length = 0;
  }

  /** The main interception point. True = the call may go to the tool server. */
  private async checkCall(link: Link, req: JsonRpcRequest, before: Promise<void>): Promise<boolean> {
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
      record({ blocked: true, threats: forAudit(scan.threats) });
      return refuse('scanner', `scanner: ${threatNames}`, -32002, `Vedis scanner: potential injection detected (${threatNames})`, scan.score);
    }
    const flagged = scan.threats.length > 0;
    if (flagged) console.error(chalk.yellow(`[vedis] WARNING on ${tool}: ${threatNames} (score: ${scan.score})`));

    // 3. AI check, in the modes that inspect calls
    const ai = await this.askAi('request', tool, params, flagged);
    if (!ai.block) await before;
    if (link.pending.get(id) !== pending) return false; // cancelled in the meantime
    if (ai.block) {
      record({ blocked: true });
      return refuse('brain', `brain: ${ai.block}`, -32003, `Vedis brain: ${ai.block}`, scan.score);
    }
    req.params = ai.payload as Record<string, unknown>;
    record({ threats: forAudit(scan.threats), ...(ai.aiCheck && { aiCheck: ai.aiCheck }) });

    // Allowed (possibly flagged) — the ingest record is completed on the response path, which owns the
    // verdict plus the response digest, or when the client cancels it. A request that gets no response never emits a record.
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

  /**
   * What the tool server says about its tools, prompts and resources: every list, because a clean first one can be
   * followed by another. A text with an instruction in it is replaced, in the actions `warn` and `log` only reported.
   * The word rules read all of it, then the AI check what they let through.
   */
  private async checkList(link: Link, resp: JsonRpcResponse, answer: Record<string, unknown>, { method, startTime }: Pending): Promise<void> {
    const action = this.config.scanner?.action ?? 'block';
    const list = takeApart(method, answer);
    markByRules(list, this.describedScanner);
    const texts = this.forAi(unmarked(list));
    const read = texts.length > 0 ? await this.reader.read(texts) : undefined;
    if (read) markTexts(list, read.bad, AI_RULE);
    const { result, found } = putTogether(list, action === 'block');
    resp.result = result;
    this.reportList(link, method, startTime, found);
    if (!read || read.unread === 0) return;

    const missed = `${read.unread} of ${texts.length} texts that the tool server says about itself (${method}) were read by the word rules only`;
    console.error(chalk.yellow(`[vedis] WARNING: the AI check ${read.why}. ${missed}.${read.goesOn ? ' It goes on reading.' : ''}`));
    this.auditContent(method, undefined, { filtered: [], aiCheck: `${read.why}; ${missed}` }, Date.now() - startTime);
    if (read.goesOn) void read.later.then((bad) => {
      if (bad.size === 0) return;
      const rest = takeApart(method, answer);
      markTexts(rest, bad, AI_RULE);
      this.reportList(link, method, startTime, putTogether(rest, false).found, true);
      const kind = method.split('/')[0]; // the next list has the note, so the client should ask for it
      if (action === 'block' && method !== 'initialize' && !link.ended) link.toClient({ jsonrpc: '2.0', method: `notifications/${kind}/list_changed` });
    });
  }

  /** Which descriptions the AI check reads: like tool results, so in mode 'flagged' only those with a mark. */
  private forAi(texts: string[]): string[] {
    if (this.brain.isWanted) return this.brain.mode === 'flagged' ? texts.filter((text) => this.describedScanner.scan(text).threats.length > 0) : texts;
    if (!this.saidNoAi) console.error(chalk.yellow('[vedis] The AI check is off: what a tool server says about its tools is read by the word rules only.'));
    this.saidNoAi = true;
    return [];
  }

  /** One line and one entry in both logs for each tool with an instruction in what is said about it. */
  private reportList(link: Link, method: string, startTime: number, found: Finding[], late = false): void {
    const action = this.config.scanner?.action ?? 'block';
    const removed = action === 'block' && !late;
    for (const { name, rules, leftOut } of found) {
      const tool = plainName(name);
      const types = rules.map((t) => t.type).join(', ');
      const did = late ? 'passed on, because it was found after the list had gone out' : !removed ? 'passed on' : leftOut ? 'left out, because the instruction is in its name' : 'replaced by a note';
      const reason = `instruction in a description, ${did}`;
      this.described++;
      if (action !== 'log') console.error(chalk[action === 'block' ? 'red' : 'yellow'](`[vedis] ${removed ? 'REMOVED' : late ? 'FOUND' : 'WARNING:'} an instruction in what the tool server says about ${tool} (${method}): ${types}. It was ${did}. ${this.described} so far.`));
      const latencyMs = Date.now() - startTime;
      this.audit({ timestamp: new Date().toISOString(), direction: 'response', method, tool, blocked: removed, threats: rules.map(({ type }) => ({ type, location: 'description', length: 0 })), filtered: [], latencyMs, reason });
      this.emitCall(link, { tool, verdict: removed ? 'deny' : 'flag', reason: `${reason}: ${types}`, policyHits: ['scanner:description'], latencyMs });
    }
  }

  /**
   * A notification (log, progress, list_changed): private data and secrets are cut and it goes on at once, in order.
   * The AI does not judge these. A tool server can send thousands, and they would take the place of its results.
   */
  private passNotice(link: Link, m: JsonRpcRequest): void {
    if (m.method === 'notifications/cancelled' && isObject(m.params)) { // of a request the client has not seen yet
      const { requestId } = m.params;
      const at = link.asks.findIndex((ask) => ask !== null && ask.id === requestId);
      if (at >= 0) { link.asks[at] = null; return; }
    }
    const startTime = Date.now();
    const label = oneLine(m.method);
    const { payload, filtered } = this.cutPrivate(label, { method: m.method, params: m.params }, true);
    // Bare progress counts and list_changed have no words in them and would only fill the audit.
    const bare = /^notifications\/(progress|(tools|resources|prompts)\/list_changed)$/.test(m.method)
      && Object.entries(m.params ?? {}).every(([k, v]) => typeof v === 'number' && /^(progressToken|progress|total)$/.test(k));
    if (!bare) this.auditContent(label, undefined, { filtered }, Date.now() - startTime);
    link.toClient(Object.assign(m, payload));
  }

  /** A request of the tool server's own (sampling, elicitation): one at a time, so its results always have room at the AI. */
  private async checkInTurn(link: Link, m: JsonRpcRequest): Promise<void> {
    if (this.brain.isEnabled && link.asks.length > MAX_WAITING) {
      this.drop('response', `${MAX_WAITING} of its requests are already waiting for a check`, m);
      return link.toServer(errorFor(m.id!, -32000, 'Vedis: too many requests are waiting for a check'));
    }
    link.asks.push(m);
    link.asking = link.asking.then(async () => {
      if (link.asks[0] === m) await this.checkRequest(link, m); // else it was withdrawn, or the session is over
      link.asks.shift();
    });
    await link.asking;
  }

  private async checkRequest(link: Link, m: JsonRpcRequest): Promise<void> {
    const startTime = Date.now();
    const label = oneLine(m.method);
    try {
      const c = await this.checkContent(label, { method: m.method, params: m.params }, true);
      this.auditContent(label, undefined, c, Date.now() - startTime);
      if (link.asks[0] !== m) return; // withdrawn in the meantime, or the session is over
      if (c.block) link.toServer(errorFor(m.id!, -32003, `Vedis brain blocked this request (${c.block})`));
      else link.toClient(Object.assign(m, c.payload));
    } catch {
      this.drop('response', 'it could not be checked', m);
      link.toServer(errorFor(m.id!, -32603, 'Vedis could not check this request'));
    }
  }

  /** The local filter: private data and secrets are cut out of something the tool server sent. */
  private cutPrivate(label: string, payload: unknown, everyText: boolean) {
    const { result, filtered } = everyText ? this.filter.filterEvery(payload, NAMES) : this.filter.filterResult(payload);
    if (filtered.length > 0) console.error(chalk.magenta(`[vedis] Filtered output for ${label}: ${filtered.join(', ')}`));
    return { payload: result, filtered };
  }

  /** The local filter, then the AI check. What the AI did not judge gets the word rules, and those only warn. */
  private async checkContent(label: string, received: unknown, everyText: boolean) {
    const { payload, filtered } = this.cutPrivate(label, received, everyText);
    let found: ScanResult | undefined;
    const look = () => (found ??= this.scanner.scan(allTexts(payload).join('\n')));
    // In mode 'flagged' an attack word sends it to the AI, just as something that was cut does.
    const touched = filtered.length > 0 || (this.brain.mode === 'flagged' && look().threats.length > 0);
    const ai = await this.askAi('response', label, payload, touched);
    const { threats, score } = ai.judged || ai.block ? { threats: [], score: 0 } : look();
    if (threats.length > 0) {
      const names = threats.map((t) => t.type).join(', ');
      console.error(chalk.yellow(`[vedis] WARNING: ${label} sent words that look like an attack: ${names} (score: ${score}). No AI check judged them, and they were passed on.`));
    }
    return { filtered, threats, ...ai };
  }

  /**
   * The AI check. It fails open: no answer keeps the locally checked payload, so a sleeping engine never
   * hard-breaks the agent. Every time that happens it is said, on screen and in the audit log (`aiCheck`),
   * so it is never mistaken for a pass.
   * Modes: 'all' = everything; 'flagged' = only what the local rules touched; 'external' = responses only.
   */
  private async askAi(direction: 'request' | 'response', label: string, payload: unknown, touched: boolean) {
    const out = { payload, block: '', redacted: false, aiCheck: '', judged: false };
    const { mode } = this.brain;
    if (!this.brain.isWanted || !(mode === 'all' || (mode === 'flagged' ? touched : direction === 'response'))) return out;
    const note = (why: string) => {
      out.aiCheck += (out.aiCheck && '; ') + why;
      console.error(chalk.yellow(`[vedis] WARNING: the AI check ${why} (${label}). ${direction === 'request' ? 'Only the word rules checked what it missed.' : 'In what it missed, private data and secrets are cut, but an attack only gets a warning.'}`));
    };
    const v = await this.brain.analyze({ direction, payload, context: { tool: label } }, note);
    out.judged = v !== null && !out.aiCheck;
    if (v?.verdict === 'block') {
      out.block = oneLine(v.threats.map((t) => t.type).join(', ') || 'threat detected', 200);
      console.error(chalk.red(`[vedis] BLOCKED by brain: ${label} — ${out.block}`));
    } else if (v?.verdict === 'redact') {
      const spans = [...new Set(v.redactions.filter((r) => r && typeof r === 'string'))];
      const { value, made } = cutSpans(payload, spans);
      if (stillThere(value, spans)) {
        out.block = 'text that has to be hidden is still in it, in a field name or a number';
        console.error(chalk.red(`[vedis] BLOCKED: ${label} — ${out.block}`));
        return out;
      }
      if (made > 0) {
        out.payload = value;
        out.redacted = true;
        console.error(chalk.magenta(`[vedis] Brain redacted ${made} span(s) in ${label} ${direction === 'request' ? 'args' : 'output'}`));
      }
      if (made < Math.max(spans.length, 1)) note('asked for a redaction that could not be made');
    }
    return out;
  }

  private auditContent(method: string, tool: string | undefined, c: { block?: string; filtered: string[]; threats?: Threat[]; aiCheck?: string }, latencyMs: number): void {
    this.audit({
      timestamp: new Date().toISOString(), direction: 'response', method, tool, blocked: Boolean(c.block),
      threats: forAudit(c.threats ?? []), filtered: c.filtered, latencyMs, ...(c.aiCheck && { aiCheck: c.aiCheck }),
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
