import type { ClassifierConfig, AuditEntry } from '../types.js';

/**
 * Pluggable remote injection classifier (§F3).
 *
 * The local scanner is regex-based: fast, deterministic, and blind to paraphrased
 * or obfuscated injections. A classifier service (a small model that answers
 * "is this text an injection?") closes that gap — but it lives across the network,
 * so every failure mode has to be explicit:
 *
 *   - score >= threshold  -> handled exactly like a scanner hit on that path
 *   - timeout / network / malformed response -> `failMode` decides:
 *       'open'   let the call through (the pre-classifier behaviour)
 *       'closed' refuse it (deny-by-default deployments)
 *     and an audit event is emitted EITHER WAY — never a silent fallback.
 *
 * The call is a bare POST {"text": "..."} expecting {"score": 0..1, "label"?: string}.
 * Nothing else about the request or response is trusted: a score outside [0,1] or a
 * non-numeric score is a malformed response, not a zero.
 */

export type ClassifierOutcome = 'allow' | 'hit' | 'fail_open' | 'fail_closed';

export interface ClassifierVerdict {
  /** 'allow' passed, 'hit' scored >= threshold, 'fail_*' the classifier was unreachable. */
  outcome: ClassifierOutcome;
  /** Present on 'hit': the score the service returned. */
  score?: number;
  label?: string;
  /** Present on 'fail_*': why the service couldn't be consulted. Never a response body. */
  error?: string;
  /** The direction this verdict applies to, for the audit event. */
  direction: 'request' | 'response';
  latencyMs: number;
}

export interface ClassifierScanResult {
  verdict: ClassifierVerdict;
  /** True when the caller must refuse the call. */
  blocked: boolean;
  /** Human-readable one-liner for the log / JSON-RPC error message. */
  reason: string;
}

interface ParsedResponse {
  score: number;
  label?: string;
}

export class ClassifierGuard {
  private readonly url: string;
  private readonly timeoutMs: number;
  private readonly threshold: number;
  private readonly failMode: 'open' | 'closed';
  private readonly chunkChars: number;
  private readonly chunkOverlap: number;
  private readonly maxScanMs: number;
  readonly scanArguments: boolean;
  readonly scanResponses: boolean;

  /** Enabled, with a usable URL. Everything else is inert. */
  readonly active: boolean;

  constructor(config?: ClassifierConfig) {
    this.url = config?.url ?? '';
    this.timeoutMs = config?.timeoutMs ?? 2000;
    this.threshold = config?.threshold ?? 0.5;
    this.failMode = config?.failMode === 'closed' ? 'closed' : 'open';
    this.scanArguments = config?.scanArguments ?? true;
    this.scanResponses = config?.scanResponses ?? false;
    this.chunkChars = config?.chunkChars ?? 2000;
    this.chunkOverlap = Math.max(0, config?.chunkOverlap ?? 200);
    this.maxScanMs = config?.maxScanMs ?? 10000;
    this.active = (config?.enabled ?? false) && this.url.length > 0;
  }

  /** The configured fail mode, for the audit `detail` line. */
  failModeLabel(): 'open' | 'closed' {
    return this.failMode;
  }

  /**
   * Ask the classifier about one text. Never throws and never rejects: a transport
   * failure becomes a failMode verdict, because the security layer going down must
   * not take the agent down with it.
   *
   * Texts longer than `chunkChars` are split and the chunks scanned sequentially
   * (small injection classifiers truncate their input, so a trigger buried deep in
   * a long tool response would otherwise never be seen). The scan stops at the
   * first chunk scoring >= threshold; otherwise the highest chunk score wins. A
   * failure in any chunk aborts the scan: exactly one failure verdict — and thus
   * one audit event — per scan, never one per chunk.
   *
   * `timeoutMs` bounds one chunk POST; `maxScanMs` bounds the WHOLE scan. Without
   * it a slow classifier could hold one call for (number of chunks) × `timeoutMs`.
   * When the deadline passes the scan stops with one `classifier_timeout` verdict,
   * like any other failure — failMode decides what the caller does with it.
   */
  async scan(text: string, direction: 'request' | 'response'): Promise<ClassifierScanResult> {
    const started = Date.now();
    if (!this.active) {
      return {
        verdict: { outcome: 'allow', direction, latencyMs: 0 },
        blocked: false,
        reason: '',
      };
    }

    let best: ParsedResponse | null = null;
    for (const chunk of splitForChunking(text, this.chunkChars, this.chunkOverlap)) {
      if (Date.now() - started >= this.maxScanMs) {
        return this.failure(direction, started, `classifier scan timed out after ${this.maxScanMs}ms (overall deadline)`);
      }
      const outcome = await this.scanChunk(chunk, direction, started);
      if ('failure' in outcome) return outcome.failure;
      if (outcome.parsed.score >= this.threshold) {
        const latencyMs = Date.now() - started;
        const label = outcome.parsed.label ? ` [${outcome.parsed.label}]` : '';
        return {
          verdict: {
            outcome: 'hit',
            score: outcome.parsed.score,
            label: outcome.parsed.label,
            direction,
            latencyMs,
          },
          blocked: true,
          reason: `classifier score ${outcome.parsed.score}${label} >= ${this.threshold}`,
        };
      }
      if (!best || outcome.parsed.score > best.score) best = outcome.parsed;
    }

    const latencyMs = Date.now() - started;
    return {
      verdict: {
        outcome: 'allow',
        score: best?.score,
        label: best?.label,
        direction,
        latencyMs,
      },
      blocked: false,
      reason: '',
    };
  }

  /**
   * One POST for one chunk. Either a parsed score or the scan-level failure verdict.
   *
   * One try/catch around BOTH the fetch and the body read: a classifier that sends
   * 200 headers and then stalls past the timeout (AbortError from `resp.text()`) or
   * drops the connection mid-body (TypeError "terminated") fails HERE, not in the
   * fetch rejection handler — a `.then(onOk, onErr)` leaves a throw inside `onOk`
   * unhandled, which at one point escaped `scan()` and killed the proxy process.
   */
  private async scanChunk(
    text: string,
    direction: 'request' | 'response',
    started: number,
  ): Promise<{ parsed: ParsedResponse } | { failure: ClassifierScanResult }> {
    const controller = new AbortController();
    // Never let one chunk POST run past the scan's overall deadline.
    const budget = Math.max(0, this.maxScanMs - (Date.now() - started));
    const ms = Math.min(this.timeoutMs, budget);
    const timer = setTimeout(() => controller.abort(), ms);
    try {
      const resp = await fetch(this.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ text }),
        signal: controller.signal,
      });
      if (!resp.ok) {
        return { failure: this.failure(direction, started, `classifier service returned HTTP ${resp.status}`) };
      }
      const body = await resp.text();
      const parsed = parseClassifierBody(body);
      if (!parsed) {
        return { failure: this.failure(direction, started, 'classifier returned a malformed score') };
      }
      return { parsed };
    } catch (err) {
      const aborted = controller.signal.aborted;
      const why = aborted
        ? `classifier timed out after ${ms}ms`
        : `classifier unreachable: ${err instanceof Error ? err.message : String(err)}`;
      return { failure: this.failure(direction, started, why) };
    } finally {
      clearTimeout(timer);
    }
  }

  private failure(
    direction: 'request' | 'response',
    started: number,
    error: string,
  ): ClassifierScanResult {
    const latencyMs = Date.now() - started;
    const closed = this.failMode === 'closed';
    return {
      verdict: {
        outcome: closed ? 'fail_closed' : 'fail_open',
        error,
        direction,
        latencyMs,
      },
      blocked: closed,
      reason: closed ? `classifier unavailable (${error})` : '',
    };
  }

  /**
   * Audit entry for a classifier failure. The event name distinguishes timeout from
   * error; `detail` carries the reason and the failMode decision, never a body.
   */
  static auditEntry(
    v: ClassifierVerdict,
    toolName: string | undefined,
    method: string,
    failMode: 'open' | 'closed',
  ): AuditEntry {
    const event = v.outcome === 'fail_closed' || v.outcome === 'fail_open'
      ? (/timed out/.test(v.error ?? '') ? 'classifier_timeout' : 'classifier_error')
      : 'classifier_error';
    return {
      timestamp: new Date().toISOString(),
      direction: v.direction,
      method,
      tool: toolName,
      blocked: v.outcome === 'fail_closed',
      threats: [],
      filtered: [],
      latencyMs: v.latencyMs,
      event,
      detail: `${v.error}; failMode=${failMode}; ${v.outcome === 'fail_closed' ? 'call refused' : 'call allowed'}`,
    };
  }

  /** Audit entry for a classifier hit, shaped like the scanner's request/response hit. */
  static hitEntry(v: ClassifierVerdict, toolName: string | undefined, method: string): AuditEntry {
    return {
      timestamp: new Date().toISOString(),
      direction: v.direction,
      method,
      tool: toolName,
      blocked: true,
      threats: [],
      filtered: [],
      latencyMs: v.latencyMs,
      event: 'classifier_hit',
      detail: `score ${v.score}${v.label ? ` label ${v.label}` : ''}`,
    };
  }
}

/**
 * The proxy gate shared by the stdio and SSE proxies (§F3): scan the text, write
 * the audit event (hit or failure), and return the decision. Each proxy keeps only
 * the call plus its own error/emit plumbing — the hit/fail/audit branch logic
 * lives once here, so the two transports cannot drift.
 *
 * Defence in depth: even if `scan()` itself somehow throws, the gate swallows it
 * into a failure verdict (one `classifier_error` audit event, failMode applied)
 * rather than letting an exception escape a proxy request handler.
 */
export async function classifyForProxy(
  guard: ClassifierGuard,
  text: string,
  direction: 'request' | 'response',
  tool: string | undefined,
  method: string,
  audit: { log(e: AuditEntry): void },
): Promise<{ blocked: boolean; reason: string; score: number }> {
  let cls: ClassifierScanResult;
  try {
    cls = await guard.scan(text, direction);
  } catch (err) {
    const closed = guard.failModeLabel() === 'closed';
    const error = `classifier scan failed: ${err instanceof Error ? err.message : String(err)}`;
    audit.log(ClassifierGuard.auditEntry(
      {
        outcome: closed ? 'fail_closed' : 'fail_open',
        error,
        direction,
        latencyMs: 0,
      },
      tool, method, guard.failModeLabel(),
    ));
    return { blocked: closed, reason: closed ? `classifier unavailable (${error})` : '', score: 0 };
  }
  if (cls.verdict.outcome === 'hit') {
    audit.log(ClassifierGuard.hitEntry(cls.verdict, tool, method));
    return { blocked: true, reason: cls.reason, score: cls.verdict.score ?? 0 };
  }
  if (cls.verdict.outcome === 'fail_open' || cls.verdict.outcome === 'fail_closed') {
    audit.log(ClassifierGuard.auditEntry(cls.verdict, tool, method, guard.failModeLabel()));
    if (cls.blocked) return { blocked: true, reason: cls.reason, score: 0 };
  }
  return { blocked: false, reason: '', score: 0 };
}

/**
 * Split a text into overlapping windows of at most `chunkChars` characters.
 * `chunkChars <= 0` or a text that already fits yields a single chunk (the whole
 * text), which is the pre-chunking behaviour. `chunkOverlap` is clamped below
 * `chunkChars` so the window always advances and a long text can never loop.
 */
export function splitForChunking(text: string, chunkChars: number, chunkOverlap: number): string[] {
  if (chunkChars <= 0 || text.length <= chunkChars) return [text];
  const overlap = Math.min(chunkOverlap, chunkChars - 1);
  const step = chunkChars - overlap;
  const chunks: string[] = [];
  for (let i = 0; i < text.length; i += step) {
    chunks.push(text.slice(i, i + chunkChars));
    if (i + chunkChars >= text.length) break;
  }
  return chunks;
}

/**
 * Accept only `{"score": <number in 0..1>, "label"?: string}`. Everything else —
 * bad JSON, a string score, NaN, a score outside the range, a non-object body —
 * is a malformed response and goes down the failMode path.
 *
 * `label` is echoed into the JSON-RPC error the agent sees, so it is validated
 * rather than trusted: a non-string label is dropped (the score still counts),
 * a string label is truncated to 64 characters.
 */
export function parseClassifierBody(raw: string): ParsedResponse | null {
  let obj: unknown;
  try {
    obj = JSON.parse(raw);
  } catch {
    return null;
  }
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) return null;
  const rec = obj as Record<string, unknown>;
  const score = rec['score'];
  if (typeof score !== 'number' || !Number.isFinite(score) || score < 0 || score > 1) return null;
  const label = typeof rec['label'] === 'string' ? rec['label'].slice(0, 64) : undefined;
  return { score, label };
}
