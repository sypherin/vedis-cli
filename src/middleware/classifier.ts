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
    this.active = (config?.enabled ?? false) && this.url.length > 0;
  }

  /**
   * Ask the classifier about one text. Never throws and never rejects: a transport
   * failure becomes a failMode verdict, because the security layer going down must
   * not take the agent down with it.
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

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let body: string;
    try {
      const resp = await fetch(this.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ text }),
        signal: controller.signal,
      });
      if (!resp.ok) {
        return this.failure(direction, started, `classifier service returned HTTP ${resp.status}`);
      }
      body = await resp.text();
    } catch (err) {
      const aborted = controller.signal.aborted;
      const why = aborted
        ? `classifier timed out after ${this.timeoutMs}ms`
        : `classifier unreachable: ${err instanceof Error ? err.message : String(err)}`;
      return this.failure(direction, started, why);
    } finally {
      clearTimeout(timer);
    }

    const parsed = parseClassifierBody(body);
    if (!parsed) {
      return this.failure(direction, started, 'classifier returned a malformed score');
    }

    const latencyMs = Date.now() - started;
    if (parsed.score >= this.threshold) {
      const label = parsed.label ? ` [${parsed.label}]` : '';
      return {
        verdict: {
          outcome: 'hit',
          score: parsed.score,
          label: parsed.label,
          direction,
          latencyMs,
        },
        blocked: true,
        reason: `classifier score ${parsed.score}${label} >= ${this.threshold}`,
      };
    }

    return {
      verdict: { outcome: 'allow', score: parsed.score, label: parsed.label, direction, latencyMs },
      blocked: false,
      reason: '',
    };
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
 * Accept only `{"score": <number in 0..1>, "label"?: string}`. Everything else —
 * bad JSON, a string score, NaN, a score outside the range, a non-object body —
 * is a malformed response and goes down the failMode path.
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
  if ('label' in rec && typeof rec['label'] !== 'string') return null;
  return { score, label: rec['label'] as string | undefined };
}
