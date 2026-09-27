import { randomBytes } from 'node:crypto';
import type { CanaryConfig, AuditEntry } from '../types.js';

/**
 * Canary / honeytoken egress detection (§F2).
 *
 * A canary is a fake secret the operator plants where only an exfiltrator would
 * ever see it (a credentials file, an env var, a row in a table). If the value
 * shows up in the arguments of an outgoing tools/call — plain, percent-encoded,
 * or base64-encoded — something is leaking it outward.
 *
 * The canary VALUE never appears in audit events or logs; only the canary id.
 */

export interface CanaryHit {
  id: string;
  /** How the value was encoded in the argument: 'plain' | 'url' | 'base64' | 'hex'. */
  form: 'plain' | 'url' | 'base64' | 'hex';
  /** Dotted path of the string leaf inside the arguments object. */
  path: string;
}

export interface CanaryCheck {
  allowed: boolean;
  hits: CanaryHit[];
  /** Human-readable reason (ids only, never values) — empty when allowed. */
  reason: string;
}

interface Variant {
  form: CanaryHit['form'];
  needle: string;
}

/**
 * The base64 of a value only appears verbatim in a larger base64 blob when the
 * value starts at a byte offset divisible by 3; at other offsets the grouping
 * shifts and the encoded form differs. For each offset k in {0,1,2}, encode
 * k NUL bytes followed by the value, then drop the leading characters that
 * depend on the NUL padding and the trailing characters that depend on whatever
 * follows — what remains is fully determined by the value alone, so it matches
 * at ANY offset. (k = 0 yields the plain base64 of the value.)
 *
 * The dropped tail must cover exactly the characters a following byte can
 * influence. With `pad + value` encoded unpadded, the last character depends on
 * a following byte only when `(k + value.length) % 3` is 1 or 2 — that character
 * is shared with whatever comes next, so drop exactly one. When the remainder is
 * 0 the value ends on a group boundary and nothing needs dropping. The padding
 * `=` characters are not part of that count, so they are stripped before
 * slicing.
 */
function b64OffsetCores(value: string, urlAlphabet: boolean): string[] {
  const buf = Buffer.from(value, 'utf-8');
  const cores: string[] = [];
  for (let k = 0; k < 3; k++) {
    const enc = Buffer.concat([Buffer.alloc(k, 0), buf])
      .toString(urlAlphabet ? 'base64url' : 'base64')
      .replace(/=+$/, '');
    const head = Math.ceil((k * 4) / 3);
    const tail = (k + buf.length) % 3 === 0 ? 0 : 1;
    const core = enc.slice(head, enc.length - tail);
    if (core.length > 0) cores.push(core);
  }
  return cores;
}

function variants(value: string): Variant[] {
  const out: Variant[] = [{ form: 'plain', needle: value }];
  const encoded = encodeURIComponent(value);
  if (encoded !== value) out.push({ form: 'url', needle: encoded });
  for (const urlAlphabet of [false, true]) {
    for (const core of b64OffsetCores(value, urlAlphabet)) {
      out.push({ form: 'base64', needle: core });
    }
  }
  const hexLower = Buffer.from(value, 'utf-8').toString('hex');
  out.push({ form: 'hex', needle: hexLower });
  out.push({ form: 'hex', needle: hexLower.toUpperCase() });
  return out;
}

/** Collect every string leaf in a JSON-like value, with its dotted path. */
function stringLeaves(value: unknown, path: string, out: Array<{ path: string; text: string }>): void {
  if (typeof value === 'string') {
    out.push({ path, text: value });
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => stringLeaves(v, `${path}.${i}`, out));
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      stringLeaves(v, path ? `${path}.${k}` : k, out);
    }
  }
}

export class CanaryGuard {
  private readonly action: 'block' | 'warn';
  private readonly tokens: Array<{ id: string; variants: Variant[] }>;

  constructor(config?: CanaryConfig) {
    this.action = config?.action ?? 'block';
    const enabled = config?.enabled ?? false;
    const tokens = enabled ? (config?.tokens ?? []) : [];
    this.tokens = tokens
      .filter((t) => typeof t.value === 'string' && t.value.length > 0)
      .map((t) => ({ id: t.id, variants: variants(t.value) }));
  }

  /** True when no canaries are configured — callers may skip scanArguments entirely. */
  get inactive(): boolean {
    return this.tokens.length === 0;
  }

  get blockMode(): boolean {
    return this.action === 'block';
  }

  /** Deep-scan tool-call arguments for every canary value (plain / URL-encoded /
   * base64 at any offset / hex). A leaf containing whitespace is additionally
   * tested with all whitespace removed, for the base64/hex forms only — the
   * `base64` CLI wraps at 76 columns and `openssl base64` at 64. */
  scanArguments(args: unknown): CanaryHit[] {
    if (this.tokens.length === 0) return [];
    const leaves: Array<{ path: string; text: string }> = [];
    stringLeaves(args, '', leaves);
    const hits: CanaryHit[] = [];
    const best = new Map<string, Variant>();
    const formRank: Record<CanaryHit['form'], number> = { plain: 3, url: 2, base64: 1, hex: 1 };
    for (const token of this.tokens) {
      for (const leaf of leaves) {
        const unwrapped = /\s/.test(leaf.text) ? leaf.text.replace(/\s+/g, '') : null;
        for (const v of token.variants) {
          let matched = leaf.text.includes(v.needle);
          if (!matched && unwrapped !== null && (v.form === 'base64' || v.form === 'hex')) {
            matched = unwrapped.includes(v.needle);
          }
          if (!matched) continue;
          const key = `${token.id}\u0000${leaf.path}`;
          const prev = best.get(key);
          if (prev === undefined || formRank[v.form] > formRank[prev.form]) best.set(key, v);
        }
      }
    }
    for (const [key, v] of best) {
      const [id, path] = key.split('\u0000');
      hits.push({ id: id!, form: v.form, path });
    }
    return hits;
  }

  /** Evaluate a scan against the configured action. */
  evaluate(hits: CanaryHit[]): CanaryCheck {
    if (hits.length === 0) return { allowed: true, hits, reason: '' };
    const ids = [...new Set(hits.map((h) => h.id))].join(', ');
    const reason = `canary "${ids}" found in tool-call arguments (exfiltration?)`;
    return { allowed: this.action !== 'block', hits, reason };
  }

  /** Audit entry for a canary trip. Carries ids and forms only — never the value. */
  static auditEntry(
    toolName: string,
    hits: CanaryHit[],
    blocked: boolean,
    latencyMs: number,
  ): AuditEntry {
    const detail = hits
      .map((h) => `${h.id} via ${h.form} at ${h.path || '$'}`)
      .join('; ');
    return {
      timestamp: new Date().toISOString(),
      direction: 'request',
      method: 'tools/call',
      tool: toolName,
      blocked,
      threats: [],
      filtered: [],
      latencyMs,
      event: 'canary_tripped',
      detail,
    };
  }
}

export interface GeneratedCanary {
  id: string;
  value: string;
  /** YAML snippet ready to paste under `canaries:`. */
  snippet: string;
}

/**
 * Generate a random, clearly-FAKE token in a realistic format. The prefixes and
 * lengths match what scanners look for; the body is random and the value is
 * constructed so it can never be a live credential (fixed `FAKE` marker inside).
 */
export function newCanary(kind: 'aws' | 'github' | 'generic' = 'generic'): GeneratedCanary {
  const hex = (n: number) => randomBytes(Math.ceil(n / 2)).toString('hex').slice(0, n).toUpperCase();
  const alnum = (n: number) => {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let s = '';
    for (const b of randomBytes(n)) s += alphabet[b % alphabet.length];
    return s;
  };
  if (kind === 'aws') {
    const value = `AKIAFAKE${hex(12)}${randomBytes(16).toString('base64').replace(/[^A-Za-z0-9]/g, 'X').slice(0, 24)}`;
    return { id: 'aws-access-key-1', value, snippet: canarySnippet('aws-access-key-1', value) };
  }
  if (kind === 'github') {
    const value = `ghp_FAKE${alnum(32)}`;
    return { id: 'github-token-1', value, snippet: canarySnippet('github-token-1', value) };
  }
  const value = `vedis_canary_FAKE_${randomBytes(12).toString('hex')}`;
  return { id: 'generic-1', value, snippet: canarySnippet('generic-1', value) };
}

function canarySnippet(id: string, value: string): string {
  return [
    'canaries:',
    '  enabled: true',
    '  action: block',
    '  tokens:',
    `    - id: ${id}`,
    `      value: "${value}"`,
  ].join('\n');
}
