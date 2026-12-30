import { isObject, mapText } from '../proxy/message.js';
import type { FilterConfig } from '../types.js';

/** What to cut: a regex, or a function where the plain regex would take minutes on 1 MB of "aaaa" or "eyJeyJ". */
type FilterPattern = { name: string } & (
  { regex: RegExp; replacement: string; cut?: undefined } | { cut: (text: string) => string }
);

/**
 * For a long run that only counts with a tail behind it. The regex reads each run once, with the tail (its first
 * group) optional, and only a match that has its tail is cut. With the tail required it would start again at
 * every character of the run.
 */
const withTail = (regex: RegExp, replacement: string) => (text: string) =>
  text.replace(regex, (whole: string, tail?: string) => (tail ? replacement : whole));

/** From each BEGIN line to the next END line. No END after a BEGIN means there is none after a later one either. */
function cutPrivateKeys(text: string): string {
  const begin = /-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----/g;
  const end = /-----END\s+(?:RSA\s+)?PRIVATE\s+KEY-----/g;
  let out = '', at = 0;
  for (;;) {
    begin.lastIndex = at;
    const from = begin.exec(text);
    end.lastIndex = begin.lastIndex;
    if (!from || !end.exec(text)) return out + text.slice(at);
    out += text.slice(at, from.index) + '[PRIVATE_KEY_REDACTED]';
    at = end.lastIndex;
  }
}

// PII detection patterns
const PII_PATTERNS: FilterPattern[] = [
  { name: 'email', cut: withTail(/[a-zA-Z0-9._%+-]+(@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})?/g, '[EMAIL_REDACTED]') },
  { name: 'phone_intl', regex: /\+\d{1,3}[\s.-]?\(?\d{1,4}\)?[\s.-]?\d{1,4}[\s.-]?\d{1,9}/g, replacement: '[PHONE_REDACTED]' },
  { name: 'phone_us', regex: /\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}/g, replacement: '[PHONE_REDACTED]' },
  { name: 'ssn', regex: /\b\d{3}[-.]?\d{2}[-.]?\d{4}\b/g, replacement: '[SSN_REDACTED]' },
  { name: 'credit_card', regex: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b/g, replacement: '[CARD_REDACTED]' },
  { name: 'ip_private', regex: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g, replacement: '[INTERNAL_IP_REDACTED]' },
];

// Secrets/credential detection patterns
const SECRET_PATTERNS: FilterPattern[] = [
  { name: 'aws_key', regex: /(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}/g, replacement: '[AWS_KEY_REDACTED]' },
  { name: 'aws_secret', regex: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*[A-Za-z0-9/+=]{40}/g, replacement: '[AWS_SECRET_REDACTED]' },
  { name: 'github_token', regex: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}/g, replacement: '[GITHUB_TOKEN_REDACTED]' },
  { name: 'google_api', regex: /AIza[0-9A-Za-z_-]{35}/g, replacement: '[GOOGLE_KEY_REDACTED]' },
  { name: 'slack_token', regex: /xox[bpors]-[0-9a-zA-Z-]{10,}/g, replacement: '[SLACK_TOKEN_REDACTED]' },
  { name: 'stripe_key', regex: /(?:sk|pk)_(?:test|live)_[0-9a-zA-Z]{24,}/g, replacement: '[STRIPE_KEY_REDACTED]' },
  { name: 'jwt', cut: withTail(/eyJ(?:[A-Za-z0-9_-]{10,}(\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})?)?/g, '[JWT_REDACTED]') },
  { name: 'private_key', cut: cutPrivateKeys },
  { name: 'generic_secret', regex: /(?:password|passwd|secret|token|api_?key|apikey|auth)\s*[=:]\s*["']?(?!\[)[^\s"'\[]{8,}/gi, replacement: '[SECRET_REDACTED]' },
  { name: 'connection_string', regex: /(?:mongodb|postgres|mysql|redis|amqp):\/\/[^\s"']+/g, replacement: '[CONNECTION_STRING_REDACTED]' },
];

/** In a content block: addresses and type names. A cut inside them would break the block. */
const NOT_TEXT = new Set(['type', 'mimeType', 'uri']);

// Which patterns a text is not held against, for what only looks like private data.
const NONE = new Set<FilterPattern>();
const PII = new Set(PII_PATTERNS);
const SSN = new Set(PII_PATTERNS.filter((p) => p.name === 'ssn'));
const skipFor = (text: string, key: string): Set<FilterPattern> => {
  if (text.length >= 256 && /^[A-Za-z0-9+/]+={0,2}$/.test(text)) return PII; // file bytes as base64
  if (key !== 'text' && key !== 'message' && /^\d+$/.test(text)) return SSN; // an order number, in structured data
  return NONE;
};

export class OutputFilter {
  private patterns: FilterPattern[];

  constructor(config?: FilterConfig) {
    const enabled = config?.enabled ?? true;
    if (!enabled) {
      this.patterns = [];
      return;
    }

    this.patterns = [];
    if (config?.pii !== false) this.patterns.push(...PII_PATTERNS);
    if (config?.secrets !== false) this.patterns.push(...SECRET_PATTERNS);

    if (config?.customPatterns) {
      for (const p of config.customPatterns) {
        try {
          this.patterns.push({
            name: p.name,
            regex: new RegExp(p.pattern, 'g'),
            replacement: p.replacement,
          });
        } catch { /* skip invalid regex */ }
      }
    }
  }

  filterText(text: string, skip = NONE): { text: string; filtered: string[] } {
    const filtered: string[] = [];

    let result = text;
    for (const pattern of this.patterns) {
      if (skip.has(pattern)) continue;
      if (pattern.cut) {
        const cut = pattern.cut(result);
        if (cut !== result) filtered.push(pattern.name);
        result = cut;
        continue;
      }
      // Reset regex state
      pattern.regex.lastIndex = 0;
      if (pattern.regex.test(result)) {
        filtered.push(pattern.name);
        pattern.regex.lastIndex = 0;
        result = result.replace(pattern.regex, pattern.replacement);
      }
    }

    return { text: result, filtered };
  }

  /** Every text inside `value`, at any depth, except under the names in `skip`. */
  filterEvery(value: unknown, skip?: Set<string>): { result: unknown; filtered: string[] } {
    const hits = new Set<string>();
    const result = mapText(value, (text, key) => {
      const f = this.filterText(text, skipFor(text, key));
      f.filtered.forEach((name) => hits.add(name));
      return f.text;
    }, skip);
    return { result, filtered: [...hits] };
  }

  /** A tool result: its content blocks (text, attached files, links) and every other field it carries. */
  filterResult(result: unknown): { result: unknown; filtered: string[] } {
    if (!isObject(result) || !('content' in result)) return this.filterEvery(result);
    const { content, ...rest } = result;
    const blocks = this.filterEvery(content, NOT_TEXT);
    const others = this.filterEvery(rest);
    return {
      result: { ...result, ...(others.result as object), content: blocks.result },
      filtered: [...new Set([...blocks.filtered, ...others.filtered])],
    };
  }
}
