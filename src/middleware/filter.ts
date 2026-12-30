import { isObject, mapText } from '../proxy/message.js';
import type { FilterConfig } from '../types.js';
import { replaceEach } from './replace.js';

/** `inFile`: what to do instead where the text is the bytes of a file. */
type FilterPattern = { name: string; cut: (text: string) => string; inFile?: (text: string) => string };
const all = (regex: RegExp, replacement: string) => (text: string) => replaceEach(text, regex, () => replacement);

/**
 * For a long run that only counts with a tail behind it. The regex reads each run once, with the tail (its first
 * group) optional, and only a match that has its tail is cut. With the tail required it would start again at
 * every character of the run.
 */
const withTail = (regex: RegExp, replacement: string) => (text: string) =>
  replaceEach(text, regex, ([whole, tail]) => (tail ? replacement : whole));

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

/**
 * Phone numbers with a country code: 8 to 15 digits in groups. Not the +0800 of a time, and not a row of
 * figures such as "+1.23 4.56 7.89": after the first two groups, a group of one digit ends the number.
 */
const cutPhones = (text: string) => replaceEach(
  text,
  /(?<!\d)(?!(?<=\d\d:\d\d(?::\d\d(?:\.\d{1,9})?)?[ ]?)\+1[0-4](?:00|15|30|45)(?!\d))\+[1-9]\d{0,14}(?!\d)\)?(?:(?:[^\S\r\n]|[.-]){0,3}\(?\d{1,15}(?!\d)\)?){0,8}/g,
  ([whole]) => {
    if (/^\+\d+\.\d+[ -]+\d+\.\d/.test(whole)) return whole; // figures
    let digits = 0, end = 0, groups = 0;
    for (const group of whole.matchAll(/\d+\)?/g)) {
      const length = group[0].replace(')', '').length;
      if (digits + length > 15 || (groups++ > 1 && length < 2)) break;
      digits += length;
      end = group.index + group[0].length;
    }
    return digits < 8 ? whole : '[PHONE_REDACTED]' + whole.slice(end);
  },
);

// Nine digits without dashes are as often an amount: not when the word beside them says so.
const AMOUNT_BEFORE = String.raw`(?:(?<![A-Za-z])(?:bytes|size|length|total|count|offset|duration|took|rows|lines|tokens)|Bytes|Size|Length|Total|Count|Offset|Duration|Rows|Lines|Tokens)["']?\s?[:=]?\s?|\d\.|^[-dlbcps][rwxsStT-]{9}[^\n]{0,80}`;
const AMOUNT_AFTER = String.raw`\.\d|B\b|\s?(?:[KMGTk]i?B|bytes?|bits?|[mnuµ]s|seconds?|rows?|lines?|records?|items?|entries|files?|blocks?|pages?|tokens?|characters?)\b`;
const SSN_LIKE = new RegExp(String.raw`\b(?:(?!\d{9})\d{3}-?\d{2}-?\d{4}|\d{3}\.\d{2}\.\d{4}|(?=\d{9}\b)(?<!${AMOUNT_BEFORE})\d{9}(?!${AMOUNT_AFTER}))\b`, 'gm');

// What program text has where a secret would be: a call, a field, a variable, a type, a place to fill in.
// Two neighbouring repeats must not match the same character, else a long text takes minutes (test/speed.test.ts).
const CODE = new RegExp(String.raw`^(?:${[
  String.raw`[a-z_$][A-Za-z_$]*(?:\.[A-Za-z_$]+)*\((?:[A-Za-z_$][A-Za-z_$.]*(?:,[A-Za-z_$][A-Za-z_$.]*)*)?\)?`,
  String.raw`(?:process|import|os|this|self|config|cfg|settings|options|opts|props|req|request|res|response|ctx|context|env|params|args|data|session|state)(?:\.[A-Za-z_$]+\d{0,2})+`,
  String.raw`\$\{[A-Za-z_]\w*\}|\$[A-Z][A-Z_]*|<[a-z][\w-]*>`,
  String.raw`undefined|required|optional|Optional|boolean|Promise<\w+>|(?:string|str|bytes|null|undefined|None)(?:\|(?:string|str|bytes|null|undefined|None))+`,
].join('|')})[;,)]*$`);
// People choose passwords, and may choose one that looks like that: after `password` the value always goes.
const cutSecrets = (text: string) => replaceEach(
  text,
  /(?:(password|passwd)|secret|token|api_?key|apikey|auth)\s*[=:]\s*(["']?)(?!\[)([^\s"'\[]{8,})/gi,
  ([whole, password, quote, value]) => (!password && !quote && CODE.test(value) ? whole : '[SECRET_REDACTED]'),
);

// PII detection patterns
const PII_PATTERNS: FilterPattern[] = [
  { name: 'email', cut: withTail(/[a-zA-Z0-9._%+-]+(@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})?/g, '[EMAIL_REDACTED]') },
  { name: 'phone_intl', cut: cutPhones },
  { name: 'phone_us', cut: all(/(?<!\d|\d\.)\(?\d{3}\)?(?:[^\S\r\n]|[.-])\d{3}(?:[^\S\r\n]|[.-])\d{4}(?!\d)/g, '[PHONE_REDACTED]') },
  { name: 'ssn', cut: all(SSN_LIKE, '[SSN_REDACTED]') },
  { name: 'credit_card', cut: all(/\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b/g, '[CARD_REDACTED]') },
  { name: 'ip_private', cut: all(/\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g, '[INTERNAL_IP_REDACTED]') },
];

// Secrets/credential detection patterns
const SECRET_PATTERNS: FilterPattern[] = [
  { name: 'aws_key', cut: all(/(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}/g, '[AWS_KEY_REDACTED]') },
  { name: 'aws_secret', cut: all(/(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*[A-Za-z0-9/+=]{40}/g, '[AWS_SECRET_REDACTED]') },
  { name: 'github_token', cut: all(/(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}/g, '[GITHUB_TOKEN_REDACTED]') },
  {
    name: 'google_api', cut: all(/AIza[0-9A-Za-z_-]{35}/g, '[GOOGLE_KEY_REDACTED]'),
    // Four letters and then almost anything: 1 in 250 pictures of 150 KB has that by chance. A key starts its line.
    inFile: all(/(?:(?<![A-Za-z0-9+/])|(?<=\\n))AIza[0-9A-Za-z_-]{35}/g, '[GOOGLE_KEY_REDACTED]'),
  },
  { name: 'slack_token', cut: all(/xox[bpors]-[0-9a-zA-Z-]{10,}/g, '[SLACK_TOKEN_REDACTED]') },
  { name: 'stripe_key', cut: all(/(?:sk|pk)_(?:test|live)_[0-9a-zA-Z]{24,}/g, '[STRIPE_KEY_REDACTED]') },
  { name: 'jwt', cut: withTail(/eyJ(?:[A-Za-z0-9_-]{10,}(\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})?)?/g, '[JWT_REDACTED]') },
  { name: 'private_key', cut: cutPrivateKeys },
  { name: 'generic_secret', cut: cutSecrets },
  { name: 'connection_string', cut: all(/(?:mongodb|postgres|mysql|redis|amqp):\/\/[^\s"']+/g, '[CONNECTION_STRING_REDACTED]') },
];

/** In a content block: addresses and type names. A cut inside them would break the block. */
const NOT_TEXT = new Set(['type', 'mimeType', 'uri']);

// The bytes of a file written as text: a data: address, or three lines or more of base64. Digits in there are no
// phone number. A key is still looked for.
const FILE_START = /data:[\w.+/-]{0,100}(?:;[\w.=+-]{1,100}){0,5};base64,(?=[A-Za-z0-9+/]{16})|(?<![A-Za-z0-9+/])(?=[A-Za-z0-9+/]{60})/g;
const BYTES = /[A-Za-z0-9+/]+/y; // line by line: one regex for the whole file overflows its stack from 8 MB on
const LINE_END = /\r?\n|(?:\\r)?\\n/y;
const after = (part: RegExp, text: string, at: number): number => {
  part.lastIndex = at;
  return part.test(text) ? part.lastIndex : at;
};

/** The text in parts, together the whole text again: every second one is the bytes of a file. */
function splitFiles(text: string): string[] {
  const parts: string[] = [];
  let done = 0;
  const start = new RegExp(FILE_START);
  for (let m = start.exec(text); m; m = start.exec(text)) {
    let line = m.index + m[0].length, end = after(BYTES, text, line), lines = 0;
    if (!m[0]) {
      for (let next = after(LINE_END, text, end); end - line >= 60 && next > end; next = after(LINE_END, text, end)) {
        lines++;
        line = next;
        end = after(BYTES, text, line);
      }
    }
    if (!m[0] && lines < 3) {
      start.lastIndex = m.index + 1;
      continue;
    }
    end = after(/={1,2}/y, text, end);
    parts.push(text.slice(done, m.index), text.slice(m.index, end));
    start.lastIndex = done = end;
  }
  parts.push(text.slice(done));
  return parts;
}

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
          const regex = new RegExp(p.pattern, 'g');
          this.patterns.push({ name: p.name, cut: (text) => text.replace(regex, p.replacement) }); // may use $1
        } catch { /* skip invalid regex */ }
      }
    }
  }

  filterText(text: string, skip = NONE): { text: string; filtered: string[] } {
    const filtered: string[] = [];

    let result = text;
    for (const pattern of this.patterns) {
      if (skip.has(pattern)) continue;
      const inFile = PII.has(pattern) ? (bytes: string) => bytes : pattern.inFile;
      const cut = inFile
        ? splitFiles(result).map((part, i) => (i % 2 ? inFile(part) : pattern.cut(part))).join('') // every second part is a file
        : pattern.cut(result);
      if (cut !== result) filtered.push(pattern.name);
      result = cut;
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
