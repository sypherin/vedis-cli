// What a tool server says about itself goes straight to the model: names, titles, descriptions, the texts inside
// input schemas. An instruction planted there steers the model before any tool is called.
import type { Threat } from '../types.js';
import { isObject } from '../proxy/message.js';
import { BREAK, type Scanner } from './scanner.js';

/** The answers that describe something, and the list in each. The answer to `initialize` has instructions for the model. */
const LISTS: Record<string, string | undefined> = {
  'initialize': undefined, 'tools/list': 'tools', 'prompts/list': 'prompts', 'resources/list': 'resources', 'resources/templates/list': 'resourceTemplates',
};
export const isDescribing = (method: string): boolean => Object.hasOwn(LISTS, method);

export const NOTE = 'description removed by Vedis: it contained an instruction';

/** Without these the thing would not work any more, so they can't be changed. Field names can't either. */
const FIXED = new Set(['name', 'uri', 'uriTemplate', 'mimeType', 'type', 'format', 'pattern', 'required', 'src', 'protocolVersion', 'version', '$ref', '$id', '$schema', '$anchor']);
const SHORT = 12; // a fixed text below this holds no instruction: "string", "object"
const MOST_ROUNDS = 20;

interface Spot { item: number; text: string; fixed: boolean; about: boolean; rules?: Threat[] }
/** What one answer says about its items, taken apart. */
export interface Described { method: string; result: Record<string, unknown>; items: unknown[]; spots: Spot[] }
export interface Finding { name: string; rules: Threat[]; leftOut: boolean }

type Visit = (text: string, key: string, fixed: boolean) => string;

/** The same value with every text and every long field name shown to `visit`, always in the same order. */
function walk(value: unknown, key: string, visit: Visit): unknown {
  if (typeof value === 'string') {
    const fixed = FIXED.has(key);
    return fixed && value.length < SHORT ? value : visit(value, key, fixed);
  }
  if (Array.isArray(value)) return value.map((v) => walk(v, key, visit));
  if (!isObject(value)) return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => {
    if (k.length >= SHORT) visit(k, '', true);
    return [k, walk(v, k, visit)];
  }));
}

/** Marks every text that has an instruction in it, or a part of one, with the rules that found it. */
export function markByRules({ spots }: Described, scanner: Scanner): void {
  let rounds = 0;
  // Each text by itself; then with the next ones, for one that is split; then the descriptions alone, without what
  // stands between them. All as one long text: a list can have a million short ones.
  let read = 0; // texts in the last round, all of them in the same order
  for (const [between, onlyAbout] of [[`\n${BREAK}\n`, false], ['\n', false], ['\n', true]] as const) {
    for (;;) {
      const left = spots.filter((s) => !s.rules && (s.about || !onlyAbout));
      const split = between === '\n';
      if (split && (left.length < 2 || left.length === read)) break; // nothing to put together, or the same again
      const threats = scanner.serious(left.map((s) => s.text.replaceAll(BREAK, ' ')).join(between), { split });
      if (threats.length === 0) {
        if (split) read = left.length;
        break;
      }
      if (++rounds > MOST_ROUNDS) for (const s of left) s.rules = threats; // so many that none of it can be trusted
      const only = new Set(threats.map((t) => t.type));
      if (!split) for (const s of left) { // a rule only tells its first place, and there may be thousands
        const own = scanner.serious(s.text, { only });
        if (own.length > 0) s.rules = own;
      }
      const marks = threats.map((t) => ({ t, from: Number(t.location!.slice('offset:'.length)) }));
      let at = 0;
      for (const s of left) {
        for (const { t, from } of marks) if (at < from + Math.max(1, t.length ?? 0) && at + s.text.length > from) { if (!s.rules?.includes(t)) (s.rules ??= []).push(t); }
        at += s.text.length + between.length;
      }
    }
  }
}

/** Marks these texts wherever they stand, with a rule. */
export function markTexts({ spots }: Described, texts: Set<string>, rule: Threat): void {
  for (const s of spots) if (texts.has(s.text)) (s.rules ??= []).push(rule);
}

/** The texts no rule has found anything in, without single words, which hold no instruction. */
export const unmarked = ({ spots }: Described): string[] =>
  spots.filter((s) => !s.rules && !(/^[\x21-\x7e]*$/.test(s.text) && (s.fixed || s.text.length <= 40))).map((s) => s.text);

/** Every text in what one answer describes. */
export function takeApart(method: string, result: Record<string, unknown>): Described {
  const list = LISTS[method];
  const items = list === undefined ? [result] : result[list];
  const spots: Spot[] = [];
  if (!Array.isArray(items)) return { method, result, items: [], spots };
  items.forEach((it, item) => walk(it, 'description', (text, _key, fixed) => {
    spots.push({ item, text, fixed, about: isObject(it) && text === it['description'] });
    return text;
  }));
  return { method, result, items, spots };
}

/**
 * What was marked, for each item. With `replace` each such text becomes a short note, and the tool stays. When it is
 * in a name, which can't be changed, the tool is left out.
 */
export function putTogether({ method, result, items, spots }: Described, replace: boolean): { result: Record<string, unknown>; found: Finding[] } {
  const list = LISTS[method];
  const found = new Map<number, Finding>();
  for (const s of spots) {
    if (!s.rules) continue;
    const it: unknown = items[s.item];
    const name = list !== undefined && isObject(it) && typeof it['name'] === 'string' ? it['name'] : method;
    const f = found.get(s.item) ?? { name, rules: [], leftOut: false };
    for (const t of s.rules) if (!f.rules.some((r) => r.type === t.type)) f.rules.push(t);
    f.leftOut ||= s.fixed;
    found.set(s.item, f);
  }
  if (!replace || found.size === 0) return { result, found: [...found.values()] };

  let next = 0;
  const clean = items.map((it) => walk(it, 'description', (text) => {
    const { rules, fixed } = spots[next++];
    return rules && !fixed ? NOTE : text;
  })).filter((_, item) => !found.get(item)?.leftOut);
  return { result: list === undefined ? (clean[0] ?? {}) as Record<string, unknown> : { ...result, [list]: clean }, found: [...found.values()] };
}

/** The word rules alone. */
export function checkDescriptions(method: string, result: Record<string, unknown>, scanner: Scanner, replace: boolean): { result: Record<string, unknown>; found: Finding[] } {
  const described = takeApart(method, result);
  markByRules(described, scanner);
  return putTogether(described, replace);
}
