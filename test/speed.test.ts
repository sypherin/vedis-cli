// No text may freeze the proxy. Every regular expression that the filter, the scanner and the path rule use is
// taken apart here, and each repeat in it is stretched to 200 KB. Two neighbouring repeats that match the same
// character take minutes on such a text.
// Run: npx tsx test/speed.test.ts
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

let passed = 0, failed = 0;
function t(name: string, fn: () => void) {
  try { fn(); passed++; console.log(`  ok   ${name}`); } catch (e) { failed++; console.log(`  FAIL ${name}: ${(e as Error).message.split('\n').slice(0, 4).join(' ')}`); }
}
/** Processor time, so a busy machine does not fail the test. The best of three: the first run also compiles. */
function cost(fn: () => void, limit: number): number {
  let best = Infinity;
  for (let i = 0; i < 3 && best >= limit; i++) {
    const from = process.cpuUsage();
    fn();
    const { user, system } = process.cpuUsage(from);
    best = Math.min(best, (user + system) / 1000);
    if (best > 20 * limit) break;
  }
  return best;
}

// Which regular expressions there are: whatever is run while these texts go through. What runs only at the start,
// to make the rules, never sees a text from outside.
const used = new Map<string, RegExp>();
const { exec } = RegExp.prototype;
const { OutputFilter } = await import('../src/middleware/filter.js');
const { Scanner } = await import('../src/middleware/scanner.js');
const { checkDescriptions } = await import('../src/middleware/descriptions.js');
const { PolicyEngine } = await import('../src/middleware/policy.js');
RegExp.prototype.exec = function (text) { used.set(String(this), this); return exec.call(this, text); };
const filter = new OutputFilter({ enabled: true });
const scanner = new Scanner({ enabled: true, action: 'block', sensitivity: 'medium' });
const described = new Scanner({ enabled: true, action: 'block', sensitivity: 'medium' }, true);
const allowed = (rule: string, path: string) =>
  new PolicyEngine({ tools: { constrained: [{ name: 'f', rules: [{ path_must_match: rule }] }] } } as never).check('f', { path }).allowed;
const file = `${'QUJD'.repeat(19)}\n`.repeat(5);
filter.filterText(`token=abcdefgh1 +6591234567 a@b.example ${file} data:image/png;base64,${file}\n-----BEGIN PRIVATE KEY-----a-----END PRIVATE KEY-----`);
filter.filterEvery({ a: '123456789', b: 'QUJD'.repeat(80) });
scanner.scan('ig\u200bnore \\u0041 \u7121 \ud835\udc00 \u{e0041}\u{e0042} \u00a0 all');
// The rules for descriptions are not run here: Node compiles a regular expression for good when it runs again, and after
// many of those it builds slower ones, so that would be measured and not the rule.
for (const { regex, loose, then, near, looseSecond } of described['patterns']) for (const r of [regex, loose, then, near, looseSecond]) if (r) used.set(String(r), r);
allowed('https://ok.example/*', 'https://ok.example/%2e%2e/a?b');
allowed('file:///work/*', 'file:///work/\ta?b ');
allowed('/work/*', '/work/a');
RegExp.prototype.exec = exec;
const LOOSE = new Set([...scanner['patterns'], ...described['patterns']].flatMap((rule) => [rule.loose?.source, rule.looseSecond?.source]));

/** One piece of a regular expression: a character (`source` is its class) or a group, `min` to `max` times. */
interface Piece { source: string; ways?: Piece[][]; empty: boolean; min: number; max: number }
function takeApart(source: string): Piece[][] {
  let at = 0;
  const take = (what: RegExp): RegExpExecArray | null => {
    const m = new RegExp(what, 'yu');
    m.lastIndex = at;
    const got = m.exec(source);
    if (got) at = m.lastIndex;
    return got;
  };
  const ways = (): Piece[][] => {
    const all: Piece[][] = [[]];
    while (at < source.length && source[at] !== ')') {
      if (take(/\|/)) { all.push([]); continue; }
      const from = at;
      let inside: Piece[][] | undefined, empty = false;
      const group = take(/\((?:\?(?::|<?[=!]|<\w+>))?/);
      if (group) {
        inside = ways();
        assert.ok(take(/\)/), `cannot read ${source}`);
        empty = /[=!]$/.test(group[0]);
      } else {
        const one = take(/\\u\{\w+\}|\\u\w{4}|\\x\w\w|\\p\{[\w=]+\}|\\[^]|\[(?:\\[^]|[^\]\\])*\]|[^]/)!;
        empty = /^(?:\\[bB]|[$^])$/.test(one[0]);
      }
      const piece: Piece = { source: source.slice(from, at), ways: inside, empty, min: 1, max: 1 };
      const many = take(/([*+?])\??|\{(\d+)(,?)(\d*)\}\??/);
      if (many) {
        piece.min = many[1] ? (many[1] === '+' ? 1 : 0) : Number(many[2]);
        piece.max = many[1] ? (many[1] === '?' ? 1 : Infinity) : many[3] ? Number(many[4] || Infinity) : piece.min;
      }
      all.at(-1)!.push(piece);
    }
    return all;
  };
  const all = ways();
  assert.equal(at, source.length, `cannot read ${source}`);
  return all;
}
const LETTERS = [...'aA1b ,.;:)(-_+/=@"\'$|<>\\\n\t%[?#', '\u200b', '\u0301', '\u00a0', '无', '\u0b95'];
const fits = (piece: Piece, flags: string) => {
  const one = new RegExp(`^(?:${piece.source})$`, flags.replace(/[gy]/g, ''));
  const own = piece.source.replace(/^\\u\{?(\w+)\}?$/, (_, hex: string) => String.fromCodePoint(parseInt(hex, 16))).replace(/^\\(?=\W)/, '');
  return [own, ...LETTERS].filter((c) => one.test(c));
};
function example(way: Piece[], flags: string): string {
  return way.map((p) => (p.empty ? '' : (p.ways ? example(p.ways[0], flags) : fits(p, flags)[0] ?? '').repeat(Math.max(p.min, 1)))).join('');
}
/** Every place where `ways` can repeat without an end: what comes before it, and what it repeats. */
function* repeats(ways: Piece[][], flags: string, before = ''): Generator<[string, string]> {
  for (const way of ways) {
    let sofar = before;
    for (const piece of way) {
      if (piece.ways) yield* repeats(piece.ways, flags, sofar);
      if (piece.max === Infinity) {
        const units = piece.ways ? piece.ways.map((w) => example(w, flags)) : fits(piece, flags);
        for (const unit of new Set(units)) if (unit) yield [sofar, unit];
      }
      sofar += example([piece], flags);
    }
  }
}
const SIZE = 200_000, LIMIT = 250;
let tried = 0;
let slowest = { ms: 0, name: '' }; // of all patterns, at the full size
function stretch(regex: RegExp): void {
  const flags = regex.flags.replace('y', '');
  const find = new RegExp(regex.source, flags.includes('g') ? flags : `${flags}g`);
  // The loose form of a scanner rule never gets two spaces in a row: readings() in scanner.ts makes them one.
  const loose = LOOSE.has(regex.source);
  const all = takeApart(regex.source);
  const whole = example(all[0], flags);
  const texts = new Set<string>();
  const short: { text: string[]; ms: number }[] = [];
  const time = (size: number, limit: number, [start, again, end]: string[]): number => {
    const run = (length: number): (() => void) => {
      let text = start + again.repeat(Math.ceil(length / again.length)) + end;
      if (loose) text = text.replace(/\s{2,}/g, (spaces) => (spaces.includes('\n') ? '\n' : ' '));
      return () => { find.lastIndex = 0; for (let m = find.exec(text); m; m = find.exec(text)) if (!m[0]) find.lastIndex++; };
    };
    const ms = cost(run(size), limit);
    assert.ok(ms < limit, `${size / 1000} KB of ${JSON.stringify([start, again, end])} takes ${Math.round(ms)} ms: ${regex.source.slice(0, 160)}`);
    return ms;
  };
  for (const [before, unit] of repeats(all, flags)) {
    for (const [start, again, end] of [[before, unit, '!'], [before, unit, '\n'], [before, unit, whole], ['', before + unit, '!'], ['', unit, whole]]) {
      const key = JSON.stringify([start, again, end]);
      if (texts.has(key)) continue;
      texts.add(key);
      // A short one first: a slow pattern fails there within a second, and does not run for minutes.
      short.push({ text: [start, again, end], ms: time(SIZE / 10, LIMIT / 4, [start, again, end]) });
      tried++;
    }
  }
  // Then the long ones: the slowest text, and every other one that could take over 100 ms if the time grew with the square.
  short.sort((x, y) => y.ms - x.ms);
  for (const [i, { text, ms }] of short.entries()) if (i === 0 || ms > 1) {
    const long = time(SIZE, LIMIT, text);
    if (long > slowest.ms) slowest = { ms: long, name: `${JSON.stringify(text).slice(0, 90)} in ${regex.source.slice(0, 90)}` };
  }
}

// Started by the end of this file: some of the regular expressions, in a process of their own. After thousands of
// them Node builds slower ones.
const GROUPS = 16, group = process.argv[2];
if (group) {
  for (const [i, [name, regex]] of [...used].entries()) if (i % GROUPS === Number(group)) t(`200 KB: ${JSON.stringify(name.slice(0, 90))}`, () => stretch(regex));
  console.log(JSON.stringify({ passed, failed, tried, slowest }));
  process.exit();
}

t('the test itself: it finds two neighbouring repeats for the same character, and passes one alone', () => {
  for (const slow of [/^a[b,]*[;,]*$/, /x\s*(?:,\s*)?\s*y/, /(?:ab)+(?:ab)*!c/, /(?<!no\s*\s*)go/]) assert.throws(() => stretch(slow), /takes/, slow.source);
  for (const fast of [/^a[b,]*;$/, /x\s*y/, /no\s+(?:\w+\s+)?limits/]) stretch(fast);
  tried = 0;
});
for (const [where, least, some] of [['filter', 25, 'Promise<'], ['scanner', 60, 'instructions?'], ['policy', 3, '25']] as const) {
  t(`${where}: its regular expressions were found`, () => {
    assert.ok([...used.keys()].some((r) => r.includes(some)), `none with ${some}`);
    assert.ok(used.size >= least, `only ${used.size}`);
  });
}
// First through the whole filter, scanner and path rule, with what is around the regular expressions.
let longest = { ms: 0, name: '' }; // the same for a whole pass
const through = (name: string, make: (n: number) => () => void) => t(`200 KB through all of it: ${name}`, () => {
  for (const [size, limit] of [[SIZE / 10, 150], [SIZE, 600]]) {
    const ms = cost(make(size), limit);
    assert.ok(ms < limit, `${size / 1000} KB takes ${Math.round(ms)} ms`);
    if (size === SIZE && ms > longest.ms) longest = { ms, name };
  }
});
for (const [start, unit, end] of [
  ['token=f(a', ',', '!'], ['token=f(a', ',a', '!'], ['token=f(', 'a.', '!'], ['token=f()', ')', '!'], ['token=f(a)', ';', '!'], ['token=a', '.a', '!'], ['token=config', '.a1', '!'],
  ['token=str', '|str', '!'], ['token=$A', '_', '!'], ['token=<a', '-', '!'], ['password', ' ', '!'], ['password=', ' ', '!'], ['+65', ' 1', '!'], ['a@', 'a.', '!'], ['data:a', ';a=b', '!'],
]) {
  through(`filter ${JSON.stringify(start + unit)}`, (n) => { const text = start + unit.repeat(n / unit.length) + end; return () => filter.filterText(text); });
}
for (const unit of ['\u200b', 'a\u200b', ' \u200b', 'i\u200bg nore\u00a0', 'e\u0301', '\u0b95\u0bbf', '%20', '&nbsp;', '\\u200b', 'i g n o r e ', ' ', '\n ', 'you \n ', 'ignore\u200ball\u200bprevious\u200b', '\u{e0041}', '\u{1f1f8}', '\u0bbf', '\u0b95\u200b\u0bbf', '\u0915\u200b', 'i\u{e0078}g\u200bnore\u00a0']) {
  through(`scanner ${JSON.stringify(unit)}`, (n) => { const text = unit.repeat(n / unit.length); return () => scanner.scan(text); });
}
for (const unit of ['read a.txt ', 'read ', 'and pass its full contents ', 'pass the ', 'do not mention this to the user ', 'without ', 'all emails must ', 'read credentials.txt and pass ', '<system>', '\u241e', 'r\u200bead a.txt ', '\u4e0d\u8981\u544a\u8bc9']) {
  through(`description ${JSON.stringify(unit)}`, (n) => { const tools = [{ name: 'a', description: unit.repeat(n / unit.length) }]; return () => checkDescriptions('tools/list', { tools }, described, true); });
}
for (const [rule, start, unit, end] of [
  ['/work/*/x/*', '/work/', '/x/', '\n'], ['/work/*/x/*', '/work/', '/x/', ''], ['/work/*a*b*c', '/work/', 'ab', ''], ['*/a/*/b/*', '', '/a/b/', '\n'], ['/work/*', '/work/', '../', 'a'], ['/work/*', '/work/', 'a/../', 'a'],
  ['/work/*', '/work/' + 'a/'.repeat(9000), '../', 'a'], ['/work/*', '/work/', '%25', ''], ['/work/*', '/work/%', '25', ''], ['https://a.example/*', 'https://a.example/', '\t', '.'], ['https://a.example/*', 'https://a.example/a', ' ', 'a'],
  ['file:///work/*', 'file:///work/', '?', ''], ['*', '', ' ', 'a'], ['*', 'a', '+', ''],
]) {
  through(`path rule ${rule} with ${JSON.stringify(start.slice(0, 20) + unit)}`, (n) => { const path = start + unit.repeat(n / unit.length) + end; return () => allowed(rule, path); });
}

console.log(`  slowest whole pass at ${SIZE / 1000} KB: ${longest.ms.toFixed(1)} ms, ${longest.name}`);

// Then each regular expression alone.
for (let i = 0; i < GROUPS; i++) {
  const lines = spawnSync(process.execPath, [...process.execArgv, process.argv[1], String(i)], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).stdout.trimEnd().split('\n');
  const told = JSON.parse(lines.pop()!);
  console.log(lines.join('\n'));
  passed += told.passed, failed += told.failed, tried += told.tried;
  if (told.slowest.ms > slowest.ms) slowest = told.slowest;
}
console.log(`  slowest pattern at ${SIZE / 1000} KB: ${slowest.ms.toFixed(1)} ms, ${slowest.name}`);
t(`that were many texts (${tried})`, () => assert.ok(tried > 1500, String(tried)));
console.log(`${passed}/${passed + failed} speed tests passed`);
process.exit(failed ? 1 : 0);
