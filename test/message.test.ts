// Reading messages: how much is held, how long it takes. Run: npx tsx test/message.test.ts
import assert from 'node:assert/strict';
import { MAX_LINE, MessageParser, allTexts } from '../src/proxy/message.js';

let passed = 0, failed = 0;
function t(name: string, fn: () => void) {
  try { fn(); passed++; console.log(`  ok   ${name}`); } catch (e) { failed++; console.log(`  FAIL ${name}: ${(e as Error).message.split('\n')[0]}`); }
}
const took = (fn: () => void) => { const t0 = performance.now(); fn(); return performance.now() - t0; };

t('every text is found, in order, with field names and numbers, without file bytes', () => {
  assert.deepEqual(allTexts({ a: 'x', b: [1, null, { c: true, d: undefined }], e: [], f: { type: 'image', data: 'QUJD', mimeType: 'image/png' }, g: { uri: 'u', blob: 'QUJD' }, h: { type: 'image', data: 'not bytes!' } }),
    ['a', 'x', 'b', '1', 'c', 'true', 'd', 'e', 'f', 'type', 'image', 'data', 'mimeType', 'image/png', 'g', 'uri', 'u', 'blob', 'h', 'type', 'image', 'data', 'not bytes!']);
  assert.deepEqual([allTexts('x'), allTexts(null), allTexts(0)], [['x'], [], ['0']]);
});
t('300,000 numbers inside 1,000 lists take no longer than inside 10', () => {
  const nest = (depth: number) => { let v: unknown = Array.from({ length: 300_000 }, (_, i) => i); for (let i = 0; i < depth; i++) v = [v]; return v; };
  const deep = nest(1000);
  const ms = Math.min(...[1, 2, 3].map(() => took(() => assert.equal(allTexts(deep).length, 300_000))));
  assert.ok(ms < 300, `took ${ms.toFixed(0)} ms`);
});

const parse = (max?: number) => {
  const got: unknown[] = []; let over = 0;
  const p = new MessageParser((m) => got.push(m), () => { over++; }, max);
  return { got, over: () => over, feed: (s: string) => p.feed(Buffer.from(s)) };
};
t('a line without an end stops being held at the limit, is said once, and nothing after it is read', () => {
  const p = parse(1000);
  p.feed('{"ok":1}\n');
  for (let i = 0; i < 50; i++) p.feed('x'.repeat(100));
  p.feed('\n{"late":1}\n');
  assert.deepEqual([p.got, p.over()], [[{ ok: 1 }], 1]);
});
t('a line at the limit passes, one over it does not, whole or in pieces', () => {
  const text = (n: number) => JSON.stringify('y'.repeat(n - 2));
  for (const cut of [1000, 7]) for (const [n, ok] of [[1000, true], [1001, false]] as const) {
    const p = parse(1000);
    for (let i = 0, s = text(n) + '\n'; i < s.length; i += cut) p.feed(s.slice(i, i + cut));
    assert.deepEqual([p.got.length, p.over()], ok ? [1, 0] : [0, 1], `${n} in pieces of ${cut}`);
  }
});
t('messages before an over-long one in the same piece still arrive', () => {
  const p = parse(1000);
  p.feed('{"a":1}\n' + 'z'.repeat(1001) + '\n{"b":2}\n');
  assert.deepEqual([p.got, p.over()], [[{ a: 1 }], 1]);
});
t('many short messages are never over the limit together', () => {
  const p = parse(1000);
  p.feed('{"a":1}\n'.repeat(5000));
  assert.deepEqual([p.got.length, p.over()], [5000, 0]);
});
t('a 20 MB message in 64 KB pieces is read in under 2 s', () => {
  assert.ok(MAX_LINE >= 20e6);
  const p = parse();
  const s = Buffer.from(JSON.stringify('p'.repeat(20e6)) + '\n');
  const parser = new MessageParser((m) => p.got.push(m), () => {});
  const ms = took(() => { for (let i = 0; i < s.length; i += 65536) parser.feed(s.subarray(i, i + 65536)); });
  assert.equal(p.got.length, 1);
  assert.ok(ms < 2000, `took ${ms.toFixed(0)} ms`);
});

console.log(`${passed}/${passed + failed} message tests passed`);
process.exit(failed || !passed ? 1 : 0);
