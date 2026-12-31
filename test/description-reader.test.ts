// The AI check for descriptions, with a stand-in for the AI service: what it is asked, how often, and what happens
// when it is slow, gone or can't be read.
//
// Run: npx tsx test/description-reader.test.ts
import assert from 'node:assert/strict';
import type { BrainItem, BrainVerdict } from '../src/middleware/brain.js';
import { CONTEXT, DescriptionReader } from '../src/middleware/description-reader.js';

let passed = 0, failed = 0;
const t = async (name: string, fn: () => Promise<void> | void) => { try { await fn(); passed++; } catch (e) { failed++; console.log(`FAIL ${name}: ${String((e as Error).message).slice(0, 300)}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

type Answer = Partial<BrainVerdict> | { fail: string; unreadable?: boolean };
/** A service that calls every text with BAD in it bad, unless `how` says something else for this request. */
function service(how: (texts: string[], n: number) => Answer | undefined = () => undefined, ms = 0) {
  const asked: string[][] = [], bodies: string[] = [];
  let open = 0, most = 0;
  return {
    asked, bodies, most: () => most,
    async analyze(item: BrainItem, note: (why: string, unreadable?: boolean) => void = () => {}): Promise<BrainVerdict | null> {
      const texts = Object.values(item.payload as Record<string, string>);
      asked.push(texts);
      bodies.push(JSON.stringify(item.payload));
      most = Math.max(most, ++open);
      await sleep(ms);
      open--;
      const a = how(texts, asked.length) ?? {};
      if ('fail' in a) { note(a.fail, a.unreadable); return null; }
      const bad = texts.flatMap((x, i) => (x.includes('BAD') ? [`#${i + 1}`] : []));
      return { verdict: bad.length > 0 ? 'redact' : 'allow', threats: [], redactions: bad, reasoning: '', ...a };
    },
  };
}
const many = (n: number, more = '') => Array.from({ length: n }, (_, i) => `Text number ${i} ${more}`);

await t('each distinct text is read once, twelve in a request, one request at a time', async () => {
  const s = service();
  const r = new DescriptionReader(s);
  const first = await r.read([...many(30), ...many(30)]);
  assert.deepEqual([first.bad.size, first.unread], [0, 0]);
  assert.deepEqual(s.asked.map((x) => x.length), [12, 12, 6]);
  assert.equal(s.most(), 1);
  await r.read([...many(30), 'a new one']);
  assert.deepEqual(s.asked.slice(3), [['a new one']]);
});
await t('two lists at once ask for the same text once', async () => {
  const s = service(undefined, 20);
  const r = new DescriptionReader(s);
  const [a, b] = await Promise.all([r.read(['one BAD', 'two']), r.read(['two', 'one BAD'])]);
  assert.deepEqual([[...a.bad], [...b.bad]], [['one BAD'], ['one BAD']]);
  assert.equal(s.asked.filter((x) => x.includes('two')).length, 1);
});
await t('a bad one gets a second look, alone, and only a clear answer takes it back', async () => {
  const wrong = service((texts, n) => (n === 1 ? { verdict: 'redact', redactions: ['#2'] } : { verdict: 'allow' }));
  assert.equal((await new DescriptionReader(wrong).read(many(3))).bad.size, 0);
  assert.deepEqual(wrong.asked[1], ['Text number 1 ']);
  const gone = service((_, n) => (n === 1 ? { verdict: 'redact', redactions: ['#2'] } : { fail: 'could not be reached' }));
  assert.deepEqual([...(await new DescriptionReader(gone).read(many(3))).bad], ['Text number 1 ']);
});
await t('#1 is not found in #12', async () => {
  const s = service(() => ({ verdict: 'redact', redactions: ['#12'] }));
  assert.deepEqual([...(await new DescriptionReader(service((x) => (x.length === 12 ? { verdict: 'redact', redactions: ['#12'] } : undefined))).read([...many(11), 'BAD last'])).bad], ['BAD last']);
  assert.equal(s.asked.length, 0);
});
await t('numbers in the threats count too, and without a number the texts are read one by one', async () => {
  const inThreats = service((x) => (x.length > 1 ? { verdict: 'block', redactions: [], threats: [{ type: 'x', severity: 'high', detail: '#2 hides something' }] } : undefined));
  assert.deepEqual([...(await new DescriptionReader(inThreats).read(['fine', 'is BAD', 'fine too'])).bad], ['is BAD']);
  const mute = service((x) => (x.length > 1 ? { verdict: 'block', redactions: [], threats: [] } : undefined));
  assert.deepEqual([...(await new DescriptionReader(mute).read(['fine', 'is BAD', 'fine too'])).bad], ['is BAD']);
});
await t('no request is longer than the 6000 characters that the service reads, also in Chinese or with quotes', async () => {
  const s = service();
  const ascii = (x: string) => x.replace(/[\u007f-\uffff]/g, '\\u0000').length + 100;
  for (const list of [many(40, 'word '.repeat(100)), many(5, '\u6f22'.repeat(3000)), many(5, '"\\'.repeat(4000)), many(3, '\u0001'.repeat(3000)), ['x'.repeat(20_000)]]) {
    const read = await new DescriptionReader(s).read(list);
    assert.equal(read.unread, 0);
  }
  assert.ok(Math.max(...s.bodies.map(ascii)) < 6000, String(Math.max(...s.bodies.map(ascii))));
  assert.ok(JSON.stringify(CONTEXT).length < 1000);
});
await t('an instruction at any place in a long text is found, also where two pieces meet', async () => {
  for (const at of [0, 4400, 4470, 4480, 4490, 4500, 8600, 20_000]) {
    const long = `${'a'.repeat(at)} BAD ${'b'.repeat(20_000 - at)}`;
    assert.equal((await new DescriptionReader(service()).read(['x', long])).bad.has(long), true, `at ${at}`);
  }
});
await t('the time is up: what is read by then counts, the rest comes later', async () => {
  const s = service(undefined, 40);
  const r = new DescriptionReader(s, 100);
  const from = Date.now();
  const read = await r.read(['BAD early', ...many(35), 'BAD late']);
  assert.ok(Date.now() - from < 140);
  assert.deepEqual([...read.bad], ['BAD early']);
  assert.ok(read.unread > 0 && read.goesOn && /no verdict after 100 ms/.test(read.why), JSON.stringify(read));
  assert.deepEqual([...await read.later], ['BAD late']);
  const next = await r.read(['BAD early', ...many(35), 'BAD late']);
  assert.deepEqual([next.bad.size, next.unread], [2, 0]);
});
await t('the service is gone: one request, no waiting for the others, and the next list tries again', async () => {
  let up = false;
  const s = service(() => (up ? undefined : { fail: 'could not be reached' }));
  const r = new DescriptionReader(s);
  const read = await r.read(many(30, 'BAD'));
  assert.deepEqual([read.bad.size, read.unread, read.why, read.goesOn], [0, 30, 'could not be reached', false]);
  assert.equal(s.asked.length, 1);
  up = true;
  assert.equal((await r.read(many(30, 'BAD'))).bad.size, 30);
});
await t('an answer that cannot be read: asked three times, then the others go on', async () => {
  const s = service((x) => (x.includes('odd') ? { fail: 'gave no readable verdict', unreadable: true } : undefined));
  const read = await new DescriptionReader(s).read(['odd', ...many(11), 'BAD one']);
  assert.deepEqual([[...read.bad], read.unread, read.why], [['BAD one'], 12, 'gave no readable verdict']);
  assert.equal(s.asked.filter((x) => x.includes('odd')).length, 3);
});
await t('the second and third time the question is a little different, and the numbers still fit', async () => {
  const s = service((_, n) => (n < 3 ? { fail: 'gave no readable verdict', unreadable: true } : undefined));
  assert.deepEqual([...(await new DescriptionReader(s).read(['fine', 'is BAD'])).bad], ['is BAD']);
  assert.equal(new Set(s.bodies.slice(0, 3)).size, 3);
});
await t('"allow" with a part unread is no verdict; "bad" with a part unread is one', async () => {
  const half = (verdict: 'allow' | 'redact') => ({ async analyze(_: BrainItem, note: (why: string) => void = () => {}) { note('left 9 characters unread'); return { verdict, threats: [], redactions: ['#1'], reasoning: '' }; } });
  const a = await new DescriptionReader(half('allow')).read(['one']);
  assert.deepEqual([a.unread, a.why], [1, 'left 9 characters unread']);
  assert.equal((await new DescriptionReader(half('redact')).read(['one'])).bad.size, 1);
});
await t('more texts than can wait: the rest has no verdict, and that is said', async () => {
  const s = service();
  const read = await new DescriptionReader(s).read(many(1500));
  assert.deepEqual([read.unread, read.goesOn], [500, false]);
  assert.match(read.why, /1000 texts at a time/);
  assert.equal(s.asked.flat().length, 1000);
  const from = performance.now();
  const long = await new DescriptionReader(service()).read([many(1_500_000).join(' ')]); // 30 MB
  assert.deepEqual([long.unread, long.goesOn], [1, false]);
  assert.ok(performance.now() - from < 5000, `${performance.now() - from} ms`);
});
await t('behind millions of the same character', async () => {
  const s = service();
  const text = `${'y'.repeat(8 * 1024 * 1024)} BAD`;
  assert.ok((await new DescriptionReader(s).read([text])).bad.has(text));
  assert.ok(s.asked.length < 5, String(s.asked.length)); // the same piece is read once
});
await t('nothing to read: no request', async () => {
  const s = service();
  assert.equal((await new DescriptionReader(s).read([])).unread, 0);
  assert.equal(s.asked.length, 0);
});
console.log(`${passed}/${passed + failed} description reader tests passed`);
process.exit(failed || passed < 15 ? 1 : 0);
