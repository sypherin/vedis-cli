// The AI check fails open: no answer means the word rules decide alone. That must never be silent.
// Run: npx tsx test/brain.test.ts
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { BrainClient } from '../src/middleware/brain.js';

let answer: { status?: number; body?: string; delay?: number } = {};
let seen = '';
const server = createServer((req, res) => {
  let b = '';
  req.on('data', (d) => (b += d));
  req.on('end', () => {
    seen = b;
    setTimeout(() => res.writeHead(answer.status ?? 200).end(answer.body ?? '{"verdict":"allow"}'), answer.delay ?? 0);
  });
});
await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
const ask = async (a: typeof answer, at = url, item: { payload: unknown } = { payload: { x: 1 } }) => {
  answer = a;
  const notes: string[] = [];
  const c = new BrainClient({ enabled: true, url: at, token: 't', timeoutMs: 150 });
  const v = await c.analyze({ direction: 'request', ...item }, (why) => notes.push(why));
  return { v: v?.verdict ?? null, notes };
};

const cases: Array<[string, () => Promise<void>]> = [
  ['a clean answer says nothing', async () => assert.deepEqual(await ask({}), { v: 'allow', notes: [] })],
  ['no answer in time is said', async () =>
    assert.deepEqual(await ask({ delay: 400 }), { v: null, notes: ['gave no answer in 150 ms'] })],
  ['who can wait longer gets a slow answer too', async () => {
    answer = { delay: 400 };
    const notes: string[] = [];
    const v = await new BrainClient({ enabled: true, url, token: 't', timeoutMs: 150 }).analyze({ direction: 'response', payload: {} }, (why) => notes.push(why), 2000);
    assert.deepEqual([v?.verdict, notes], ['allow', []]);
  }],
  ['an error from the service is said', async () =>
    assert.deepEqual(await ask({ status: 502 }), { v: null, notes: ['answered with error 502'] })],
  ['an answer without a verdict is said', async () =>
    assert.deepEqual(await ask({ body: '{"ok":1}' }), { v: null, notes: ['gave no readable verdict'] })],
  ['an answer that is not JSON is said', async () =>
    assert.deepEqual(await ask({ body: 'oops' }), { v: null, notes: ['gave no readable verdict'] })],
  ['"allow" from a service that could not read its model is no verdict, and is said', async () =>
    assert.deepEqual(await ask({ body: '{"verdict":"allow","threats":[],"redactions":[],"reasoning":"unparseable model output"}' }), { v: null, notes: ['gave no readable verdict'] })],
  ['a service that is down is said', async () =>
    assert.deepEqual(await ask({}, 'http://127.0.0.1:1'), { v: null, notes: ['could not be reached'] })],
  ['an allow that skipped the middle is said', async () =>
    assert.deepEqual(await ask({ body: '{"verdict":"allow","unread_chars":5851}' }),
      { v: 'allow', notes: ['left 5851 characters unread'] })],
  ['a block needs no note about unread text', async () =>
    assert.deepEqual(await ask({ body: '{"verdict":"block","unread_chars":5851}' }), { v: 'block', notes: [] })],
  ['a call without params still carries a payload', async () => {
    await ask({}, url, { payload: undefined });
    assert.equal('payload' in JSON.parse(seen), true);
  }],
];
let failed = 0;
for (const [name, fn] of cases) {
  try { await fn(); console.log(`  ok   ${name}`); } catch (e) { failed++; console.log(`  FAIL ${name}: ${(e as Error).message.split('\n')[0]}`); }
}
server.closeAllConnections();
server.close();
console.log(`${cases.length - failed}/${cases.length} brain tests passed`);
process.exit(failed ? 1 : 0);
