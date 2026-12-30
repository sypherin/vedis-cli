// The local filter: how fast it is on long runs, that it still cuts what the plain patterns cut, and what it leaves alone.
// Run: npx tsx test/filter.test.ts
import assert from 'node:assert/strict';
import { OutputFilter } from '../src/middleware/filter.js';

let passed = 0, failed = 0;
function t(name: string, fn: () => void) {
  try { fn(); passed++; console.log(`  ok   ${name}`); } catch (e) { failed++; console.log(`  FAIL ${name}: ${(e as Error).message.split('\n').slice(0, 4).join(' ')}`); }
}
const filter = new OutputFilter({ enabled: true, pii: true, secrets: true });
const cut = (text: string) => filter.filterText(text).text;

const RUNS = ['a', 'A', '1', '-', '.', '_', '@', ' ', '\n', '+1', 'a.', 'a@', 'a@b.', '1.', 'eyJ', 'eyJa', 'eyJabcdefghijk.', 'password', 'token ', 'ghp_', 'sk_live_', 'xoxb-',
  '-----BEGIN PRIVATE KEY-----', '-----BEGIN RSA ', '-----BEGIN PRIVATE KEY-----\n-----END ', '-----BEGIN'];
t('long runs of one piece take little processor time: 200 KB under 400 ms, 1 MB under 1 s', () => {
  // 200 KB first, so a slow pattern fails here within seconds and does not run for minutes on 1 MB.
  for (const [size, limit] of [[200_000, 400], [1_000_000, 1000]] as const) for (const run of RUNS) {
    const text = run.repeat(Math.ceil(size / run.length));
    const from = process.cpuUsage();
    cut(text);
    const { user, system } = process.cpuUsage(from);
    const ms = Math.round((user + system) / 1000);
    assert.ok(ms < limit, `${size / 1000} KB of ${JSON.stringify(run)} took ${ms} ms`);
  }
});

t('an email address right after another one is cut too', () => assert.equal(cut('a@b.com-foo@x.org'), '[EMAIL_REDACTED][EMAIL_REDACTED]'));

// The plain patterns as they were, against random texts made of the pieces that matter to them.
let seed = 1;
const random = (below: number) => { seed = (seed * 48271) % 2147483647; return seed % below; };
for (const [name, plain, by, pieces] of [
  ['email', /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, '[EMAIL_REDACTED]', ['a', 'B', '.', '.', '@', '@', '-', '%', '_', 'com', 'x.org', ' ', '\n', 'é', '7']],
  ['jwt', /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, '[JWT_REDACTED]', ['eyJ', 'eyJabcdefghij', 'eyJabcdefghij', 'abcdefghij', '.', '.', '.eyJabcdefghij.', '-', '_', 'x', ' ']],
  ['private key', /-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+(?:RSA\s+)?PRIVATE\s+KEY-----/g, '[PRIVATE_KEY_REDACTED]',
    ['-----BEGIN PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----', '-----END PRIVATE KEY-----', '-----END  RSA PRIVATE KEY-----', '-----BEGIN', '-----END', ' PRIVATE KEY-----', ' ', '\n', 'x']],
] as [string, RegExp, string, string[]][]) {
  t(`${name}: cuts exactly what the plain pattern cuts`, () => {
    let hits = 0;
    for (let i = 0; i < 20_000; i++) {
      const text = Array.from({ length: 1 + random(14) }, () => pieces[random(pieces.length)]).join('');
      const want = text.replace(plain, by);
      if (want !== text) hits++;
      assert.equal(cut(text), want, JSON.stringify(text));
    }
    assert.ok(hits > 500, `only ${hits} texts had something to cut`);
  });
}

t('256 characters of base64 keep what looks like private data, and still lose a key', () => {
  const base64 = (length: number) => ('/4111111111111111/' + 'Zm9v'.repeat(100)).slice(0, length);
  const through = (text: string) => (filter.filterEvery({ file: text }).result as { file: string }).file;
  assert.equal(through(base64(256)), base64(256));
  assert.match(through(base64(255)), /CARD_REDACTED/);
  assert.match(through(base64(300) + ' '), /CARD_REDACTED/); // a space: not base64
  assert.match(through(base64(300) + '/AKIAABCDEFGHIJKLMNOP/'), /AWS_KEY_REDACTED/);
});
t('digits only: no social security number in structured data, still one in text', () => {
  const { result } = filter.filterResult({ content: [{ type: 'text', text: '123456789' }], structuredContent: { order: '123456789', list: ['123456789'], ssn: '123-45-6789', card: '4111111111111111' } });
  assert.deepEqual(result, { content: [{ type: 'text', text: '[SSN_REDACTED]' }],
    structuredContent: { order: '123456789', list: ['123456789'], ssn: '[SSN_REDACTED]', card: '[CARD_REDACTED]' } });
});

console.log(`${passed}/${passed + failed} filter tests passed`);
process.exit(failed ? 1 : 0);
