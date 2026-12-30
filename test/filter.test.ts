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

// Ordinary answers that have to arrive as they are. Every line is one of them.
const wrapped = (length: number, width: number, end = '\n') => randomBase64(length).match(new RegExp(`.{1,${width}}`, 'g'))!.join(end);
function randomBase64(length: number): string {
  const all = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  return Array.from({ length }, () => all[random(64)]).join('');
}
const ORDINARY = `Wed Dec 30 10:21:00 2026 +0800
2026-12-30T10:21:00+0800
2026-12-30 10:21:00 +1300 1234) const a = 1;
2026-12-30T10:21:00.123456+0530 started
(UTC+0800)
@@ -1200,7 +1200,9 @@ function a() {
@@ -12000,70 +12000,90 @@
+1.23 4.56 7.89
+12.50 13.75 14.20 15.10
the sum is 100+12345678
123456789 bytes
123456789 rows in 12 ms
Content-Length: 123456789
{"size":123456789,"ok":true}
size=123456789
file_size: 123456789
"fileSize": 123456789
Total: 123456789
123456789B
123456789 KiB
took 123456789 ns
-rw-r--r--. 1 tom tom 123456789 Dec 30 10:21 film.mp4
Singapore is at 1.352083, 103.819836
pi is 3.141592653589793 and 0.123456789
1767061260.123456789
12345.6789 is the ratio
const token = getAuthToken();
let password = await readPassword();
token = get_token(user)
token = os.getenv("API_TOKEN")
token: process.env.API_TOKEN,
apiKey: config.auth.apiKey,
token = self.settings.password
token: this.session.token;
token: Optional[str] = None
token: Promise<string>;
token: undefined,
token: required
token=\${DB_PASSWORD}
token=$DB_PASSWORD
token: <your-token>
token: string | null
token: string|undefined;
100\n200\n3000
550e8400-e29b-41d4-a716-446655440000
order 1234-567-89012
version 10.2.3.4567
v1.234.567.8901`.split('\n').map((l) => l.replace(/\\n/g, '\n'));
const PRIVATE: [string, string][] = `+6591234567|6591234567
+65 9123 4567|9123 4567
call +65 9123 4567 2 times|9123 4567
+65-9123-4567|9123-4567
(+65) 9123 4567|9123 4567
Tel:+6591234567.|6591234567
tel+6591234567|6591234567
+1 (555) 123-4567|123-4567
+1 555.123.4567|123.4567
+1-555-123-4567|123-4567
+1 555 - 123 - 4567|4567
+44 (0)20 7946 0958|7946 0958
+44 20 7946 0958|7946 0958
+33 1 23 45 67 89|23 45 67 89
+49 30 901820|901820
+852 2123 4567 2026-12-30|2123 4567
+86 138 0013 8000|0013 8000
+91 98765 43210|98765
+65 9123 4567, +65 8123 9999|8123 9999
+65\u00a09123\u00a04567|4567
at 10:21 call +1 555 123 4567|123 4567
call at 10:21 +65 9123 4567|9123 4567
10:21:00 +6591234567|6591234567
(555) 123-4567|123-4567
account 123456789|123456789
account: 123456789|123456789
Tom Tan 123456789 MS 39201|123456789
Tom Tan 123456789 B Street|123456789
123456789 Main Street|123456789
555-123-4567|123-4567
555.123.4567|123.4567
1-800-555-1234|555-1234
123-45-6789|45-6789
ssn 123456789|123456789
123.45.6789|45.6789
his number is 123456789.|123456789
123-456789|456789
ID 123456789 for the file|123456789
4111111111111111|4111111111111111
5500005555555559 bytes|5500005555555559
a.person@example.com|person@
password=hunter2hunter|hunter2
password: Summer(2026)!|Summer
password: "Summer(2026)"|Summer
password=letmein.please|letmein
password = 'getAuthToken();'|getAuth
token: "process.env.API_TOKEN"|process
token=abcdefgh12345678;|abcdefgh
token: MTk4NjIyNDgz.Cl2FMQ.ZnCjm1XVW7vRze4b7Cq4se7kKWs|Cl2FMQ
token=data.9f8a7b6c5d4e.3f2a1b|9f8a7b6c
password=$ecretPass1|ecretPass
password=letmein(now)|letmein
password: letmein()|letmein
passwd=letmein()|letmein
db_password=letmein(now)|letmein
PASSWORD=$ABCDEFGH|ABCDEFGH
passwd = $ABCDEFGH;|ABCDEFGH
password=<hunter-two>|hunter
password=data.hunterhunter|hunterhunter
password: config.SuperSecretValue|SuperSecret
password: undefined,|undefined
password=\${DB_PASSWORD}|DB_PASSWORD
secret: correcthorse|correcthorse
api_key: 9f8a7b6c5d4e3f2a1b|9f8a7b6c
apikey=K9(x)zzzzzzz|zzzz
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY|wJalr
AKIAABCDEFGHIJKLMNOP|AKIA
ghp_abcdefghijklmnopqrstuvwxyz0123456789|ghp_
postgres://tom:pw@db/x|tom
10.1.2.3|10.1.2.3`.split('\n').map((l) => l.split('|') as [string, string]);
t(`${ORDINARY.length} ordinary answers arrive as they are`, () => {
  const changed = ORDINARY.filter((x) => cut(x) !== x || cut(`before\n${x}\nafter`) !== `before\n${x}\nafter`);
  if (changed.length) throw new Error(`${changed.length} of ${ORDINARY.length} changed: ${JSON.stringify(changed)}`);
});
t(`${PRIVATE.length} numbers and secrets are hidden`, () => {
  const left = PRIVATE.filter(([x, secret]) => cut(x).includes(secret) || cut(`before\n${x}\nafter`).includes(secret) || !cut(x).includes('REDACTED'));
  if (left.length) throw new Error(`${left.length} of ${PRIVATE.length} still there: ${JSON.stringify(left.map(([x]) => x))}`);
});
t('files written as text: 400 of them arrive as they are, a key and what stands around them is still hidden', () => {
  const PHONE = '+6591234567', GOOGLE = 'AIzaSyA1234567890abcdefghijklmnopqrstuv';
  const kinds: ((bytes: string) => string)[] = [
    (b) => `data:image/png;base64,${b}==`, (b) => `![a](data:image/svg+xml;charset=utf-8;base64,${b})`,
    (b) => `-----BEGIN CERTIFICATE-----\n${b.match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----`,
    (b) => JSON.stringify({ file: b.match(/.{1,76}/g)!.join('\r\n') }),
  ];
  let changed = 0, lost = 0;
  for (let i = 0; i < 400; i++) {
    const bytes = randomBase64(10) + GOOGLE + randomBase64(651) + `/${PHONE}/4111111111111111/` + randomBase64(700);
    const text = kinds[i % 4](bytes);
    if (cut(text) !== text) changed++;
    const both = cut(`mail a.person@example.com ${text} call ${PHONE}`);
    if (both !== `mail [EMAIL_REDACTED] ${text} call [PHONE_REDACTED]`) lost++;
  }
  assert.deepEqual({ changed, lost }, { changed: 0, lost: 0 });
  for (const kind of kinds) assert.match(cut(kind(randomBase64(64 * 4) + '/AKIAABCDEFGHIJKLMNOP/' + randomBase64(200))), /AWS_KEY_REDACTED/);
  const rows = Array.from({ length: 5 }, () => randomBase64(76));
  for (const end of ['\n', '\r\n']) {
    assert.match(cut([...rows, GOOGLE].join(end)), /GOOGLE_KEY_REDACTED/); // on a line of its own
    assert.match(cut(JSON.stringify([...rows, GOOGLE].join(end))), /GOOGLE_KEY_REDACTED/);
  }
  assert.match(cut(`https://example.com/a/long/way/to/the/map/${GOOGLE}`), /GOOGLE_KEY_REDACTED/);
});
t('20 MB in one line: a picture and a long run of letters arrive as they are, a key after them is still hidden', () => {
  const long = 'b'.repeat(20 * 1024 * 1024);
  for (const text of [long, `data:image/png;base64,${long}+6591234567/${long.slice(0, 5000)}`, `${'b'.repeat(76)}\n`.repeat(270_000)]) {
    assert.equal(cut(text) === text, true);
    const out = cut(`${text}\n key AKIAIOSFODNN7EXAMPL2 +6591234567 `);
    assert.equal(out.length < text.length + 60 && /AWS_KEY_REDACTED/.test(out) && /PHONE_REDACTED/.test(out), true);
  }
});
t('two long lines are no file yet; 5000 numbers in one text are all hidden, and what is between them stays', () => {
  const line = `${'b'.repeat(76)}\n`;
  assert.equal(cut(`${line}${line}+6591234567`), `${line}${line}[PHONE_REDACTED]`);
  const list = (what: string) => Array.from({ length: 5000 }, (_, i) => `row ${i}: ${what};`).join('\n');
  assert.equal(cut(list('+6591234567')) === list('[PHONE_REDACTED]'), true);
});
t('a list of numbers is not a file', () => {
  const list = Array.from({ length: 200 }, (_, i) => `+65912${String(34567 + i)}`).join('\n');
  assert.equal(cut(list).match(/PHONE_REDACTED/g)?.length, 200);
  assert.doesNotMatch(cut(list), /\d/);
});
for (const x of ['+1', '+1 ', '+1.', '+(', '123456789', '123456789 ', 'data:', 'data:a;', 'data:a/b;base64,', 'A'.repeat(60) + '\n', 'A'.repeat(59) + '\n', 'A\n', 'token=a(', 'token=a.', 'token=$A', 'token=this.', '-rw-r--r--', '10:21:00 +']) {
  t(`2 MB of ${JSON.stringify(x.slice(0, 20))} in time`, () => {
    const from = performance.now(); cut(x.repeat(2_000_000 / x.length)); const ms = performance.now() - from;
    if (ms > 2000) throw new Error(`${ms.toFixed(0)} ms`);
  });
}

console.log(`${passed}/${passed + failed} filter tests passed`);
process.exit(failed ? 1 : 0);
