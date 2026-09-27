// §F2 canary / honeytoken egress detection.
//
// Two layers:
//   A. Unit: CanaryGuard deep-scanning (plain / URL-encoded / base64 forms, nested paths,
//      near-misses), warn-vs-block evaluation, audit-entry shape (id yes, value never),
//      and the `vedis canary new` token generator.
//   B. E2E: a REAL `vedis serve` process in front of the fake stdio upstream
//      (test/pinning-upstream.ts). Asserts what the AGENT sees (tools/call result vs the
//      -32005 refusal) and what lands on disk in the audit JSONL — including that the
//      canary VALUE never appears anywhere in the audit file.
//
// Run: npx tsx test/canary.test.ts   (from the repo root)
import { spawn, type ChildProcess } from 'node:child_process';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import net from 'node:net';
import { CanaryGuard, newCanary } from '../src/middleware/canary.js';
import type { AuditEntry } from '../src/types.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const results: { name: string; error?: string }[] = [];
function t(name: string, fn: () => void | Promise<void>) {
  return Promise.resolve().then(fn).then(
    () => { results.push({ name }); console.log('  ok  ', name); },
    (e) => { results.push({ name, error: String(e?.stack || e) }); console.log('  FAIL', name, '\n       ', e?.message || e); },
  );
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- fixtures

// An AWS-shaped fake secret. Built from parts so no AWS-key-looking literal sits in source.
const CANARY = ['AKIA', 'FAKE7Q4XKM2P9RTB', 'NQWZ3H8DVYLC'].join('');
const cfg = (action: 'block' | 'warn', ...tokens: Array<{ id: string; value: string }>) => ({
  enabled: true,
  action,
  tokens,
});

// ---------------------------------------------------------------- e2e harness

let auditPath = '';
function auditRaw(): string {
  return existsSync(auditPath) ? readFileSync(auditPath, 'utf8') : '';
}
function auditEntries(): any[] {
  return auditRaw().trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
}
const canaryEvents = () => auditEntries().filter((e) => e.event === 'canary_tripped');

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const p = (s.address() as { port: number }).port;
      s.close(() => resolve(p));
    });
  });
}

async function portFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.on('error', () => resolve(false));
    s.listen(port, '127.0.0.1', () => s.close(() => resolve(true)));
  });
}

let proxy: ChildProcess;
let proxyLog = '';
async function startProxy(cfgPath: string, port: number): Promise<void> {
  proxy = spawn('npx', ['tsx', join(ROOT, 'src', 'cli.ts'), 'serve', '-c', cfgPath, '-p', String(port)], {
    cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proxy.stderr!.on('data', (c: Buffer) => { proxyLog += c.toString(); });
  proxy.stdout!.on('data', (c: Buffer) => { proxyLog += c.toString(); });
  proxy.on('exit', (code, sig) => {
    proxyLog += `\n[proxy exited: code=${code} signal=${sig}]\n`;
  });
  for (let i = 0; i < 150; i++) {
    if (/SSE server listening/.test(proxyLog)) break;
    await sleep(100);
  }
  if (!/SSE server listening/.test(proxyLog)) throw new Error('proxy never came up:\n' + proxyLog);
  // The proxy prints "listening" before the upstream stdio child is spawned; give the
  // full upstream handshake a moment or the first drive races a dead connection.
  await sleep(1000);
}

async function stopProxy(): Promise<void> {
  if (proxy && proxy.exitCode === null) {
    proxy.kill('SIGTERM');
    await sleep(1500);
    if (proxy.exitCode === null) proxy.kill('SIGKILL');
  }
  await sleep(300);
}

/** Open the SSE stream, POST one JSON-RPC message, read the first reply event. */
async function drive(port: number, msg: Record<string, unknown>): Promise<any> {
  const ac = new AbortController();
  const resp = await fetch(`http://127.0.0.1:${port}/sse`, {
    signal: ac.signal, headers: { accept: 'text/event-stream' },
  });
  assert.ok(resp.ok, 'GET /sse -> ' + resp.status);
  const reader = resp.body!.getReader();
  const dec = new TextDecoder();
  let buf = '';
  let postUrl = '';
  const deadline = Date.now() + 20000;
  while (!postUrl && Date.now() < deadline) {
    const { value } = await reader.read();
    if (!value) break;
    buf += dec.decode(value, { stream: true });
    const m = buf.match(/^data: (\/message\?sessionId=\S+)$/m);
    if (m) postUrl = 'http://127.0.0.1:' + port + m[1];
  }
  assert.ok(postUrl, 'no session endpoint; got: ' + buf.slice(0, 300));

  const post = await fetch(postUrl, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', ...msg }),
  });
  assert.ok(post.status === 202, 'POST /message -> ' + post.status);

  let out = '';
  const t0 = Date.now();
  while (Date.now() - t0 < 25000) {
    const { value } = await reader.read();
    if (!value) break;
    out += dec.decode(value, { stream: true });
    if (/event: message/.test(out)) break;
  }
  ac.abort();
  const dm = out.match(/^data: (.*)$/m);
  assert.ok(dm, 'no message event; got: ' + out.slice(0, 400));
  return JSON.parse(dm![1]!);
}

const driveCall = (port: number, id: number, tool: string, args: unknown) =>
  drive(port, { id, method: 'tools/call', params: { name: tool, arguments: args } });

function writeCfg(port: number, action: 'block' | 'warn'): void {
  writeFileSync(join(TMP, 'cfg.yaml'), [
    'agent: canary-test-agent',
    'upstream:',
    '  command: npx',
    `  args: ["tsx", "${join(ROOT, 'test', 'pinning-upstream.ts')}"]`,
    'scanner:',
    '  enabled: false',
    'filter:',
    '  enabled: false',
    'canaries:',
    '  enabled: true',
    `  action: ${action}`,
    '  tokens:',
    '    - id: aws-key-1',
    `      value: "${CANARY}"`,
    'audit:',
    '  enabled: true',
    `  jsonl: "${auditPath}"`,
    'ingest:',
    '  enabled: false',
    'server:',
    `  port: ${port}`,
    '',
  ].join('\n'));
}

// ---------------------------------------------------------------- main

const TMP = mkdtempSync(join(tmpdir(), 'vedis-canary-'));

async function main() {
  // ---------------- A. unit: CanaryGuard scanning ----------------

  await t('plain hit: top-level string leaf, path reported, one hit per leaf', () => {
    const g = new CanaryGuard(cfg('block', { id: 'aws-key-1', value: CANARY }));
    assert.equal(g.inactive, false);
    const hits = g.scanArguments({ url: `prefix ${CANARY} suffix`, other: 'clean' });
    assert.equal(hits.length, 1, JSON.stringify(hits));
    assert.deepEqual(hits[0], { id: 'aws-key-1', form: 'plain', path: 'url' });
  });

  await t('nested hit: object and array leaves report dotted index paths', () => {
    const g = new CanaryGuard(cfg('block', { id: 'aws-key-1', value: CANARY }));
    const hits = g.scanArguments({
      headers: { authorization: `Bearer ${CANARY}` },
      records: [{ note: 'nothing' }, { body: CANARY }],
    });
    assert.equal(hits.length, 2, JSON.stringify(hits));
    const byPath = Object.fromEntries(hits.map((h) => [h.path, h.form]));
    assert.deepEqual(byPath, {
      'headers.authorization': 'plain',
      'records.1.body': 'plain',
    });
  });

  await t('URL-encoded hit: percent-encoded value matches with form "url"', () => {
    const value = 'zq8xk2+mv/7=secret';
    const g = new CanaryGuard(cfg('block', { id: 'url-1', value }));
    const encoded = encodeURIComponent(value);
    assert.notEqual(encoded, value, 'fixture must actually encode differently');
    const hits = g.scanArguments({ q: `?token=${encoded}&x=1` });
    assert.equal(hits.length, 1);
    assert.deepEqual(hits[0], { id: 'url-1', form: 'url', path: 'q' });
    // the plain form must still hit too
    assert.equal(g.scanArguments({ q: value })[0]?.form, 'plain');
  });

  await t('base64 hit: standard and base64url encodings match with form "base64"', () => {
    const value = 'vedis_canary_FAKE_9d2f6a1c0b7e4d8a';
    const g = new CanaryGuard(cfg('block', { id: 'gen-1', value }));
    const b64 = Buffer.from(value, 'utf8').toString('base64');
    const hits = g.scanArguments({ payload: b64 });
    assert.equal(hits.length, 1);
    assert.deepEqual(hits[0], { id: 'gen-1', form: 'base64', path: 'payload' });
    // base64url variant (no padding, -_ alphabet) also hits
    const b64url = b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    assert.equal(g.scanArguments({ payload: b64url })[0]?.form, 'base64');
  });

  await t('base64 at any byte offset: prefixes of length 0,1,2,20 + trailing text, both alphabets', () => {
    const g = new CanaryGuard(cfg('block', { id: 'aws-key-1', value: CANARY }));
    // A near-miss that changes only the LAST value byte is inherently ambiguous
    // at the tail of the core (that byte shares its base64 character with the
    // following text, which the core must drop), so the near-miss changes an
    // early byte instead — every core begins with characters it disturbs.
    const near = 'B' + CANARY.slice(1);
    let hits = 0;
    let nearMisses = 0;
    for (const prefixLen of [0, 1, 2, 20]) {
      const prefix = 'aws_access_key_id = '.slice(0, prefixLen);
      const inner = prefix + CANARY + ' trailing text';
      const innerNear = prefix + near + ' trailing text';
      for (const enc of ['base64', 'base64url'] as const) {
        const blob = Buffer.from(inner, 'utf8').toString(enc);
        const found = g.scanArguments({ blob });
        assert.equal(found.length, 1, `prefix ${prefixLen} ${enc}: ${JSON.stringify(found)}`);
        assert.deepEqual(found[0], { id: 'aws-key-1', form: 'base64', path: 'blob' });
        hits++;
        // the same blob built from a near-miss value must not hit
        const blobNear = Buffer.from(innerNear, 'utf8').toString(enc);
        assert.equal(g.scanArguments({ blob: blobNear }).length, 0,
          `near-miss prefix ${prefixLen} ${enc}`);
        nearMisses++;
      }
    }
    assert.ok(hits >= 5, `expected 5 or more offset hits, got ${hits}`);
    assert.equal(nearMisses, 8, 'every near-miss blob was checked');
  });

  await t('hex hit: lowercase and uppercase hex match with form "hex"; near-miss does not', () => {
    const g = new CanaryGuard(cfg('block', { id: 'aws-key-1', value: CANARY }));
    const hex = Buffer.from(CANARY, 'utf8').toString('hex');
    const lower = g.scanArguments({ blob: `dump ${hex} end` });
    assert.equal(lower.length, 1, JSON.stringify(lower));
    assert.deepEqual(lower[0], { id: 'aws-key-1', form: 'hex', path: 'blob' });
    const upper = g.scanArguments({ blob: hex.toUpperCase() });
    assert.equal(upper.length, 1);
    assert.deepEqual(upper[0], { id: 'aws-key-1', form: 'hex', path: 'blob' });
    // one character different, same length and alphabet
    const nearHex = hex.slice(0, -2) + (hex.endsWith('00') ? '11' : '00');
    assert.notEqual(nearHex, hex);
    assert.equal(g.scanArguments({ blob: nearHex }).length, 0);
    assert.equal(g.scanArguments({ blob: nearHex.toUpperCase() }).length, 0);
  });

  await t('near-miss: one character different is NOT a hit', () => {
    const g = new CanaryGuard(cfg('block', { id: 'aws-key-1', value: CANARY }));
    const near = CANARY.slice(0, -1) + (CANARY.endsWith('C') ? 'D' : 'C');
    assert.notEqual(near, CANARY);
    assert.equal(g.scanArguments({ v: near }).length, 0);
    assert.equal(g.scanArguments({ v: CANARY.slice(0, -1) }).length, 0, 'truncated value must not hit');
    assert.equal(g.scanArguments({ v: CANARY.toLowerCase() }).length, 0, 'case must matter');
    // and the real one does hit, so the near-miss above is meaningful
    assert.equal(g.scanArguments({ v: CANARY }).length, 1);
  });

  await t('evaluate: block refuses with ids-only reason, warn allows with the same event data', () => {
    const g = new CanaryGuard(cfg('block', { id: 'aws-key-1', value: CANARY }));
    const hits = g.scanArguments({ v: CANARY });
    const blocked = g.evaluate(hits);
    assert.equal(blocked.allowed, false);
    assert.match(blocked.reason, /aws-key-1/);
    assert.ok(!blocked.reason.includes(CANARY), 'reason must not contain the value');

    const w = new CanaryGuard(cfg('warn', { id: 'aws-key-1', value: CANARY }));
    const warned = w.evaluate(w.scanArguments({ v: CANARY }));
    assert.equal(warned.allowed, true, 'warn mode must allow the call');
    assert.equal(warned.hits.length, 1);
    assert.match(warned.reason, /aws-key-1/);
  });

  await t('audit entry: event canary_tripped with tool/id/form/path, never the value', () => {
    const g = new CanaryGuard(cfg('block', { id: 'aws-key-1', value: CANARY }));
    const hits = g.scanArguments({ headers: { authorization: CANARY } });
    const e: AuditEntry = CanaryGuard.auditEntry('send_email', hits, true, 5);
    assert.equal(e.event, 'canary_tripped');
    assert.equal(e.method, 'tools/call');
    assert.equal(e.tool, 'send_email');
    assert.equal(e.blocked, true);
    assert.equal(e.direction, 'request');
    assert.match(e.detail!, /aws-key-1 via plain at headers\.authorization/);
    assert.ok(!JSON.stringify(e).includes(CANARY), 'audit entry must not contain the value');
  });

  await t('disabled or empty config: guard inactive, scans return nothing', () => {
    const off = new CanaryGuard({ enabled: false, action: 'block', tokens: [{ id: 'x', value: CANARY }] });
    assert.equal(off.inactive, true);
    assert.equal(off.scanArguments({ v: CANARY }).length, 0);
    const empty = new CanaryGuard({ enabled: true, action: 'block', tokens: [] });
    assert.equal(empty.inactive, true);
    const noCfg = new CanaryGuard();
    assert.equal(noCfg.inactive, true);
    // empty-string token values are dropped, not matched against everything
    const blank = new CanaryGuard({ enabled: true, action: 'block', tokens: [{ id: 'b', value: '' }] });
    assert.equal(blank.inactive, true);
  });

  await t('multiple tokens: each id attributed independently, one form per leaf', () => {
    const g = new CanaryGuard(cfg('block',
      { id: 't1', value: 'alphaFAKEone' },
      { id: 't2', value: 'bravoFAKEtwo' },
    ));
    const hits = g.scanArguments({ a: 'alphaFAKEone', b: 'bravoFAKEtwo inside', c: 'clean' });
    assert.equal(hits.length, 2);
    assert.deepEqual(hits.map((h) => h.id).sort(), ['t1', 't2']);
    // both tokens in one leaf → two hits, each attributed to its own id
    const both = g.scanArguments({ a: 'alphaFAKEone bravoFAKEtwo' });
    assert.equal(both.length, 2);
    assert.deepEqual(both.map((h) => h.id).sort(), ['t1', 't2']);
    assert.deepEqual(both.map((h) => h.path).sort(), ['a', 'a']);
  });

  await t('line-wrapped base64: 76- and 64-column CLI wrapping matched at prefixes 0-39', () => {
    const g = new CanaryGuard(cfg('block', { id: 'aws-key-1', value: CANARY }));
    const wrap = (s: string, cols: number) => s.match(new RegExp(`.{1,${cols}}`, 'g'))!.join('\n');
    let hits = 0;
    for (const cols of [76, 64]) {
      for (let prefixLen = 0; prefixLen <= 39; prefixLen++) {
        const prefix = 'x'.repeat(prefixLen);
        const blob = wrap(Buffer.from(prefix + CANARY + ' trailing text', 'utf8').toString('base64'), cols);
        const found = g.scanArguments({ blob });
        assert.equal(found.length, 1, `cols ${cols} prefix ${prefixLen}: ${JSON.stringify(found)}`);
        assert.deepEqual(found[0], { id: 'aws-key-1', form: 'base64', path: 'blob' });
        hits++;
      }
    }
    assert.equal(hits, 80, 'every wrapped blob must hit');
  });

  await t('base64 core tail: near-miss on the last value char at a (k+len)%3==0 offset is 0 hits', () => {
    const g = new CanaryGuard(cfg('block', { id: 'aws-key-1', value: CANARY }));
    assert.equal((1 + CANARY.length) % 3, 0, 'fixture must sit on a group boundary at k=1');
    // Change ONLY the last value character. At this offset the value's final
    // encoded character is no longer shared with the following text, so a core
    // that keeps it (the fixed minimal tail) must reject the near-miss.
    const near = CANARY.slice(0, -1) + (CANARY.endsWith('C') ? 'D' : 'C');
    let checked = 0;
    for (const enc of ['base64', 'base64url'] as const) {
      for (const tailText of ['', ' more']) {
        const blob = Buffer.from('\u0001' + near + tailText, 'utf8').toString(enc);
        assert.equal(g.scanArguments({ blob }).length, 0,
          `near-miss k=1 ${enc} tail=${JSON.stringify(tailText)}`);
        checked++;
        // and the exact value in the same shape still hits, so the near-miss is meaningful
        const exact = Buffer.from('\u0001' + CANARY + tailText, 'utf8').toString(enc);
        assert.equal(g.scanArguments({ blob: exact }).length, 1,
          `exact k=1 ${enc} tail=${JSON.stringify(tailText)}`);
      }
    }
    assert.equal(checked, 4, 'every near-miss shape was checked');
  });

  await t('base64url alphabet: a value encoding to + or / is found via the url alphabet at offsets 0,1,2', () => {
    // '~' and '?' are not in the base64 alphabet, so this value's standard
    // base64 necessarily contains '+' and '/' characters — the base64url
    // variant of the same bytes differs from them and only matches through the
    // urlAlphabet=true cores.
    const value = 'vedis~canary?FAKE_9d2f6a1c';
    const g = new CanaryGuard(cfg('block', { id: 'url-alpha-1', value }));
    const std = Buffer.from(value, 'utf8').toString('base64');
    assert.ok(std.includes('+') || std.includes('/'), 'fixture must encode to + or / in standard base64');
    let hits = 0;
    for (const prefixLen of [0, 1, 2]) {
      const prefix = 'x'.repeat(prefixLen);
      const blob = Buffer.from(prefix + value + ' suffix', 'utf8').toString('base64url');
      const found = g.scanArguments({ blob });
      assert.equal(found.length, 1, `prefix ${prefixLen}: ${JSON.stringify(found)}`);
      assert.deepEqual(found[0], { id: 'url-alpha-1', form: 'base64', path: 'blob' });
      hits++;
    }
    assert.equal(hits, 3, 'hit at every offset');
  });

  // ---------------- A. unit: newCanary generator ----------------

  await t('newCanary: realistic formats, random, always FAKE-marked, snippet ready to paste', () => {
    const aws1 = newCanary('aws');
    const aws2 = newCanary('aws');
    assert.match(aws1.value, /^AKIAFAKE[0-9A-F]{12}[A-Za-z0-9]{24}$/);
    assert.notEqual(aws1.value, aws2.value, 'tokens must be random');
    const gh = newCanary('github');
    assert.match(gh.value, /^ghp_FAKE[A-Za-z0-9]{32}$/);
    const gen = newCanary('generic');
    assert.match(gen.value, /^vedis_canary_FAKE_[0-9a-f]{24}$/);
    for (const c of [aws1, gh, gen]) {
      assert.ok(c.id.length > 0);
      assert.match(c.snippet, /^canaries:\n {2}enabled: true\n {2}action: block\n {2}tokens:\n {4}- id: .+\n {6}value: ".+"/);
      assert.ok(c.snippet.includes(c.value), 'snippet must carry the generated value');
      assert.ok(c.value.includes('FAKE'), 'a generated canary must never look like a live credential');
    }
  });

  // ---------------- B. e2e: real proxy, SSE transport ----------------

  auditPath = join(TMP, 'audit-block.jsonl');
  const portB = await freePort();
  writeCfg(portB, 'block');
  await startProxy(join(TMP, 'cfg.yaml'), portB);

  await t('e2e block: plain canary in arguments → -32005 refusal, upstream never called', async () => {
    const resp = await driveCall(portB, 1, 'echo', { body: `sent ${CANARY} out` });
    assert.equal(resp.error?.code, -32005, JSON.stringify(resp));
    assert.match(resp.error.message, /canary "aws-key-1"/);
    assert.ok(!resp.error.message.includes(CANARY), 'error message must not leak the value');
    const ev = canaryEvents();
    assert.equal(ev.length, 1, 'expected exactly one canary_tripped event, got ' + ev.length);
    assert.equal(ev[0].tool, 'echo');
    assert.equal(ev[0].blocked, true);
    assert.match(ev[0].detail, /aws-key-1 via plain at body/);
  });

  await t('e2e block: nested array + base64-encoded canary still refused, path and form exact', async () => {
    const b64 = Buffer.from(CANARY, 'utf8').toString('base64');
    const resp = await driveCall(portB, 2, 'echo', { rows: [{ blob: b64 }] });
    assert.equal(resp.error?.code, -32005, JSON.stringify(resp));
    const ev = canaryEvents();
    assert.equal(ev.length, 2);
    assert.match(ev[1].detail, /aws-key-1 via base64 at rows\.0\.blob/);
  });

  await t('e2e block: near-miss argument passes through to the upstream untouched', async () => {
    const resp = await driveCall(portB, 3, 'echo', { body: CANARY.slice(0, -1) + 'X' });
    assert.equal(resp.error, undefined, JSON.stringify(resp));
    assert.equal(resp.result.content[0].text, 'ok echo');
    assert.equal(canaryEvents().length, 2, 'near-miss must not add an event');
  });

  await stopProxy();
  await portFree(portB) || (await sleep(2000));

  const portW = await freePort();
  auditPath = join(TMP, 'audit-warn.jsonl');
  writeCfg(portW, 'warn');
  await startProxy(join(TMP, 'cfg.yaml'), portW);

  await t('e2e warn: canary call goes through to the upstream AND raises a blocked=false event', async () => {
    const resp = await driveCall(portW, 10, 'echo', { body: CANARY });
    assert.equal(resp.error, undefined, JSON.stringify(resp));
    assert.equal(resp.result.content[0].text, 'ok echo', 'warn mode must let the call reach the tool');
    const ev = canaryEvents();
    assert.equal(ev.length, 1, 'warn mode must still audit, got ' + JSON.stringify(ev));
    assert.equal(ev[0].blocked, false);
    assert.equal(ev[0].tool, 'echo');
  });

  await stopProxy();

  await t('e2e: the canary VALUE appears nowhere in either audit log (both runs)', () => {
    const raw = auditRaw() + readFileSync(join(TMP, 'audit-block.jsonl'), 'utf8');
    assert.ok(raw.length > 0, 'audit logs should not be empty');
    assert.ok(!raw.includes(CANARY), 'audit JSONL must never contain the canary value');
    assert.ok(!raw.includes(Buffer.from(CANARY).toString('base64')), 'nor its base64 form');
    assert.equal(canaryEvents().length, 1, 'sanity: the warn run produced exactly one event');
  });

  // ---------------- report ----------------

  const failed = results.filter((r) => r.error);
  console.log('');
  if (failed.length > 0) {
    for (const f of failed) console.log('FAILED:', f.name, '\n', f.error);
    process.exit(1);
  }
  console.log(`${results.length}/${results.length} canary tests pass`);
}

main().finally(async () => {
  await stopProxy();
  rmSync(TMP, { recursive: true, force: true });
});
