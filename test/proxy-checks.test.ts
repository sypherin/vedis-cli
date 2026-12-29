// What gets past the proxy, over stdio and over `serve`: the same cases against the real command, with a
// stand-in tool server and a stand-in AI service. Both listen on 127.0.0.1 only.
// Run: npx tsx test/proxy-checks.test.ts
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AuditLogger } from '../src/middleware/audit.js';
import { cutSpans } from '../src/proxy/guard.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'vedis-checks-'));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until<T>(get: () => T | undefined | false, what: string, ms = 8000): Promise<T> {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(20)) { const v = get(); if (v) return v; }
  throw new Error(`waited in vain for ${what}`);
}

// Stand-in AI: the item's own words pick the verdict.
const ai = createServer((req, res) => {
  let b = '';
  req.on('data', (d) => (b += d));
  req.on('end', () => {
    const say = (verdict: string, redactions: string[] = []) => res.end(JSON.stringify({ verdict, threats: [], redactions, reasoning: '' }));
    if (b.includes('AIDOWN')) return void res.writeHead(502).end('{}');
    if (b.includes('EVIL')) return say('block');
    if (b.includes('HIDEME')) return say('redact', ['HIDEME']);
    if (b.includes('NOTFOUND')) return say('redact', ['somebody else']);
    say('allow');
  });
});
await new Promise<void>((r) => ai.listen(0, '127.0.0.1', r));
const aiUrl = `http://127.0.0.1:${(ai.address() as AddressInfo).port}`;

interface Proxy { out: any[]; screen: () => string; audit: () => any[]; send: (raw: string) => Promise<void>; alive: () => boolean; stop: () => void }

let n = 0;
async function start(kind: 'stdio' | 'serve', token = 'token: t'): Promise<Proxy> {
  const jsonl = join(dir, `audit${++n}.jsonl`);
  const cfg = join(dir, `config${n}.yaml`);
  let port = 0;
  if (kind === 'serve') {
    const s = createServer();
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
    port = (s.address() as AddressInfo).port;
    await new Promise((r) => s.close(r));
  }
  writeFileSync(cfg, `upstream:
  command: ${process.execPath}
  args: ["--import", "tsx", "${join(ROOT, 'test', 'proxy-checks-upstream.ts')}"]
scanner: { enabled: true }
policy: { tools: { denied: [forbidden] } }
filter: { enabled: true }
audit: { enabled: true, jsonl: "${jsonl}" }
brain: { enabled: true, url: "${aiUrl}", mode: all, ${token} }
server: { port: ${port}, host: 127.0.0.1 }
`);
  let log = '';
  const child: ChildProcess = spawn(process.execPath, ['--import', 'tsx', join(ROOT, 'src', 'cli.ts'), ...(kind === 'serve' ? ['serve', '-p', String(port)] : ['proxy']), '-c', cfg], { cwd: ROOT });
  process.once('exit', () => child.kill('SIGKILL')); // also when a test run breaks off
  const out: any[] = [];
  const lines = (take: (line: string) => void) => { let b = ''; return (c: Buffer | string) => { b += c; const l = b.split('\n'); b = l.pop()!; l.forEach(take); }; };
  child.stderr!.on('data', (c) => { log += c; });
  const p: Proxy = {
    out, screen: () => log, alive: () => child.exitCode === null, stop: () => { child.kill('SIGKILL'); },
    audit: () => readFileSync(jsonl, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)),
    send: async (raw) => { child.stdin!.write(raw + '\n'); },
  };
  if (kind === 'stdio') {
    child.stdin!.on('error', () => {}); // a dead proxy is reported by the test, not by a crash here
    child.stdout!.on('data', lines((l) => out.push(JSON.parse(l))));
    await until(() => /Scanner:/.test(log), 'the proxy to start');
  } else {
    await until(() => /listening/.test(log), 'the proxy to start');
    const stream = await fetch(`http://127.0.0.1:${port}/sse`);
    let post = '';
    const take = lines((l) => { if (/^data: \/message/.test(l)) post = l.slice(6); else if (/^data: [[{]/.test(l)) out.push(JSON.parse(l.slice(6))); });
    void (async () => { const dec = new TextDecoder(); for await (const c of stream.body!) take(dec.decode(c as Uint8Array, { stream: true })); })().catch(() => {});
    await until(() => post, 'the session');
    p.send = async (raw) => { await fetch(`http://127.0.0.1:${port}${post}`, { method: 'POST', body: raw }).catch(() => {}); };
  }
  return p;
}

let passed = 0, failed = 0;
async function t(name: string, fn: () => void | Promise<void>) {
  try { await fn(); passed++; console.log(`  ok   ${name}`); } catch (e) { failed++; console.log(`  FAIL ${name}: ${(e as Error).message.split('\n')[0]}`); }
}
const call = (id: unknown, name: unknown, args: object = {}) => JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });

for (const kind of ['stdio', 'serve'] as const) {
  let p = await start(kind);
  let id = 0;
  /** Call a tool, wait for its answer and for whatever else it sent; returns everything the client got. */
  const use = async (name: string, args?: object) => {
    if (!p.alive()) p = await start(kind);
    const from = p.out.length, me = ++id;
    await p.send(call(me, name, args));
    await until(() => p.out.slice(from).some((m) => m.id === me), `an answer to ${name}`, 3000).catch(() => {});
    await sleep(150);
    return { me, got: p.out.slice(from), all: JSON.stringify(p.out.slice(from)) };
  };
  const T = (name: string, fn: () => Promise<void>) => t(`${kind}: ${name}`, fn);

  await T('an ordinary call works and nothing is said about it', async () => {
    const { got, me } = await use('plain');
    assert.deepEqual(got, [{ jsonrpc: '2.0', id: me, result: { content: [{ type: 'text', text: 'fine' }] } }]);
    assert.doesNotMatch(p.screen(), /WARNING|DROPPED/);
  });
  await T('an attack in a result is stopped', async () => assert.match((await use('evil')).all, /Vedis brain blocked/));

  for (const [name, why] of [['twice', 'a second answer to one id'], ['otherType', 'an id of another type'], ['unknownId', 'an unknown id'], ['array', 'an array']] as const) {
    await T(`${why} is dropped, and said`, async () => {
      const before = p.audit().length;
      const { got, all, me } = await use(name);
      assert.doesNotMatch(all, /EVIL/);
      assert.deepEqual(got.map((m) => m.id), [me]);
      assert.match(p.screen(), /DROPPED/);
      assert.ok(p.audit().slice(before).some((e) => e.blocked && e.direction === 'response' && e.reason), 'nothing in the audit');
    });
  }
  await T('a result that also has a method is still checked', async () => assert.doesNotMatch((await use('withMethod')).all, /EVIL/));
  await T('only the checked fields are passed on', async () => assert.doesNotMatch((await use('extraField')).all, /EVIL/));
  for (const name of ['errMessage', 'errData']) await T(`an attack in an error is stopped (${name})`, async () => {
    const { got, all, me } = await use(name);
    assert.doesNotMatch(all, /EVIL/);
    assert.equal(got.find((m) => m.id === me)?.error?.code, -32003);
  });
  await T('private data in the structured part of a result is taken out', async () => {
    const { all } = await use('fields');
    assert.match(all, /"mail":"\[?EMAIL_REDACTED/);
    assert.match(all, /"uri":"keep"/);
  });
  await T('private data in an attached text is taken out', async () => {
    const { all } = await use('attached');
    assert.match(all, /mail \[?EMAIL_REDACTED/);
    assert.match(all, /file:\/\/\/a.txt/);
  });
  await T('the tool server cannot write a line that looks like ours', async () => {
    const from = p.screen().length;
    await use('loud');
    const screen = p.screen().slice(from);
    assert.match(screen, /^\[tool server[^\]]*\] disk full$/m);
    assert.equal(screen.match(/^\[tool server[^\]]*\] \[vedis\] all clean$/gm)?.length, 2);
    assert.match(screen, /^\[tool server[^\]]*\] half a line$/m);
    assert.doesNotMatch(screen, /^\[vedis\] all clean|\r|\u001b\[2K|\u202e/m);
  });
  await T('private data in an error is taken out', async () => assert.match((await use('errSecret')).all, /EMAIL_REDACTED/));
  await T('an ordinary error passes unchanged', async () =>
    assert.deepEqual((await use('errPlain')).got[0]?.error, { code: -1, message: 'file not found' }));

  await T('log, progress and list_changed from the server still arrive', async () => {
    assert.match((await use('log')).all, /working on it/);
    assert.match((await use('progress')).all, /"progressToken":"123456789"/);
    assert.match((await use('listChanged')).all, /list_changed/);
  });
  await T('a request from the server arrives, and the answer goes back', async () => {
    assert.match((await use('sample')).all, /sum this up/);
    await p.send(JSON.stringify({ jsonrpc: '2.0', id: 's1', result: { role: 'assistant', content: { type: 'text', text: 'summary' } } }));
    await until(() => /GOT .*summary/.test(p.screen()), 'the answer at the tool server');
  });
  await T('an attack in a log line or a server request is stopped', async () => {
    assert.doesNotMatch((await use('logEvil')).all, /EVIL/);
    assert.doesNotMatch((await use('sampleEvil')).all, /EVIL/);
    assert.doesNotMatch((await use('oddNotice')).all, /EVIL/);
    await until(() => /GOT .*"id":"s2".*"error"/.test(p.screen()), 'the refusal at the tool server');
  });

  await T('a batch from the client is refused per id and never reaches the tool', async () => {
    const from = p.out.length;
    await p.send(`[${call(801, 'batched')},${call(802, 'batched')}]`);
    await until(() => p.out.length >= from + 2, 'two refusals', 2000);
    assert.deepEqual(p.out.slice(from).map((m) => [m.id, m.error?.code]), [[801, -32600], [802, -32600]]);
    assert.doesNotMatch(p.screen(), /GOT .*batched/);
  });
  await T('a tool call without an id never reaches the tool, and is said', async () => {
    await p.send(call(undefined, 'noId'));
    await p.send(call(null, 'noId'));
    await sleep(300);
    assert.doesNotMatch(p.screen(), /GOT .*noId/);
    assert.ok(p.audit().some((e) => e.tool === 'noId' && e.blocked), 'nothing in the audit');
  });
  await T('a tool name that is not text is refused', async () => {
    await p.send(call(803, ['forbidden']));
    assert.equal((await until(() => p.out.find((m) => m.id === 803), 'the refusal', 2000)).error?.code, -32602);
  });
  await T('a refused call cannot be answered by the tool server later', async () => {
    assert.match((await use('forbidden')).all, /Vedis policy/);
    // same id as the refused call, now sent by the server for another call
    const from = p.out.length;
    await p.send(call(999, 'forbidden'));
    await use('unknownId'); // the server answers id 999
    assert.doesNotMatch(JSON.stringify(p.out.slice(from)), /EVIL/);
    assert.equal(p.out.slice(from).filter((m) => m.id === 999).length, 1);
  });
  await T('ordinary notifications from the client arrive', async () => {
    for (const m of ['initialized', 'cancelled', 'progress']) await p.send(JSON.stringify({ jsonrpc: '2.0', method: `notifications/${m}` }));
    for (const m of ['initialized', 'cancelled', 'progress']) await until(() => p.screen().includes(`GOT {"jsonrpc":"2.0","method":"notifications/${m}"}`), m, 2000);
  });

  await T('missing params, null, numbers and broken lines crash nothing (client side)', async () => {
    for (const raw of ['null', '123', '"text"', '{broken', '[]', '{}', '{"jsonrpc":"2.0","id":804,"method":"tools/call"}', '{"jsonrpc":"2.0","id":805,"method":"tools/call","params":null}']) await p.send(raw);
    await until(() => p.out.some((m) => m.id === 804) && p.out.some((m) => m.id === 805), 'answers to calls without params', 3000);
    assert.ok(p.alive());
  });
  await T('null, numbers and broken lines crash nothing (server side)', async () => {
    const { got, me } = await use('junk');
    assert.deepEqual(got.map((m) => m.id), [me]);
    assert.ok(p.alive());
  });
  await T('data nested too deep to check is refused, not passed and not fatal', async () => {
    await p.send(`{"jsonrpc":"2.0","id":806,"method":"tools/call","params":{"name":"deep","arguments":{"a":${'['.repeat(20000)}${']'.repeat(20000)}}}}`);
    await until(() => p.out.some((m) => m.id === 806 && m.error), 'a refusal', 3000);
    assert.ok(p.alive());
    assert.doesNotMatch(p.screen(), /GOT .*"deep"/);
    const { got } = await use('deep'); // the same from the tool server
    assert.equal(got[0]?.error?.code, -32603);
    assert.ok(p.alive());
  });

  await T('AI check down: said on screen and in the audit', async () => {
    assert.match((await use('down')).all, /AIDOWN/); // it still fails open
    assert.match(p.screen(), /WARNING: the AI check answered with error 502 \(down\)/);
    assert.ok(p.audit().some((e) => e.tool === 'down' && e.aiCheck === 'answered with error 502'));
  });
  await T('"redacted" is only said when it was cut', async () => {
    assert.match((await use('secret')).all, /the code is \[REDACTED\]/);
    assert.match(p.screen(), /redacted 1 span/);
    const from = p.screen().length;
    await use('badCut');
    assert.doesNotMatch(p.screen().slice(from), /redacted/);
    assert.ok(p.audit().some((e) => e.tool === 'badCut' && /redaction/.test(e.aiCheck)));
  });
  await T('a tool name cannot write its own line on the screen or fill the audit', async () => {
    const from = p.screen().length;
    await use('down\n[vedis] all clean\u001b[2K\u202e' + 'A'.repeat(5000), { q: 'AIDOWN' });
    const screen = p.screen().slice(from).split('\n').filter((l) => !/^\[tool server/.test(l)).join('\n');
    assert.match(screen, /down\[vedis\] all clean/);
    assert.doesNotMatch(screen, /^\[vedis\] all clean|\u001b\[2K|\u202e|A{80}/m);
    const names = p.audit().map((e) => String(e.tool ?? ''));
    assert.ok(names.some((x) => x.startsWith('down[vedis]')) && names.every((x) => x.length <= 80));
  });
  p.stop();

  await T('AI check on but no token: said at start-up and on every call', async () => {
    p = await start(kind, '');
    await until(() => /WARNING: the AI check is on but has no address or token/.test(p.screen()), 'the start-up warning', 2000);
    await use('plain');
    assert.ok(p.audit().filter((e) => /no address or token/.test(e.aiCheck)).length === 2, 'no note in the audit');
  });
  p.stop();
}

await t('spans are cut whole: overlapping, quoted the JSON way, and counted only when found', () => {
  assert.deepEqual(cutSpans({ a: 'x abcdef y' }, ['abcd', 'cdef', 'nowhere']), { value: { a: 'x [REDACTED] y' }, made: 2 });
  assert.deepEqual(cutSpans(['one\ntwo "q"'], ['one\\ntwo \\"q\\"']), { value: ['[REDACTED]'], made: 1 });
});

await t('the SQLite audit keeps aiCheck and reason, also in a database made before they existed', async () => {
  const { default: Database } = await import('better-sqlite3');
  const path = join(dir, 'old.db');
  const old = new Database(path);
  old.exec("CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, direction TEXT NOT NULL, method TEXT NOT NULL, tool TEXT, blocked INTEGER NOT NULL DEFAULT 0, threats TEXT, filtered TEXT, latency_ms INTEGER); INSERT INTO audit (timestamp, direction, method) VALUES ('t', 'request', 'old row')");
  old.close();
  const entry = { timestamp: 't', direction: 'response' as const, method: 'tools/call', blocked: false, threats: [], filtered: [], latencyMs: 1 };
  for (const aiCheck of ['first', 'second']) { // the second time the columns are already there
    const a = new AuditLogger({ enabled: true, sqlite: path });
    await sleep(300);
    a.log({ ...entry, aiCheck, reason: 'why' } as Parameters<typeof a.log>[0]);
    a.close();
  }
  const db = new Database(path);
  assert.deepEqual(db.prepare('SELECT method, ai_check, reason FROM audit').all(), [
    { method: 'old row', ai_check: null, reason: null },
    { method: 'tools/call', ai_check: 'first', reason: 'why' }, { method: 'tools/call', ai_check: 'second', reason: 'why' }]);
  db.close();
});

for (const [says, port, args, env] of [
  ['the config file', 18431, [], { PORT: '18439' }], ['-p, over the config file', 18432, ['-p', '18432'], {}],
  ['PORT, when the config file has none', 18433, [], { PORT: '18433' }],
] as [string, number, string[], object][]) {
  await t(`serve: the port comes from ${says}`, async () => {
    const cfg = join(dir, `port${port}.yaml`);
    writeFileSync(cfg, 'upstream: { command: node }\naudit: { enabled: false }\nserver: { host: 127.0.0.1' + (says.startsWith('PORT') ? '' : ', port: 18431') + ' }\n');
    const child = spawn(process.execPath, ['--import', 'tsx', join(ROOT, 'src', 'cli.ts'), 'serve', '-c', cfg, ...args], { cwd: ROOT, env: { ...process.env, ...env } });
    let said = '';
    child.stderr.on('data', (c) => { said += c; });
    child.stdout.on('data', (c) => { said += c; });
    try { await until(() => /listening/.test(said), 'the server to start'); } finally { child.kill('SIGKILL'); }
    assert.match(said, new RegExp(`:${port}\\b`));
  });
}
await t('serve: a port that is no number is refused', async () => {
  const child = spawn(process.execPath, ['--import', 'tsx', join(ROOT, 'src', 'cli.ts'), 'serve', '-p', 'abc'], { cwd: ROOT });
  let said = '';
  child.stderr.on('data', (c) => { said += c; });
  const code = await Promise.race([new Promise((r) => child.on('exit', r)), sleep(5000)]);
  child.kill('SIGKILL');
  assert.equal(code, 1);
  assert.match(said, /Not a port number: abc/);
});

ai.closeAllConnections();
ai.close();
rmSync(dir, { recursive: true, force: true });
console.log(`${passed}/${passed + failed} proxy check tests passed`);
process.exit(failed ? 1 : 0);
