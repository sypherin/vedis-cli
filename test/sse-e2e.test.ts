// End-to-end SSE parity check.
//
// Drives a real `vedis serve` process against a fake MCP upstream and a mock
// cockpit, then asserts what the SSE path actually put on the wire:
//   1. the client still gets its tool result (proxying not broken by the new awaits)
//   2. exactly ONE ingest record per tool call (the gap this fix closes)
//   3. that record carries the verdict, the response digest and the agent label
//   4. a policy DENY is audited and recorded, not just answered with an error
//   5. shutdown drains the forwarder
//
// Run: npx tsx test/sse-e2e.test.ts
import { spawn, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import net from 'node:net';

const ROOT = fileURLToPath(new URL('..', import.meta.url)); // this checkout
const results: { name: string; error?: string }[] = [];
function t(name: string, fn: () => void | Promise<void>) {
  return Promise.resolve().then(fn).then(
    () => { results.push({ name }); console.log('  ok  ', name); },
    (e) => { results.push({ name, error: String(e?.stack || e) }); console.log('  FAIL', name, '\n       ', e?.message || e); },
  );
}
const assert = (c: unknown, m: string) => { if (!c) throw new Error(m); };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const cockpitBatches: any[] = [];
let cockpit: ReturnType<typeof createServer>;
let cockpitPort = 0;

async function startCockpit(): Promise<void> {
  cockpit = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      try { cockpitBatches.push(JSON.parse(body)); } catch { /* ignore */ }
      // 201, not 202: the forwarder treats only 201/207 as accepted (forwarder.ts) and requeues
      // on anything else, so a 202 here would make every batch look like a transport failure and
      // be resent forever.
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: 'accepted', accepted: [], rejected: [] }));
    });
  });
  await new Promise<void>((r) => cockpit.listen(0, '127.0.0.1', r));
  cockpitPort = (cockpit.address() as { port: number }).port;
}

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

let proxy: ChildProcess;
let proxyLog = '';

async function startProxy(cfgPath: string, port: number): Promise<void> {
  proxy = spawn('npx', ['tsx', join(ROOT, 'src', 'cli.ts'), 'serve', '-c', cfgPath, '-p', String(port)], {
    cwd: ROOT, env: { ...process.env }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  proxy.stderr!.on('data', (c: Buffer) => { proxyLog += c.toString(); });
  proxy.stdout!.on('data', (c: Buffer) => { proxyLog += c.toString(); });
  for (let i = 0; i < 150; i++) {
    if (/SSE server listening/.test(proxyLog)) return;
    await sleep(100);
  }
  throw new Error('proxy never came up:\n' + proxyLog);
}

interface CallResult { sessionId: string; resp: any }

/** Open the SSE stream, wait for `endpoint`, POST a JSON-RPC message, read one reply. */
async function driveCall(port: number, tool: string, args: unknown): Promise<CallResult> {
  const ac = new AbortController();
  const resp = await fetch(`http://127.0.0.1:${port}/sse`, {
    signal: ac.signal, headers: { accept: 'text/event-stream' },
  });
  assert(resp.ok, 'GET /sse -> ' + resp.status);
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
  assert(postUrl, 'no session endpoint; got: ' + buf.slice(0, 300));
  const sid = decodeURIComponent(postUrl.split('sessionId=')[1]!);

  const post = await fetch(postUrl, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name: tool, arguments: args } }),
  });
  assert(post.status === 202, 'POST /message -> ' + post.status);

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
  assert(dm, 'no message event; got: ' + out.slice(0, 400));
  return { sessionId: sid, resp: JSON.parse(dm![1]!) };
}

function allRecords(): any[] {
  const out: any[] = [];
  for (const b of cockpitBatches) for (const c of b.calls || []) out.push(c);
  return out;
}
const recordsFor = (sid: string) => allRecords().filter((r) => r.session_id === sid);

/**
 * The forwarder batches and flushes on a 2000 ms timer (forwarder.ts FLUSH_INTERVAL_MS), so a
 * fixed sleep shorter than that races the flush. Wait for the record instead of guessing.
 */
async function waitForRecord(sid: string, ms = 12000): Promise<any[]> {
  const deadline = Date.now() + ms;
  for (;;) {
    const recs = recordsFor(sid);
    if (recs.length > 0) return recs;
    if (Date.now() > deadline) return recs;
    await sleep(100);
  }
}

let auditPath = '';
function auditEntries(): any[] {
  if (!existsSync(auditPath)) return [];
  return readFileSync(auditPath, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
}

async function main() {
  const dir = mkdtempSync(join(tmpdir(), 'vedis-sse-'));
  const spool = join(dir, 'spool.jsonl');
  auditPath = join(dir, 'audit.jsonl');
  const cfg = join(dir, 'vedis.config.yaml');
  const port = await freePort();

  await startCockpit();

  writeFileSync(cfg, [
    'agent: sse-e2e-agent',
    'policyVersion: 7',
    'upstream:',
    '  command: npx',
    `  args: ["tsx", "${join(ROOT, 'test', 'sse-e2e-upstream.ts')}"]`,
    'scanner:',
    '  enabled: true',
    '  sensitivity: medium',
    '  action: block',
    // deny list so the policy path is actually exercised (no `allowed` = allow-all)
    'policy:',
    '  tools:',
    '    denied:',
    "      - 'forbidden_tool'",
    'filter:',
    '  enabled: true',
    '  pii: true',
    'audit:',
    '  enabled: true',
    `  jsonl: "${auditPath}"`,
    'ingest:',
    '  enabled: true',
    `  endpoint: "http://127.0.0.1:${cockpitPort}/v1/ingest"`,
    '  key_id: "sse_key"',
    '  api_key: "secret"',
    `  spool_path: "${spool}"`,
    'server:',
    `  port: ${port}`,
    '  host: 127.0.0.1',
    '',
  ].join('\n'));

  await startProxy(cfg, port);

  let allowSession = '';

  await t('SSE client receives the tool result (proxying intact after the async port)', async () => {
    const r = await driveCall(port, 'do_thing', { q: 'hello' });
    allowSession = r.sessionId;
    assert(r.resp.result, 'expected a result, got: ' + JSON.stringify(r.resp));
    const text = r.resp.result?.content?.[0]?.text ?? '';
    assert(/done/.test(text), 'unexpected tool text: ' + text);
  });

  await t('output filter still redacts on the SSE path', async () => {
    const r = await driveCall(port, 'do_thing', { q: 'again' });
    const text = r.resp.result?.content?.[0]?.text ?? '';
    assert(!/4111111111111111/.test(text), 'secret leaked through SSE: ' + text);
    assert(/REDACTED/.test(text), 'expected a REDACTED marker, got: ' + text);
    assert(r.resp.result.content[0].text.includes('done'), 'filter must not destroy the payload');
  });

  await t('policy deny returns an error AND still emits an ingest record', async () => {
    const r = await driveCall(port, 'forbidden_tool', { q: 'x' });
    assert(r.resp.error, 'expected an error for a denied tool, got: ' + JSON.stringify(r.resp));
    assert(/policy/i.test(r.resp.error.message), 'expected a policy reason, got: ' + r.resp.error.message);
    const recs = await waitForRecord(r.sessionId);
    assert(recs.length === 1, `expected exactly 1 record for the denied call, got ${recs.length}`);
    assert(recs[0].verdict === 'deny', 'verdict: ' + recs[0].verdict);
    assert(recs[0].policy_hits === '["policy"]', 'policy_hits: ' + recs[0].policy_hits);
    const aud = auditEntries().filter((e) => e.tool === 'forbidden_tool' && e.blocked);
    assert(aud.length >= 1, 'a policy-denied call left no blocked audit entry');
  });

  await t('exactly one ingest record per allowed call, with verdict + response digest + agent', async () => {
    const r = await driveCall(port, 'do_thing', { q: 'counted' });
    const recs = await waitForRecord(r.sessionId);
    assert(recs.length === 1, `expected exactly 1 record, got ${recs.length}`);
    const rec = recs[0]!;
    assert(rec.tool === 'do_thing', 'tool: ' + rec.tool);
    assert(rec.verdict === 'allow', 'verdict: ' + rec.verdict);
    assert(rec.agent === 'sse-e2e-agent', 'agent: ' + rec.agent);
    assert(rec.response_bytes > 0, 'response_bytes: ' + rec.response_bytes);
    // `sha256:<hex>` — the prefix is part of the wire format (ingest-record.ts), not a bug.
    assert(/^sha256:[0-9a-f]{64}$/.test(rec.response_digest || ''), 'response_digest: ' + rec.response_digest);
    assert(rec.id && /^call_/.test(rec.id), 'event id: ' + rec.id);
  });

  await t('ingest envelope carries proxy_id / sent_at / policy_version per INGEST-API §2', async () => {
    await sleep(600);
    assert(cockpitBatches.length > 0, 'cockpit received no batch');
    const b = cockpitBatches[cockpitBatches.length - 1];
    assert(Array.isArray(b.calls), 'envelope missing calls[]: ' + Object.keys(b));
    assert(typeof b.proxy_id === 'string' && b.proxy_id.length > 0, 'proxy_id: ' + b.proxy_id);
    assert(typeof b.sent_at === 'string' && !Number.isNaN(Date.parse(b.sent_at)), 'sent_at: ' + b.sent_at);
    assert(b.policy_version === 7, 'envelope policy_version: ' + b.policy_version);
    assert('events_lost' in b, 'envelope missing events_lost');
  });

  await t('audit log records both directions for a tool call (parity with stdio)', async () => {
    const entries = auditEntries().filter((e) => e.tool === 'do_thing');
    const reqs = entries.filter((e) => e.direction === 'request');
    const resps = entries.filter((e) => e.direction === 'response');
    assert(reqs.length >= 1, `no request audit entry for do_thing (${entries.length} entries)`);
    assert(resps.length >= 1, `no response audit entry for do_thing (${entries.length} entries)`);
  });

  await t('event ids are unique within a session (no duplicate-key collisions)', async () => {
    const bySession = new Map<string, string[]>();
    for (const r of allRecords()) {
      const list = bySession.get(r.session_id) ?? [];
      list.push(r.id);
      bySession.set(r.session_id, list);
    }
    assert(bySession.size > 0, 'no records at all');
    for (const [sid, ids] of bySession) {
      const dupes = ids.filter((id, i) => ids.indexOf(id) !== i);
      assert(dupes.length === 0, `duplicate event ids in session ${sid}: ${JSON.stringify(dupes)}`);
    }
  });

  proxy.kill('SIGTERM');
  await sleep(2000);
  proxy.kill('SIGKILL');
  cockpit.close();

  await t('graceful shutdown drains the forwarder (no records stranded in the spool)', () => {
    if (existsSync(spool)) {
      const left = readFileSync(spool, 'utf8').trim().split('\n').filter(Boolean);
      assert(left.length === 0, `${left.length} record(s) left unsent in the spool after shutdown`);
    }
  });

  rmSync(dir, { recursive: true, force: true });

  const failed = results.filter((r) => r.error);
  console.log(`\n${results.length - failed.length}/${results.length} SSE parity tests pass`);
  if (failed.length) { console.log('\n--- proxy log ---\n' + proxyLog.slice(-3000)); process.exit(1); }
  void allowSession;
}

void main();
