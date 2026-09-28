// §F5 serve security defaults.
//
// Spawns REAL `vedis serve` processes (same harness style as test/sse-e2e.test.ts) and
// asserts what the HTTP layer actually answers:
//   1. default bind is 127.0.0.1 (a foreign interface gets nothing)
//   2. Origin allowlist: foreign Origin -> 403 on every route incl. OPTIONS and /sse,
//      with no Access-Control-Allow-Origin on the 403; no Origin -> allowed;
//      configured allowedOrigins -> allowed, ACAO echoes the exact origin (never '*')
//   3. bearer token: /health open, everything else 401 + WWW-Authenticate: Bearer
//      without the token, 200 with it; the token never appears in the proxy log
//   4. non-local bind without a token -> refuse to start (exit non-zero, stderr names
//      VEDIS_SERVE_TOKEN and --host); --allow-insecure-remote -> starts with a warning
//   5. Host header: a foreign hostname -> 403; an allowedHosts name -> 200
//   6. maxSessions: 2 -> the 3rd GET /sse is 503, exactly 2 upstream children spawn,
//      and the rejection lands in the audit log as event session_limit
//
// Run: npx tsx test/serve-security.test.ts   (from the repo root)
import { spawn, type ChildProcess } from 'node:child_process';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import net from 'node:net';
import { request as httpRequest } from 'node:http';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const results: { name: string; error?: string }[] = [];
function t(name: string, fn: () => void | Promise<void>) {
  return Promise.resolve().then(fn).then(
    () => { results.push({ name }); console.log('  ok  ', name); },
    (e) => { results.push({ name, error: String(e?.stack || e) }); console.log('  FAIL', name, '\n       ', e?.message || e); },
  );
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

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

/**
 * Can this machine reach a foreign (non-loopback) address? The non-local-bind tests bind
 * 127.2.1.1 (loopback on Linux, but a NON-loopback interface address, so F5's rule fires)
 * and then check that a request to the machine's primary non-loopback address is refused.
 * On a box with no foreign interface the test would hang on connect, so skip instead.
 */
let foreignAddr: string | null = null;
async function detectForeignAddr(): Promise<void> {
  const { networkInterfaces } = await import('node:os');
  for (const list of Object.values(networkInterfaces())) {
    for (const n of list ?? []) {
      if (n.internal || n.family !== 'IPv4') continue;
      foreignAddr = n.address;
      return;
    }
  }
}

let dir = '';
let auditPath = '';
function auditEntries(): any[] {
  if (!existsSync(auditPath)) return [];
  return readFileSync(auditPath, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
}

function writeCfg(port: number, extra: string[] = []): string {
  const p = join(dir, `cfg-${port}.yaml`);
  writeFileSync(p, [
    'upstream:',
    '  command: npx',
    `  args: ["tsx", "${join(ROOT, 'test', 'sse-e2e-upstream.ts')}"]`,
    'audit:',
    '  enabled: true',
    `  jsonl: "${auditPath}"`,
    'server:',
    `  port: ${port}`,
    ...extra,
    '',
  ].join('\n'));
  return p;
}

interface Proc {
  child: ChildProcess;
  cfgPath: string;
  log(): string;
  exited: Promise<{ code: number | null; signal: NodeJS.Signals | null }>;
  closed: Promise<void>;
}

function startProxy(cfgPath: string, port: number, env: Record<string, string> = {}, extraArgs: string[] = []): Proc {
  const child = spawn('npx', ['tsx', join(ROOT, 'src', 'cli.ts'), 'serve', '-c', cfgPath, '-p', String(port), ...extraArgs], {
    cwd: ROOT, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'],
    // The child leads its own process group: `npx tsx` re-execs a node grandchild
    // that actually runs the CLI, and only a group kill reaches both.
    detached: true,
  });
  let log = '';
  child.stdout!.on('data', (c: Buffer) => { log += c.toString(); });
  child.stderr!.on('data', (c: Buffer) => { log += c.toString(); });
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
    child.on('exit', (code, signal) => resolve({ code, signal }));
  });
  // 'close' fires only once the stdio pipes are fully closed; until then the
  // PipeWrap handles stay live in this process and the run never exits.
  const closed = new Promise<void>((resolve) => {
    if (child.stdio.every((s) => s === null || (s as { destroyed?: boolean }).destroyed)) resolve();
    else child.on('close', () => resolve());
  });
  return { child, cfgPath: cfgPath, log: () => log, exited, closed };
}

async function waitListening(p: Proc, port: number): Promise<void> {
  for (let i = 0; i < 150; i++) {
    if (new RegExp(`SSE server listening on .*:${port}\\b`).test(p.log())) return;
    const gone = await Promise.race([p.exited.then(() => 'exit'), sleep(100).then(() => null)]);
    if (gone === 'exit') throw new Error('proxy exited before listening:\n' + p.log());
  }
  throw new Error('proxy never came up:\n' + p.log());
}

async function waitExit(p: Proc, ms: number): Promise<{ code: number | null; signal: NodeJS.Signals | null }> {
  const winner = await Promise.race([
    p.exited.then((r) => ({ kind: 'exit' as const, r })),
    sleep(ms).then(() => ({ kind: 'timeout' as const, r: null as never })),
  ]);
  if (winner.kind === 'timeout') throw new Error(`proxy still running after ${ms}ms; log:\n${p.log()}`);
  return winner.r;
}

// Every SSE stream the suite opens, so teardown can fully drain them (see stopAll).
const liveStreams = new Set<{ ac: AbortController; r: Response }>();

function stop(p: Proc): void {
  killGroup(p);
}

/** SIGKILL the child's whole process group (the wrapper AND its re-exec'd grandchild). */
function killGroup(p: Proc): void {
  const pid = p.child.pid;
  if (pid === undefined) return;
  try { process.kill(-pid, 'SIGKILL'); } catch { /* already gone */ }
}

/** Raw `ps` lines for every process mentioning the fake upstream script. */
async function rawUpstreamPs(): Promise<string> {
  const { execFile } = await import('node:child_process');
  const out = await new Promise<string>((res) =>
    execFile('ps', ['-eo', 'pid,pgid,args', '--sort=pgid'], (e, o) => res(e ? '' : o)));
  return out.split('\n').filter((l) => l.includes('sse-e2e-upstream.ts')).join('\n');
}

/**
 * Live upstream-session count: distinct process groups whose argv is the fake
 * upstream. serve spawns upstreams through `npx tsx`, which is a wrapper that
 * re-execs a node grandchild actually running the script, so one session == two
 * processes. The grandchild's argv also mentions the script, and upstreams share
 * their parent serve process's group (spawn is not detached), so neither raw
 * process counts nor PGIDs identify sessions; the wrapper's own group does,
 * because each session's serve process leads its own group.
 */
async function countUpstreamGroups(): Promise<Set<string>> {
  const groups = new Set<string>();
  for (const line of (await rawUpstreamPs()).split('\n')) {
    // One session == one `npx tsx` wrapper, which `ps` renders as `npm exec tsx …`
    // (the npx shim re-execs as npm). The wrapper then spawns a `node .bin/tsx`
    // child and a `node --import loader.mjs` grandchild, all in serve's group, so
    // PGIDs collapse every session to one. Count the distinct wrapper PIDs instead:
    // exactly one wrapper line per live upstream session. `\bnpx\b` alone misses
    // every line because ps shows `npm exec`, not `npx`.
    const m = line.trim().match(/^(\d+)\s+\d+\s.*(?:\bnpx\b|\bnpm exec\b).*sse-e2e-upstream\.ts/);
    if (m) groups.add(m[1]);
  }
  return groups;
}

/** All live upstream PIDs (wrapper and grandchild alike). */
async function upstreamPids(): Promise<number[]> {
  const pids: number[] = [];
  for (const line of (await rawUpstreamPs()).split('\n')) {
    const m = line.trim().match(/^(\d+)\s+\d+\s/);
    if (m) pids.push(Number(m[1]));
  }
  return pids;
}

/** Poll until `pid` is gone (process.kill(pid, 0) throws ESRCH); true if it exited. */
async function waitPidGone(pid: number, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try { process.kill(pid, 0); } catch { return true; }
    if (Date.now() >= deadline) return false;
    await sleep(100);
  }
}

/**
 * The PID of the process that actually RUNS `cli.ts serve` for one proxy: the
 * node grandchild that the `npx tsx` wrapper re-exec-ed into. It is the ONLY
 * process in the chain that runs the CLI (and therefore the SIGTERM handler), and
 * its argv is the loader invocation (`... --import .../loader.mjs <abs> cli.ts serve ...`).
 * The npm wrapper and the `node .../.bin/tsx` re-exec also carry `cli.ts serve` in
 * their argv but do NOT install the handler, and stale orphans from earlier proxies
 * carry it too — so match on `loader.mjs` AND keep the lowest pid above the wrapper
 * that is still the proxy's own descendant.
 */
async function findServePid(wrapperPid: number, timeoutMs = 10000): Promise<number> {
  const { execFile } = await import('node:child_process');
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const ps = await new Promise<string>((res) =>
      execFile('ps', ['-eo', 'pid=,ppid=,args='], (e, o) => res(e ? '' : o)));
    const rows = ps.split('\n')
      .map((l) => l.trim().match(/^(\d+)\s+(\d+)\s(.*)$/)).filter(Boolean) as
      Array<RegExpMatchArray>;
    const ppidOf = new Map<number, number>();
    for (const r of rows) ppidOf.set(Number(r[1]), Number(r[2]));
    const isDescendant = (pid: number): boolean => {
      const seen = new Set<number>();
      let cur = ppidOf.get(pid);
      while (cur !== undefined && !seen.has(cur)) {
        if (cur === wrapperPid) return true;
        seen.add(cur);
        cur = ppidOf.get(cur);
      }
      return false;
    };
    for (const r of rows) {
      const pid = Number(r[1]);
      const args = r[3];
      if (pid === wrapperPid) continue;
      if (/loader\.mjs.*\bcli\.ts\s+serve\b/.test(args) && args.includes(ROOT) && isDescendant(pid)) {
        return pid;
      }
    }
    if (Date.now() >= deadline) return -1;
    await sleep(100);
  }
}

/** Poll countUpstreamGroups() until it equals `n`; returns the final count. */
async function waitUpstreamGroups(n: number, timeoutMs = 15000): Promise<number> {
  const deadline = Date.now() + timeoutMs;
  let count = (await countUpstreamGroups()).size;
  while (count !== n && Date.now() < deadline) {
    await sleep(100);
    count = (await countUpstreamGroups()).size;
  }
  return count;
}

/** Every live process whose argv mentions `needle` (the fake upstream), as [pid, ppid]. */
async function upstreamTree(needle: string): Promise<Array<[number, number]>> {
  const { execFile } = await import('node:child_process');
  const ps = await new Promise<string>((res) =>
    execFile('ps', ['-eo', 'pid=,ppid=,args='], (e, o) => res(e ? '' : o)));
  const out: Array<[number, number]> = [];
  for (const line of ps.split('\n')) {
    const m = line.trim().match(/^(\d+)\s+(\d+)\s/);
    if (m && line.includes(needle)) out.push([Number(m[1]), Number(m[2])]);
  }
  return out;
}

/**
 * Wait until no process other than `rootPid` has argv mentioning `needle` and,
 * transitively, a live descendant of `rootPid` (orphans re-parented to init are
 * not counted). Polls, so a slow exit is still observed; returns the PIDs still
 * alive when the deadline expires.
 */
async function waitUpstreamTreeGone(rootPid: number, needle: string, timeoutMs: number): Promise<number[]> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const tree = await upstreamTree(needle);
    const children = new Set<number>(tree.filter(([, ppid]) => ppid === rootPid).map(([pid]) => pid));
    let grew = true;
    while (grew) {
      grew = false;
      for (const [pid, ppid] of tree) {
        if (children.has(ppid) && !children.has(pid)) { children.add(pid); grew = true; }
      }
    }
    const live = [...children];
    if (live.length === 0 || Date.now() >= deadline) return live;
    await sleep(100);
  }
}

/**
 * Tear everything down and prove the event loop is empty before exiting.
 * `npx tsx` re-execs a node grandchild that actually runs the CLI; SIGKILL to the
 * wrapper alone leaves it alive holding the inherited stdio pipe write-ends open,
 * which keeps this process's pipe handles readable forever. Children are spawned
 * detached (own process group), so teardown SIGKILLs the group via the negative
 * pid and then awaits the child's 'close' event, which fires only once both the
 * wrapper and the grandchild are dead and the pipes are fully closed. Each SSE
 * response body is cancelled first; then the loop is checked with
 * process.getActiveResourcesInfo(): any live PipeWrap/TCPSocketWrap means a handle
 * was left open and the run would intermittently never exit.
 */
async function stopAll(procs: Proc[]): Promise<void> {
  for (const s of liveStreams) {
    try { s.ac.abort(); } catch { /* already aborted */ }
    try { await s.r.body?.cancel(); } catch { /* stream already closed */ }
  }
  liveStreams.clear();
  await Promise.all(procs.map(async (p) => {
    killGroup(p);
    const closed = await Promise.race([
      p.closed.then(() => true),
      sleep(10000).then(() => false),
    ]);
    if (!closed) throw new Error(`stdio still open 10s after SIGKILL of group ${p.child.pid}`);
  }));
}

/**
 * Wait until the event loop holds no ref'd handles: poll getActiveResourcesInfo()
 * with an unref'd timer (so the poller itself never keeps the loop alive) and
 * resolve once it has been empty for 3 consecutive samples. If anything is still
 * ref'd after the deadline, resolve anyway and let the caller assert.
 */
async function settleLoop(timeoutMs = 10000): Promise<string[]> {
  const deadline = Date.now() + timeoutMs;
  let emptyStreak = 0;
  let last: string[] = [];
  while (Date.now() < deadline) {
    last = process.getActiveResourcesInfo();
    if (last.length === 0) { emptyStreak++; if (emptyStreak >= 3) return last; }
    else emptyStreak = 0;
    await new Promise<void>((r) => { setTimeout(r, 100).unref(); });
  }
  return last;
}

/** fetch with raw header override (Origin spoofing). */
async function rawFetch(url: string, init: Record<string, unknown> = {}): Promise<Response> {
  return fetch(url, { redirect: 'manual', ...init } as RequestInit);
}

/**
 * One HTTP request with a literally custom Host header. node:fetch treats Host as a
 * forbidden header and silently drops it, so DNS-rebinding requests must go through
 * node:http with setHost disabled.
 */
function rawHttpRequest(port: number, path: string, headers: Record<string, string>): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port, path, method: 'GET', headers, setHost: false }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

const TOKEN = 'test-token-1234567890';

function sseStream(port: number, signal: AbortSignal): Promise<Response> {
  const pr = rawFetch(`http://127.0.0.1:${port}/sse`, { signal, headers: { accept: 'text/event-stream' } });
  const ac = new AbortController();
  signal.addEventListener('abort', () => ac.abort(), { once: true });
  pr.then((r) => liveStreams.add({ ac, r })).catch(() => {});
  return pr;
}

async function main() {
  dir = mkdtempSync(join(tmpdir(), 'vedis-sec-'));
  auditPath = join(dir, 'audit.jsonl');
  await detectForeignAddr();
  const procs: Proc[] = [];

  // A timeout or signal must still tear the whole tree down (group SIGKILL of every
  // proxy and its upstream children) rather than leaking them onto the box.
  const killAllLive = () => { for (const p of procs) killGroup(p); };
  process.on('exit', () => { killAllLive(); try { rmSync(dir, { recursive: true, force: true }); } catch { /* gone */ } });
  for (const sig of ['SIGTERM', 'SIGINT'] as const)
    process.on(sig, () => { killAllLive(); process.exit(1); });

  // ---------- default bind + Origin ----------
  {
    const port = await freePort();
    const p = startProxy(writeCfg(port), port);
    procs.push(p);
    await waitListening(p, port);

    await t('default bind is 127.0.0.1: nothing listens on a foreign interface address', async () => {
      // Prove the bind itself: the port must accept a connection on 127.0.0.1 and be
      // closed on the machine's foreign address. (Connecting to a foreign address whose
      // interface is DOWN yields ENETUNREACH instead of ECONNREFUSED, so probe both.)
      const probe = (host: string) => new Promise<'open' | 'closed' | 'unreachable'>((resolve) => {
        const s = net.createConnection({ host, port });
        const done = (v: 'open' | 'closed' | 'unreachable') => { s.destroy(); resolve(v); };
        s.once('connect', () => done('open'));
        s.once('error', (e: NodeJS.ErrnoException) =>
          done(e.code === 'ECONNREFUSED' ? 'closed' : 'unreachable'));
        setTimeout(() => done('unreachable'), 3000);
      });
      assert.equal(await probe('127.0.0.1'), 'open', 'expected the proxy to accept connections on 127.0.0.1');
      if (foreignAddr) {
        const onForeign = await probe(foreignAddr);
        assert.notEqual(onForeign, 'open', `expected no listener on ${foreignAddr}:${port}, but the port is open there`);
      }
      const ok = await rawFetch(`http://127.0.0.1:${port}/health`);
      assert.equal(ok.status, 200);
    });

    await t('foreign Origin -> 403 JSON-RPC error on OPTIONS, GET /sse, POST /message, /api/logs, with no ACAO header', async () => {
      const evil = { Origin: 'http://evil.example' };
      const routes: Array<[string, RequestInit]> = [
        [`http://127.0.0.1:${port}/message`, { method: 'OPTIONS', headers: evil }],
        [`http://127.0.0.1:${port}/sse`, { headers: evil }],
        [`http://127.0.0.1:${port}/message?sessionId=nope`, { method: 'POST', headers: { ...evil, 'content-type': 'application/json' }, body: '{}' }],
        [`http://127.0.0.1:${port}/api/logs`, { headers: evil }],
      ];
      for (const [url, init] of routes) {
        const r = await rawFetch(url, init);
        assert.equal(r.status, 403, `${init.method ?? 'GET'} ${new URL(url).pathname} -> ${r.status}`);
        assert.equal(r.headers.get('access-control-allow-origin'), null, `403 on ${url} must not carry ACAO`);
        const body = await r.text();
        assert.match(body, /"error"/, `403 body must be a JSON-RPC error, got: ${body}`);
        assert.match(body, /Origin not allowed/);
        assert.match(body, /-32600/);
      }
    });

    await t('Origin attacks: "null", case changes, trailing slash/port and prefix all 403', async () => {
      // Each of these must be refused: opaque origin, wrong case (match is exact),
      // trailing '/', a different port, and a prefix of the own origin.
      const attacks = [
        'null',
        'HTTP://LOCALHOST',
        `http://localhost:${port}/`,
        `http://localhost:${port + 1}`,
        `http://localhost${port}`,
        `http://evil.localhost:${port}`,
        `https://localhost:${port}`,
      ];
      let rejected = 0;
      for (const o of attacks) {
        const r = await rawFetch(`http://127.0.0.1:${port}/api/logs`, { headers: { Origin: o } });
        if (r.status === 403) rejected++;
        else assert.equal(r.status, 401, `Origin: ${JSON.stringify(o)} -> unexpected ${r.status}`);
        assert.equal(r.headers.get('access-control-allow-origin'), null, `403 on Origin ${o} must not carry ACAO`);
        await r.text();
      }
      assert.equal(rejected, attacks.length, 'every Origin attack must be a server-side 403');
      // Case-insensitive header name still checked (node lowercases; the guard must read it).
      const lower = await rawFetch(`http://127.0.0.1:${port}/api/logs`, { headers: { origin: 'http://evil.example' } });
      assert.equal(lower.status, 403, 'lowercase origin header escaped the check');
      await lower.text();
      // The audit writer is async: give the last rejection's line time to land before
      // counting (without this the count flakes by one under load).
      await sleep(500);
      const evAll = auditEntries().filter((e) => e.event === 'origin_rejected');
      // One proxy process, one audit file: 12 origin_rejected events total — 3 from
      // the foreign-Origin test (/message, /sse, /message) + 9 on /api/logs (1 from
      // that test, 7 loop attacks, 1 lowercase-header probe).
      const ev = evAll.filter((e) => e.detail === '/api/logs');
      assert.equal(evAll.length, 12, 'exactly 12 origin_rejected events, got ' + evAll.length);
      assert.equal(ev.length, 9, 'exactly 9 origin_rejected events on /api/logs, got ' + ev.length);
      for (const e of evAll) {
        assert.ok(!JSON.stringify(e).includes('evil'), 'audit detail must not contain the Origin value');
      }
    });

    await t('no Origin header -> normal flow works (GET /sse returns the session endpoint)', async () => {
      const ac = new AbortController();
      const r = await sseStream(port, ac.signal);
      assert.equal(r.status, 200);
      const reader = r.body!.getReader();
      const dec = new TextDecoder();
      let buf = '';
      const deadline = Date.now() + 20000;
      while (!/data: \/message\?sessionId=/.test(buf) && Date.now() < deadline) {
        const { value } = await reader.read();
        if (!value) break;
        buf += dec.decode(value, { stream: true });
      }
      ac.abort();
      assert.match(buf, /data: \/message\?sessionId=/, 'no session endpoint; got: ' + buf.slice(0, 200));
    });

    stop(p);
  }

  // ---------- allowed origin from config ----------
  {
    const port = await freePort();
    const p = startProxy(writeCfg(port, ['  allowedOrigins:', "    - 'http://allowed.example'"]), port);
    procs.push(p);
    await waitListening(p, port);

    await t('configured allowedOrigins: request allowed and ACAO echoes the exact origin, never *', async () => {
      const r = await rawFetch(`http://127.0.0.1:${port}/api/logs`, { headers: { Origin: 'http://allowed.example' } });
      assert.equal(r.status, 200);
      assert.equal(r.headers.get('access-control-allow-origin'), 'http://allowed.example');
      assert.notEqual(r.headers.get('access-control-allow-origin'), '*');
      assert.match(r.headers.get('vary') ?? '', /Origin/i);
      const pre = await rawFetch(`http://127.0.0.1:${port}/message`, { method: 'OPTIONS', headers: { Origin: 'http://allowed.example' } });
      assert.equal(pre.status, 204);
      assert.equal(pre.headers.get('access-control-allow-origin'), 'http://allowed.example');
      assert.match(pre.headers.get('access-control-allow-headers') ?? '', /Authorization/);
      assert.match(pre.headers.get('access-control-allow-headers') ?? '', /Mcp-Method/);
      assert.match(pre.headers.get('access-control-allow-methods') ?? '', /GET/);
      assert.match(pre.headers.get('access-control-allow-methods') ?? '', /POST/);
    });

    await t('own-origin requests (127.0.0.1 / localhost) are allowed without config', async () => {
      for (const h of ['127.0.0.1', 'localhost']) {
        const r = await rawFetch(`http://127.0.0.1:${port}/api/logs`, { headers: { Origin: `http://${h}:${port}` } });
        assert.equal(r.status, 200, `own origin ${h} rejected`);
        assert.equal(r.headers.get('access-control-allow-origin'), `http://${h}:${port}`);
      }
    });

    stop(p);
  }

  // ---------- serve shutdown: SIGTERM/SIGINT must take upstream children down ----------
  // The upstream runs as `node <script>` directly (no `npx tsx` wrapper), so the
  // exact child PID is known from serve's own log line and can be waited on
  // without pattern-killing anything.
  // Case (a): a normal upstream exits on SIGTERM — gone within 5 s and serve's log
  // reports NO kill escalation.
  // Case (b): test/stubborn-upstream.ts ignores SIGTERM/SIGINT, so serve's
  // shutdown must escalate to SIGKILL after a short grace period.
  // Before the src fix: in both cases the child survived serve's death
  // (reparented to init) and held the inherited stdio pipes.
  async function shutdownCase(fixture: string, expectEscalation: boolean): Promise<void> {
    const port = await freePort();
    const p = startProxy(writeCfg(port), port, {}, [
      '--upstream', `${process.execPath} ${join(ROOT, 'test', fixture)}`,
    ]);
    procs.push(p);
    await waitListening(p, port);
    let servePid = -1;
    let childPid = -1;
    try {
      await t(`shutdown ${fixture}: SIGTERM to serve leaves no upstream child (escalation=${expectEscalation})`, async () => {
        const ac = new AbortController();
        const r = await sseStream(port, ac.signal);
        assert.equal(r.status, 200);
        // Read until the session endpoint event: the upstream child is spawned by then.
        const reader = r.body!.getReader();
        const decoder = new TextDecoder();
        const deadline = Date.now() + 15000;
        let buf = '';
        while (!/data: \/message\?sessionId=/.test(buf) && Date.now() < deadline) {
          const chunk = await Promise.race([
            reader.read(),
            sleep(1000).then(() => { throw new Error('timeout waiting for /sse endpoint'); }),
          ]);
          if (!chunk.value) break;
          buf += decoder.decode(chunk.value, { stream: true });
        }
        assert.match(buf, /data: \/message\?sessionId=/, 'no session endpoint; got: ' + buf.slice(0, 200));

        // The child PID comes from serve's own log line ("spawned (pid N)"), so no
        // ps scanning or pattern matching is involved.
        const pidMatch = p.log().match(/spawned \(pid (\d+)\)/);
        assert.ok(pidMatch, 'serve never logged the upstream child pid; log:\n' + p.log());
        childPid = Number(pidMatch[1]);
        assert.ok(childPid > 0 && childPid !== p.child.pid, 'child pid must be a distinct live process');
        process.kill(childPid, 0); // must be alive here — if this throws, the harness is broken

        // Readiness handshake: the endpoint event only means the child was spawned,
        // NOT that its process.on('SIGTERM') handler is installed yet — node needs
        // ~100-150 ms after spawn before the fixture's signal handlers are live, and
        // a SIGTERM in that window kills it by the default action (no escalation).
        // POST an initialize and wait for its reply on the SSE stream: the fixture
        // answers initialize from its readline handler, which is installed after the
        // SIGTERM handler, so observing the reply proves the child is catchable.
        const endpoint = buf.match(/data: (\/message\?sessionId=\S+)/)![1].trim();
        const initBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'shutdown-test', version: '1' } } });
        const post = await rawFetch(`http://127.0.0.1:${port}${endpoint}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: initBody,
        });
        assert.equal(post.status, 202, 'initialize POST was not accepted');
        // Read the SSE stream until the initialize response (event: message with id 1)
        // comes back — that is the readiness signal.
        const readyDeadline = Date.now() + 15000;
        let ready = false;
        while (!ready && Date.now() < readyDeadline) {
          const chunk = await Promise.race([
            reader.read(),
            sleep(1000).then(() => { throw new Error('timeout waiting for initialize reply from upstream'); }),
          ]);
          if (!chunk.value) break;
          buf += decoder.decode(chunk.value, { stream: true });
          if (/"id":1/.test(buf) && /"result"/.test(buf)) ready = true;
        }
        assert.ok(ready, 'upstream never answered initialize — its SIGTERM handler may not be installed; stream:\n' + buf.slice(0, 400));

        // SIGTERM must reach the process that actually runs the CLI: the `npx tsx`
        // wrapper re-execs a node grandchild, and a signal to the wrapper never
        // reaches it. The re-exec'd process keeps the wrapper's full argv, so it is
        // the sole live process whose argv contains both cli.ts and 'serve'.
        servePid = await findServePid(p.child.pid ?? -1);
        assert.ok(servePid > 0, 'serve grandchild pid never appeared');

        process.kill(servePid, 'SIGTERM');
        const serveGone = await waitPidGone(servePid, 8000);
        assert.ok(serveGone, `serve (pid ${servePid}) still alive 8s after SIGTERM`);
        const gone = await waitPidGone(childPid, 5000);
        assert.ok(gone, `upstream child ${childPid} survived SIGTERM of serve (still alive 5s later)`);

        const log = p.log();
        const escalated = /\bescalat/i.test(log) || /SIGKILL/.test(log);
        if (expectEscalation) {
          assert.ok(escalated, `expected a SIGKILL escalation event for the stubborn upstream; log:\n${log}`);
        } else {
          assert.ok(!escalated, `normal upstream must not need SIGKILL escalation; log:\n${log}`);
        }

        ac.abort();
        try { await reader.cancel(); } catch { /* already closed */ }
      });
    } finally {
      // Teardown must await the child's exit (in case the test failed before the
      // child went away) before SIGKILLing the process group.
      if (childPid > 0) await waitPidGone(childPid, 5000);
      if (servePid > 0) await waitPidGone(servePid, 5000);
    }
    stop(p);
  }

  await shutdownCase('sse-e2e-upstream.ts', false);
  await shutdownCase('stubborn-upstream.ts', true);

  // ---------- bearer token ----------
  {
    const port = await freePort();
    const p = startProxy(writeCfg(port), port, { VEDIS_SERVE_TOKEN: TOKEN });
    procs.push(p);
    await waitListening(p, port);

    await t('token set: /health open; no header -> 401 + WWW-Authenticate: Bearer; wrong -> 401; right -> 200', async () => {
      const h = await rawFetch(`http://127.0.0.1:${port}/health`);
      assert.equal(h.status, 200);
      for (const auth of [undefined, 'Bearer wrong-token', 'Bearer', `Bearer  ${TOKEN}`]) {
        const r = await rawFetch(`http://127.0.0.1:${port}/api/logs`, auth ? { headers: { Authorization: auth } } : {});
        assert.equal(r.status, 401, `Authorization: ${JSON.stringify(auth)} -> ${r.status}`);
        assert.equal(r.headers.get('www-authenticate'), 'Bearer');
        const body = await r.text();
        assert.match(body, /"error"/, `401 body must be JSON, got: ${body}`);
      }
      const ok = await rawFetch(`http://127.0.0.1:${port}/api/logs`, { headers: { Authorization: `Bearer ${TOKEN}` } });
      assert.equal(ok.status, 200);
      const post = await rawFetch(`http://127.0.0.1:${port}/message?sessionId=nope`, {
        method: 'POST', headers: { Authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' }, body: '{}',
      });
      assert.equal(post.status, 404, 'with the token, an unknown session must reach the 404 path, not 401');
    });

    await t('token attacks: case-changing schemes, prefix substrings and trailing junk all 401', async () => {
      // Trailing whitespace (space or tab) is deliberately NOT tested as an attack:
      // node's HTTP parser trims OWS and HTAB around field values before the guard
      // ever sees them (verified against a bare http server), so the guard receives
      // the bare token and matching it is correct.
      for (const auth of [
        `bearer ${TOKEN}`,      // RFC 7235 scheme is case-insensitive, but a lowercase scheme must not be mistaken for a match
        `Bearer ${TOKEN}x`,     // token + trailing char
        `Bearer ${TOKEN.slice(0, -1)}`, // token minus last char
        `Bearer ${TOKEN} extra`,
      ]) {
        const r = await rawFetch(`http://127.0.0.1:${port}/api/logs`, { headers: { Authorization: auth } });
        assert.equal(r.status, 401, `Authorization: ${JSON.stringify(auth)} -> ${r.status}`);
        await r.text();
      }
      // Every rejection above (plus the earlier ones) audited auth_failed, route only,
      // and no audit line may contain the token value.
      const ev = auditEntries().filter((e) => e.event === 'auth_failed');
      // 4 from the earlier token test (undefined, wrong, bare scheme, double space) + 4 here.
      assert.equal(ev.length, 8, 'exactly 8 auth_failed events, got ' + ev.length);
      for (const e of ev) {
        assert.equal(e.detail, '/api/logs');
        assert.ok(!JSON.stringify(e).includes(TOKEN), 'audit event leaked the token: ' + JSON.stringify(e));
      }
    });

    await t('the token value never appears in the proxy log', () => {
      assert.ok(!p.log().includes(TOKEN), 'proxy log leaked the serve token');
    });

    stop(p);
  }

  // ---------- non-local bind refuses without a token ----------
  {
    const port = await freePort();
    const p = startProxy(writeCfg(port, ['  host: 127.2.1.1']), port);
    procs.push(p);
    await t('non-local bind without a token: exits non-zero within 5s, stderr names VEDIS_SERVE_TOKEN and --host', async () => {
      const r = await waitExit(p, 5000);
      assert.notEqual(r.code, 0, 'exit code: ' + JSON.stringify(r));
      assert.match(p.log(), /VEDIS_SERVE_TOKEN/);
      assert.match(p.log(), /--host/);
      assert.ok(!p.log().includes(TOKEN));
    });

    const port2 = await freePort();
    const p2 = startProxy(writeCfg(port2, ['  host: 127.2.1.1']), port2, { VEDIS_SERVE_TOKEN: TOKEN });
    procs.push(p2);
    await t('non-local bind WITH a token starts normally', async () => {
      await waitListening(p2, port2);
      const r = await rawFetch(`http://127.2.1.1:${port2}/health`);
      assert.equal(r.status, 200);
      stop(p2);
    });

    const port3 = await freePort();
    const p3 = startProxy(writeCfg(port3, ['  host: 127.2.1.1']), port3, {}, ['--allow-insecure-remote']);
    procs.push(p3);
    await t('--allow-insecure-remote: starts anyway with a loud stderr warning', async () => {
      await waitListening(p3, port3);
      assert.match(p3.log(), /WARNING|insecure/i, 'expected a loud warning on stderr');
      stop(p3);
    });
  }

  // ---------- Host header ----------
  {
    const port = await freePort();
    const p = startProxy(writeCfg(port, ['  allowedHosts:', "    - 'vedis.test'"]), port);
    procs.push(p);
    await waitListening(p, port);

    await t('Host header: foreign hostname -> 403; configured allowedHosts name -> 200', async () => {
      const bad = await rawHttpRequest(port, '/health', { Host: 'evil.example' });
      assert.equal(bad.status, 403);
      const badPort = await rawHttpRequest(port, '/health', { Host: 'evil.example:8080' });
      assert.equal(badPort.status, 403);
      const good = await rawHttpRequest(port, '/health', { Host: `vedis.test:${port}` });
      assert.equal(good.status, 200);
      // Attacks: case changes and a suffix/prefix of an allowed name must not match.
      const caseBad = await rawHttpRequest(port, '/health', { Host: 'EVIL.example' });
      assert.equal(caseBad.status, 403, 'uppercase foreign Host escaped the check');
      const suffix = await rawHttpRequest(port, '/health', { Host: 'vedis.test.evil' });
      assert.equal(suffix.status, 403, 'suffixed allowedHosts name escaped the check');
      const prefix = await rawHttpRequest(port, '/health', { Host: 'vedis' });
      assert.equal(prefix.status, 403, 'prefix of allowedHosts name escaped the check');
      // Allowed names still work with any case and any port.
      const goodCase = await rawHttpRequest(port, '/health', { Host: 'VEDIS.TEST' });
      assert.equal(goodCase.status, 200, 'case-insensitive allowed Host rejected');
      const goodOther = await rawHttpRequest(port, '/health', { Host: 'vedis.test:9999' });
      assert.equal(goodOther.status, 200, 'allowed Host on another port rejected');
      // A rejected Host must land in the audit log as host_rejected, route only.
      const ev = auditEntries().filter((e) => e.event === 'host_rejected');
      assert.equal(ev.length, 2 + 3, 'exactly five host_rejected audit events, got ' + ev.length);
      assert.equal(ev[0].detail, '/health');
      assert.ok(!JSON.stringify(ev).includes('evil.example'), 'audit detail must not contain the header value');
    });

    stop(p);
  }

  // ---------- session cap ----------
  {
    const port = await freePort();
    const p = startProxy(writeCfg(port, ['  maxSessions: 2']), port);
    procs.push(p);
    await waitListening(p, port);

    await t('maxSessions: 2 -> 3rd GET /sse is 503, exactly 2 upstream children, audit event session_limit', async () => {
      const streams: Array<{ ac: AbortController; r: Response }> = [];
      const openOne = async (): Promise<{ ac: AbortController; r: Response }> => {
        const ac = new AbortController();
        const r = await sseStream(port, ac.signal);
        streams.push({ ac, r });
        return { ac, r };
      };
      const readEndpoint = async (r: Response): Promise<void> => {
        const reader = r.body!.getReader();
        const dec = new TextDecoder();
        let buf = '';
        const deadline = Date.now() + 20000;
        while (!/data: \/message\?sessionId=/.test(buf) && Date.now() < deadline) {
          const { value } = await reader.read();
          if (!value) break;
          buf += dec.decode(value, { stream: true });
        }
        assert.match(buf, /data: \/message\?sessionId=/, 'no session endpoint; got: ' + buf.slice(0, 200));
      };
      const a = await openOne(); await readEndpoint(a.r);
      const b = await openOne(); await readEndpoint(b.r);
      const third = await rawFetch(`http://127.0.0.1:${port}/sse`, { headers: { accept: 'text/event-stream' } });
      assert.equal(third.status, 503, '3rd /sse status: ' + third.status);
      await third.text();

      // Exactly two upstream children: the two sessions, none for the rejected
      // third. Polled because the upstream is `npx tsx`, which takes ~1 s to spawn
      // and register; counted as process groups (see countUpstreamGroups).
      const groups = await waitUpstreamGroups(2);
      assert.equal(groups, 2, `expected exactly 2 upstream children, saw ${groups}:\n` + (await rawUpstreamPs()));

      for (const s of streams) s.ac.abort();
      // Wait until the server has released both sessions (upstream groups gone)
      // before the next test reuses this cap-2 server; otherwise the race test
      // below can hit a still-full cap and see 5x 503.
      const released = await waitUpstreamGroups(0);
      assert.equal(released, 0, `upstream groups still alive after abort:\n` + (await rawUpstreamPs()));
      for (let i = 0; i < 50; i++) {
        const ev = auditEntries().filter((e) => e.event === 'session_limit');
        if (ev.length > 0) {
          assert.equal(ev.length, 1, 'exactly one session_limit audit event, got ' + ev.length);
          assert.ok(!JSON.stringify(ev[0]).includes(TOKEN));
          return;
        }
        await sleep(100);
      }
      assert.fail('no session_limit audit event after 5s');
    });

    await t('session-cap race: 5 concurrent GET /sse with maxSessions 2 -> exactly 2 accepted, 3x 503, no extra spawn', async () => {
      // The cap must be counted at admission, before any spawn: five simultaneous
      // requests must not all pass a check-then-act race.
      const tries = await Promise.all(
        Array.from({ length: 5 }, async () => {
          const ac = new AbortController();
          try {
            const r = await sseStream(port, ac.signal);
            return { status: r.status, ac };
          } catch (e) {
            return { status: -1, ac };
          }
        }),
      );
      const okStreams = tries.filter((x) => x.status === 200);
      const rejected = tries.filter((x) => x.status === 503);
      assert.equal(okStreams.length, 2, `expected 2 accepted streams, got ${okStreams.length}`);
      assert.equal(rejected.length, 3, `expected 3x 503, got ${rejected.length}`);
      // Still exactly 2 upstream process groups in total: the race spawned nothing extra.
      const raceGroups = await waitUpstreamGroups(2);
      assert.equal(raceGroups, 2, `race spawned extra upstream children, saw ${raceGroups}:\n` + (await rawUpstreamPs()));
      for (const s of tries) s.ac.abort();
      const released = await waitUpstreamGroups(0);
      assert.equal(released, 0, `upstream groups still alive after abort:\n` + (await rawUpstreamPs()));
    });

    stop(p);
  }

  // ---------- maxSessions config validation (deny by default) ----------
  {
    const port = await freePort();
    const p = startProxy(writeCfg(port, ['  maxSessions: abc']), port);
    procs.push(p);
    await waitListening(p, port);

    await t('invalid maxSessions warns on stderr naming the key and falls back to the default cap of 16', async () => {
      // The warning must name the key (deny by default: no silent fallback).
      assert.match(p.log(), /invalid server maxSessions "abc"/, 'no maxSessions warning in:\n' + p.log().slice(-600));
      // The fallback must be the documented default (16), live: 16 concurrent /sse
      // streams are accepted and the 17th is 503. If the invalid value reached the
      // cap check unvalidated, Number('abc') = NaN makes every comparison false and
      // the 17th stream would be accepted.
      const streams: Array<{ ac: AbortController; r: Response }> = [];
      const statuses: number[] = [];
      for (let i = 0; i < 17; i++) {
        const ac = new AbortController();
        const r = await sseStream(port, ac.signal);
        streams.push({ ac, r });
        statuses.push(r.status);
      }
      assert.equal(statuses.filter((s) => s === 200).length, 16, 'expected 16 accepted streams, got ' + statuses.join(','));
      assert.equal(statuses.filter((s) => s === 503).length, 1, 'expected exactly one 503, got ' + statuses.join(','));
      for (const s of streams) s.ac.abort();
    });

    stop(p);
  }

  // Teardown: drain every stream, kill every proxy and prove the event loop is
  // empty before exiting (an open handle here is what made runs never exit).
  await stopAll(procs);
  const leftover = await settleLoop();
  assert.deepEqual(leftover, [], 'event loop still holds handles after teardown: ' + leftover.join(','));
  rmSync(dir, { recursive: true, force: true });

  const failed = results.filter((r) => r.error);
  console.log(`\n${results.length - failed.length}/${results.length} serve-security tests pass`);
  if (failed.length) process.exit(1);
}

void main().catch((e) => { console.error(e); process.exit(1); });
