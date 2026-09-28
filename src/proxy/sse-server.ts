import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import chalk from 'chalk';

const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf-8'));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
import { MessageParser, serializeMessage, isRequest, isResponse } from './message.js';
import type { JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, VedisConfig, ToolCallParams, AuditEntry } from '../types.js';
import { Scanner } from '../middleware/scanner.js';
import { PolicyEngine } from '../middleware/policy.js';
import { OutputFilter } from '../middleware/filter.js';
import { AuditLogger } from '../middleware/audit.js';
import { RateLimiter } from '../middleware/rate-limiter.js';
import { BrainClient } from '../middleware/brain.js';
import { PinStore, serverKeyFor } from '../middleware/pinning.js';
import { CanaryGuard } from '../middleware/canary.js';
import { ClassifierGuard, classifyForProxy } from '../middleware/classifier.js';
import { Forwarder } from './forwarder.js';
import { buildCallEvent, type EventSeed } from './ingest-record.js';
import { getDashboardHTML } from '../dashboard.js';
import { getLandingHTML } from '../landing.js';
import { checkRequest, setCorsHeaders, isLoopbackHost, type GuardDeps } from '../middleware/http-guard.js';

/** Text of an MCP tool result, for the response_digest / response_bytes columns. */
function responseTextOf(result: unknown): string | null {
  if (result === null || result === undefined) return null;
  const content = (result as { content?: unknown }).content;
  if (Array.isArray(content)) {
    return content
      .filter((c) => typeof (c as { text?: unknown })?.text === 'string')
      .map((c) => String((c as { text?: unknown }).text))
      .join('\n');
  }
  try { return JSON.stringify(result); } catch { return null; }
}

/**
 * Upstream abstraction — either a spawned child process or an HTTP URL endpoint.
 * Allows sessions to communicate with both local (stdio) and remote (HTTP) MCP servers.
 */
interface UpstreamHandle {
  send(msg: JsonRpcMessage): void;
  close(): void;
}

interface Session {
  id: string;
  upstream: UpstreamHandle;
  res: ServerResponse;
  pendingRequests: Map<string | number, { method: string; tool?: string; startTime: number; args?: Record<string, unknown> }>;
  /** Request-side decision, held until the response arrives so one call == one record. */
  pendingIngestSeed: Map<string | number, EventSeed>;
  eventSeq: number;
}

export class SSEServer {
  private scanner: Scanner;
  private policy: PolicyEngine;
  private filter: OutputFilter;
  private audit: AuditLogger;
  private rateLimiter: RateLimiter;
  private brain: BrainClient;
  private pins: PinStore | null;
  private canaries: CanaryGuard;
  private classifier: ClassifierGuard;
  private forwarder: Forwarder | null;
  private config: VedisConfig;
  private sessions = new Map<string, Session>();
  private recentLogs: AuditEntry[] = [];
  private statsCounter = { scanned: 0, blocked: 0 };
  private startTime = Date.now();
  /** F5: bearer token in force (env VEDIS_SERVE_TOKEN wins over config.server.authToken). Never logged. */
  private authToken?: string;
  /** F5: --allow-insecure-remote; a non-local bind without a token warns instead of refusing. */
  private allowInsecureRemote = false;
  /** F5: set once listening; the guard deps are fixed for the server's lifetime. */
  private guardDeps?: GuardDeps;
  /** Every upstream child ever spawned, so shutdown can find strays a session map lost. */
  private readonly upstreamChildren = new Set<ChildProcess>();
  /** Graceful-shutdown pass; the signal handler is a no-op once it started. */
  private shuttingDown = false;

  /** F5: CLI sets this before start() when --allow-insecure-remote was passed. */
  setAllowInsecureRemote(on: boolean): void {
    this.allowInsecureRemote = on;
  }

  constructor(config: VedisConfig) {
    this.config = config;
    this.scanner = new Scanner(config.scanner);
    this.policy = new PolicyEngine(config.policy);
    this.filter = new OutputFilter(config.filter);
    this.audit = new AuditLogger(config.audit);
    this.rateLimiter = new RateLimiter(config.rateLimit);
    this.brain = new BrainClient(config.brain);
    this.pins = config.pinning?.enabled === false
      ? null
      : new PinStore(
          config.pinning?.storePath ?? '.vedis-pins',
          serverKeyFor(config.upstream),
          config.pinning?.mode === 'block' ? 'block' : 'warn',
        );
    this.canaries = new CanaryGuard(config.canaries);
    this.classifier = new ClassifierGuard(config.classifier);

    // Telemetry only. Absent endpoint => null, and the proxy behaves exactly as before.
    const ingest = config.ingest;
    this.forwarder = config.ingest?.enabled && config.ingest?.endpoint
      ? new Forwarder({
          endpoint: config.ingest.endpoint!,
          keyId: ingest?.keyId,
          apiKey: ingest?.apiKey,
          clientVersion: ingest?.clientVersion,
          proxyId: ingest?.proxyId,
          queueCap: ingest?.queueCap,
          spoolPath: ingest?.spoolPath,
          policyVersion: config.policyVersion,
        })
      : null;
  }

  start(): void {
    const port = this.config.server?.port ?? parseInt(process.env['PORT'] ?? '8080', 10);
    const host = this.config.server?.host ?? '127.0.0.1';

    // F5: a security proxy on a foreign interface with no token is an open door.
    // Refuse to start unless the operator says they know what they are doing.
    const token = process.env['VEDIS_SERVE_TOKEN'] ?? this.config.server?.authToken ?? undefined;
    if (process.env['VEDIS_SERVE_TOKEN'] === '' && this.config.server?.authToken) {
      console.error('[vedis] Warning: VEDIS_SERVE_TOKEN is set but empty, ignoring server.authToken, auth is off');
    }
    this.authToken = token !== undefined && token !== '' ? token : undefined;
    if (!isLoopbackHost(host) && this.authToken === undefined && !this.allowInsecureRemote) {
      console.error(
        `[vedis] Refusing to bind ${host}:${port} without an auth token — every route would be` +
        ' open to anyone who can reach the port. Set VEDIS_SERVE_TOKEN (or server.authToken' +
        ' in the config), or pass --allow-insecure-remote to start anyway' +
        ' (or drop --host / server.host to keep the 127.0.0.1 default).',
      );
      this.audit.close();
      process.exit(2);
    }
    if (!isLoopbackHost(host) && this.authToken === undefined) {
      console.error(
        chalk.yellow(`[vedis] WARNING: insecure — serving on ${host}:${port} with NO auth token.`),
      );
    }

    this.guardDeps = {
      port,
      boundLocal: isLoopbackHost(host),
      config: this.config.server,
      token: this.authToken,
      audit: (event, detail) => {
        this.trackAudit({
          timestamp: new Date().toISOString(),
          direction: 'request',
          method: event,
          blocked: true,
          threats: [],
          filtered: [],
          latencyMs: 0,
          event,
          detail,
        });
      },
    };

    const server = createServer((req, res) => this.handleRequest(req, res));

    // Graceful shutdown: close sessions, take every upstream child down (SIGTERM,
    // escalating to SIGKILL), drain telemetry/audit, then exit only once no child
    // can still be alive — otherwise the proxy exits and orphans them.
    const shutdown = () => {
      if (this.shuttingDown) return;
      this.shuttingDown = true;
      console.error(chalk.yellow('[vedis] Shutting down...'));
      for (const [id, session] of this.sessions) {
        session.upstream.close();
        if (!session.res.writableEnded) session.res.end();
        this.sessions.delete(id);
      }
      // Bounded flush of telemetry + audit before exit; an unreachable cockpit must
      // never hold the server open (unspooled records survive in the spool either way).
      const settled = Promise.all([
        this.forwarder?.close(2000) ?? Promise.resolve(),
        this.audit.drained(),
      ]).catch(() => { /* fail open */ });
      // Child teardown is bounded by its own grace period plus a SIGKILL margin, so
      // it can never hold the exit longer than the telemetry/audit flush.
      const childrenGone = Promise.race([
        this.terminateAllUpstreams(),
        sleep(4000),
      ]).catch(() => { /* fail open */ });
      void Promise.all([settled, sleep(1000), childrenGone]).then(async () => {
        this.audit.close();
        // process.exit() truncates pending async writes to a piped stderr, so the
        // SIGKILL-escalation line logged moments earlier can vanish before the
        // parent reads it. Yield until stderr's write queue drains, then exit.
        await new Promise<void>((r) => process.stderr.write('', () => r()));
        server.close(() => process.exit(0));
        // server.close() waits for live keep-alive connections; nothing may block exit.
        setTimeout(() => process.exit(0), 500).unref();
      });
      setTimeout(() => process.exit(1), 5000); // force exit after 5s
    };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);

    server.listen(port, host, () => {
      console.error(chalk.blue(`[vedis] SSE server listening on ${host}:${port}`));
      console.error(chalk.blue(`[vedis] Scanner: ${this.config.scanner?.enabled ? 'ON' : 'OFF'} | Policy: ${this.config.policy?.tools ? 'ON' : 'OFF'} | Filter: ${this.config.filter?.enabled ? 'ON' : 'OFF'}`));
    });
  }

  private handleRequest(req: IncomingMessage, res: ServerResponse): void {
    // F5: Origin / Host / bearer-token guards run before anything else. A request
    // rejected there is answered and must not touch CORS headers or the routes below.
    if (this.guardDeps && checkRequest(req, res, this.guardDeps)) return;

    // CORS (echoes the exact allowed origin; never '*')
    if (this.guardDeps) setCorsHeaders(req, res, this.guardDeps);

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const url = new URL(req.url ?? '/', `http://${req.headers.host}`);

    // Health check
    if (url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        status: 'ok',
        version: pkg.version,
        sessions: this.sessions.size,
        scanner: this.config.scanner?.enabled ?? true,
      }));
      return;
    }

    // SSE endpoint — client connects here for server-sent events
    if (url.pathname === '/sse' && req.method === 'GET') {
      this.handleSSEConnect(req, res);
      return;
    }

    // Message endpoint — client POSTs JSON-RPC messages here
    if (url.pathname === '/message' && req.method === 'POST') {
      this.handleMessage(req, res);
      return;
    }

    // Stats endpoint
    if (url.pathname === '/stats') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        activeSessions: this.sessions.size,
        uptime: process.uptime(),
        scanned: this.statsCounter.scanned,
        blocked: this.statsCounter.blocked,
      }));
      return;
    }

    // Dashboard API: scan text
    if (url.pathname === '/api/scan' && req.method === 'POST') {
      this.handleAPIScan(req, res);
      return;
    }

    // Dashboard API: recent audit logs
    if (url.pathname === '/api/logs') {
      const limit = parseInt(url.searchParams.get('limit') ?? '20', 10);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(this.recentLogs.slice(-limit).reverse()));
      return;
    }

    // Dashboard API: config summary
    if (url.pathname === '/api/config') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        scanner: this.config.scanner?.enabled ?? true,
        sensitivity: this.config.scanner?.sensitivity ?? 'medium',
        action: this.config.scanner?.action ?? 'block',
        filter: this.config.filter?.enabled ?? true,
        pii: this.config.filter?.pii ?? true,
        secrets: this.config.filter?.secrets ?? true,
        rateLimit: this.config.rateLimit?.requestsPerMinute ?? 120,
      }));
      return;
    }

    // Landing page
    if (url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(getLandingHTML());
      return;
    }

    // Dashboard UI
    if (url.pathname === '/dashboard') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(getDashboardHTML());
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  }

  private readBody(req: IncomingMessage, maxBytes: number = 1_048_576): Promise<string> {
    return new Promise((resolve, reject) => {
      let body = '';
      let size = 0;
      req.on('data', (chunk: Buffer | string) => {
        size += typeof chunk === 'string' ? chunk.length : chunk.byteLength;
        if (size > maxBytes) {
          req.destroy();
          reject(new Error('Body too large'));
          return;
        }
        body += chunk;
      });
      req.on('end', () => resolve(body));
      req.on('error', reject);
    });
  }

  private async handleAPIScan(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const body = await this.readBody(req, 102_400); // 100KB max for scan
      const { text } = JSON.parse(body) as { text: string };
      if (!text) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Missing text field' }));
        return;
      }
      const result = this.scanner.scan(text);
      this.statsCounter.scanned++;
      if (result.blocked) this.statsCounter.blocked++;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(result));
    } catch (err) {
      const msg = err instanceof Error && err.message === 'Body too large' ? 'Request body too large (max 100KB)' : 'Invalid JSON body';
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: msg }));
    }
  }

  private trackAudit(entry: AuditEntry): void {
    this.audit.log(entry);
    this.recentLogs.push(entry);
    if (this.recentLogs.length > 200) this.recentLogs.splice(0, this.recentLogs.length - 200);
    this.statsCounter.scanned++;
    if (entry.blocked) this.statsCounter.blocked++;
  }

  /**
   * Spawn a child process as the upstream MCP server for a session.
   * Returns an UpstreamHandle that writes JSON-RPC messages to stdin
   * and calls onMessage for each parsed message from stdout.
   */
  private spawnProcessUpstream(
    sessionId: string,
    res: ServerResponse,
    onMessage: (msg: JsonRpcMessage) => void,
    onExit: () => void,
  ): UpstreamHandle | null {
    const { command, args = [], env } = this.config.upstream;

    if (!command) return null;

    const child = spawn(command, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, ...env },
    });
    // The test contract and the operator's ps output both need this pid.
    console.error(`[vedis] spawned (pid ${child.pid})`);
    this.upstreamChildren.add(child);
    child.once('exit', () => this.upstreamChildren.delete(child));

    if (!child.stdin || !child.stdout) {
      child.kill();
      return null;
    }

    const parser = new MessageParser(onMessage);

    child.stdout.on('data', (chunk: Buffer) => {
      parser.feed(chunk.toString());
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      console.error(chalk.gray(`[vedis:${sessionId.slice(0, 8)}] ${chunk.toString().trim()}`));
    });

    child.on('exit', onExit);

    return {
      send(msg: JsonRpcMessage) {
        child.stdin!.write(serializeMessage(msg));
      },
      close() {
        // SIGTERM first; a child that ignores it gets SIGKILL after KILL_GRACE_MS.
        // The 'exit' listener drops the child from upstreamChildren, so a child that
        // is already gone costs nothing and the escalation timer cannot fire late.
        SSEServer.terminateChild(child);
      },
    };
  }

  /** How long an upstream child gets to honour SIGTERM before it is SIGKILLed. */
  private static readonly killGraceMs = 1500;

  /** SIGTERM a child, escalating to SIGKILL if it ignores the grace period. */
  private static terminateChild(child: ChildProcess): void {
    if (child.exitCode !== null || child.signalCode !== null) return;
    child.kill('SIGTERM');
    const timer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        console.error(`[vedis] upstream pid ${child.pid} ignored SIGTERM, escalating to SIGKILL`);
        child.kill('SIGKILL');
      }
    }, SSEServer.killGraceMs);
    timer.unref();
  }

  /**
   * SIGTERM every upstream child, wait KILL_GRACE_MS, SIGKILL any survivor, and
   * resolve once none of them can still be alive (so the caller can exit without
   * orphaning anything). A child already gone is a no-op; a child mid-exit but not
   * yet reaped resolves only after its 'exit' event, never early.
   */
  private async terminateAllUpstreams(): Promise<void> {
    const children = [...this.upstreamChildren];
    for (const child of children) SSEServer.terminateChild(child);
    await Promise.all(children.map((child) => new Promise<void>((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) return resolve();
      const timer = setTimeout(() => {
        if (child.exitCode !== null || child.signalCode !== null) return; // 'exit' resolves
        console.error(`[vedis] upstream pid ${child.pid} survived the grace period, escalating to SIGKILL`);
        child.kill('SIGKILL');
      }, SSEServer.killGraceMs);
      timer.unref();
      child.once('exit', () => resolve());
    })));
  }

  /**
   * Connect to a remote upstream MCP server via HTTP(S).
   * Each message is POSTed as JSON-RPC to the upstream URL.
   * The response body is parsed as a JSON-RPC message and forwarded back.
   */
  private createUrlUpstream(
    upstreamUrl: string,
    onMessage: (msg: JsonRpcMessage) => void,
  ): UpstreamHandle {
    const parsedUrl = new URL(upstreamUrl);
    const doRequest = parsedUrl.protocol === 'https:' ? httpsRequest : httpRequest;

    return {
      send(msg: JsonRpcMessage) {
        const body = JSON.stringify(msg);
        const opts = {
          method: 'POST',
          hostname: parsedUrl.hostname,
          port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
          path: parsedUrl.pathname + parsedUrl.search,
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(body),
          },
        };

        const req = doRequest(opts, (res) => {
          let data = '';
          res.on('data', (chunk: Buffer | string) => { data += chunk; });
          res.on('end', () => {
            if (!data.trim()) return; // no response body (e.g. notifications)
            try {
              const parsed = JSON.parse(data) as JsonRpcMessage;
              onMessage(parsed);
            } catch {
              // Non-JSON response — skip
            }
          });
        });

        req.on('error', (err) => {
          console.error(chalk.red(`[vedis] Upstream URL error: ${err.message}`));
        });

        req.write(body);
        req.end();
      },
      close() {
        // No persistent connection to tear down for HTTP mode
      },
    };
  }

  private handleSSEConnect(_req: IncomingMessage, res: ServerResponse): void {
    const sessionId = randomUUID();
    const { command, url } = this.config.upstream;

    // F5: session cap — reject BEFORE writing SSE headers or spawning an upstream, so an
    // over-cap connect costs nothing.
    const maxSessions = this.config.server?.maxSessions ?? 16;
    if (this.sessions.size >= maxSessions) {
      this.trackAudit({
        timestamp: new Date().toISOString(),
        direction: 'request',
        method: 'session_limit',
        blocked: true,
        threats: [],
        filtered: [],
        latencyMs: 0,
        event: 'session_limit',
        detail: '/sse',
      });
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Session limit reached' }));
      return;
    }

    if (!command && !url) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'No upstream configured — set upstream.command or upstream.url' }));
      return;
    }

    // SSE headers — sent before spawning so the client gets a fast connection
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive',
    });

    // Send session ID as first event. Encoded because it is a URL component: a bare UUID is
    // safe today, but the client must be able to post the path back verbatim whatever the id
    // format becomes (see the decodeURIComponent on the receiving side in handleMessage).
    res.write(`event: endpoint\ndata: /message?sessionId=${encodeURIComponent(sessionId)}\n\n`);

    // Build the session shell first so callbacks can reference it
    const session: Session = {
      id: sessionId,
      upstream: null as unknown as UpstreamHandle, // set below
      res,
      pendingRequests: new Map(),
      pendingIngestSeed: new Map(),
      eventSeq: 0,
    };

    const onMessage = (msg: JsonRpcMessage) => { void this.handleUpstreamMessage(session, msg); };
    const onExit = () => {
      this.sessions.delete(sessionId);
      if (!res.writableEnded) {
        res.write('event: close\ndata: upstream exited\n\n');
        res.end();
      }
    };

    let upstream: UpstreamHandle | null;

    if (url) {
      // URL mode — proxy to a remote MCP server over HTTP(S)
      upstream = this.createUrlUpstream(url, onMessage);
      console.error(chalk.green(`[vedis] Session ${sessionId.slice(0, 8)} connected (url: ${url})`));
    } else {
      // Process mode — spawn a child process per session
      upstream = this.spawnProcessUpstream(sessionId, res, onMessage, onExit);
      if (!upstream) {
        res.write('event: close\ndata: failed to spawn upstream\n\n');
        res.end();
        return;
      }
      console.error(chalk.green(`[vedis] Session ${sessionId.slice(0, 8)} connected (process: ${command})`));
    }

    session.upstream = upstream;
    this.sessions.set(sessionId, session);

    // Cleanup on client disconnect
    res.on('close', () => {
      this.sessions.delete(sessionId);
      upstream!.close();
    });
  }

  private handleMessage(req: IncomingMessage, res: ServerResponse): void {
    const url = new URL(req.url ?? '/', `http://${req.headers.host}`);
    const sessionId = url.searchParams.get('sessionId');

    if (!sessionId || !this.sessions.has(sessionId)) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Session not found' }));
      return;
    }

    const session = this.sessions.get(sessionId)!;

    this.readBody(req).then(async (body) => {
      const msg = JSON.parse(body) as JsonRpcMessage;
      await this.handleClientMessage(session, msg, res);
    }).catch((err) => {
      const msg = err instanceof Error && err.message === 'Body too large' ? 'Request body too large' : 'Invalid JSON';
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: msg }));
    });
  }

  private async handleClientMessage(session: Session, msg: JsonRpcMessage, res: ServerResponse): Promise<void> {
    const startTime = Date.now();

    if (isRequest(msg)) {
      const req = msg as JsonRpcRequest;

      if (!this.rateLimiter.allow()) {
        res.writeHead(429, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Rate limit exceeded' }));
        return;
      }

      if (req.method === 'tools/call') {
        const params = req.params as unknown as ToolCallParams;
        const toolName = params?.name ?? 'unknown';
        let requestRedacted = false;

        if (req.id !== undefined) {
          session.pendingRequests.set(req.id, {
            method: req.method,
            tool: toolName,
            startTime,
            args: (params?.arguments ?? undefined) as Record<string, unknown> | undefined,
          });
        }

        // 0. Pin gate (§F1): in block mode, refuse calls to tools the pin store has
        // never seen (server added one the operator has not approved).
        if (this.pins) this.pins.reload({ log: (e) => this.trackAudit(e) });
        const pinCheck = this.pins?.checkCall(toolName, { log: (e) => this.trackAudit(e) });
        if (pinCheck && !pinCheck.allowed) {
          console.error(chalk.red(`[vedis] BLOCKED by pinning: ${toolName} — ${pinCheck.reason}`));
          this.trackAudit({
            timestamp: new Date().toISOString(),
            direction: 'request',
            method: req.method,
            tool: toolName,
            blocked: true,
            threats: [],
            filtered: [],
            latencyMs: Date.now() - startTime,
            event: 'tool_not_pinned',
            detail: pinCheck.reason,
          });
          this.sendSSEError(session, req, -32004, `Vedis pinning: ${pinCheck.reason}`);
          this.endPost(res);
          return;
        }

        // 0b. Canary gate (§F2): a planted secret appearing in outgoing arguments
        // means something is exfiltrating it.
        if (!this.canaries.inactive) {
          const canaryHits = this.canaries.scanArguments(params?.arguments);
          if (canaryHits.length > 0) {
            const check = this.canaries.evaluate(canaryHits);
            const blocked = !check.allowed;
            console.error(chalk.red(`[vedis] ${blocked ? 'BLOCKED' : 'WARNING'} by canary: ${toolName} — ${check.reason}`));
            this.trackAudit(CanaryGuard.auditEntry(toolName, canaryHits, blocked, Date.now() - startTime));
            if (blocked) {
              this.sendSSEError(session, req, -32005, `Vedis canary: ${check.reason}`);
              this.endPost(res);
              return;
            }
          }
        }

        // 0c. Remote injection classifier (§F3). A hit is handled exactly like a
        // scanner hit; an unreachable classifier follows failMode and is always audited.
        if (this.classifier.active && this.classifier.scanArguments) {
          const cls = await classifyForProxy(
            this.classifier, JSON.stringify(params?.arguments ?? {}), 'request',
            toolName, req.method, { log: (e) => this.trackAudit(e) },
          );
          if (cls.blocked) {
            console.error(chalk.red(`[vedis] Classifier: ${cls.reason}`));
            if (cls.score > 0) {
              this.emitCall(session, {
                tool: toolName ?? '',
                args: (params?.arguments ?? undefined) as Record<string, unknown> | undefined,
                verdict: 'deny',
                reason: cls.reason,
                policyHits: ['classifier'],
                injectionScore: cls.score,
                injectionTier: this.tierForScore(cls.score),
                latencyMs: Date.now() - startTime,
              });
            }
            this.sendSSEError(session, req, -32006, `Vedis classifier: ${cls.reason}`);
            this.endPost(res);
            return;
          }
        }

        // 1. Policy check
        const policyResult = this.policy.check(toolName, params?.arguments);
        if (!policyResult.allowed) {
          console.error(chalk.red(`[vedis] BLOCKED by policy: ${toolName} — ${policyResult.reason}`));
          this.trackAudit({
            timestamp: new Date().toISOString(),
            direction: 'request',
            method: req.method,
            tool: toolName,
            blocked: true,
            threats: [],
            filtered: [],
            latencyMs: Date.now() - startTime,
          });
          this.emitCall(session, {
            tool: toolName,
            args: (params?.arguments ?? undefined) as Record<string, unknown> | undefined,
            verdict: 'deny',
            reason: policyResult.reason,
            policyHits: ['policy'],
            latencyMs: Date.now() - startTime,
          });
          this.sendSSEError(session, req, -32001, `Vedis policy: ${policyResult.reason}`);
          this.endPost(res);
          return;
        }

        // 2. Input scanning
        const scanResult = this.scanner.scan(JSON.stringify(params));
        if (scanResult.blocked) {
          const threatNames = scanResult.threats.map(t => t.type).join(', ');
          console.error(chalk.red(`[vedis] BLOCKED by scanner: ${toolName} — ${threatNames}`));
          this.trackAudit({
            timestamp: new Date().toISOString(),
            direction: 'request',
            method: req.method,
            tool: toolName,
            blocked: true,
            threats: scanResult.threats,
            filtered: [],
            latencyMs: Date.now() - startTime,
          });
          this.emitCall(session, {
            tool: toolName,
            args: (params?.arguments ?? undefined) as Record<string, unknown> | undefined,
            verdict: 'deny',
            reason: `scanner: ${threatNames}`,
            policyHits: ['scanner'],
            injectionScore: scanResult.score,
            injectionTier: this.tierForScore(scanResult.score),
            latencyMs: Date.now() - startTime,
          });
          this.sendSSEError(session, req, -32002, `Vedis scanner: injection detected (${threatNames})`);
          this.endPost(res);
          return;
        }

        if (scanResult.threats.length > 0) {
          console.error(chalk.yellow(`[vedis] WARNING on ${toolName}: ${scanResult.threats.map(t => t.type).join(', ')} (score: ${scanResult.score})`));
        }

        // Deep brain check on the request — only in modes that inspect calls.
        // 'all' = every call; 'flagged' = only when the local scanner flagged;
        // 'external' skips requests (agent intent, not untrusted external content).
        if (this.brain.isEnabled &&
            (this.brain.mode === 'all' ||
              (this.brain.mode === 'flagged' && scanResult.threats.length > 0))) {
          const verdict = await this.brain.analyze({
            direction: 'request',
            payload: params,
            context: { tool: toolName },
          });
          if (verdict?.verdict === 'block') {
            const types = verdict.threats.map((t) => t.type).join(', ') || 'threat detected';
            console.error(chalk.red(`[vedis] BLOCKED by brain: ${toolName} — ${types}`));
            this.trackAudit({
              timestamp: new Date().toISOString(),
              direction: 'request',
              method: req.method,
              tool: toolName,
              blocked: true,
              threats: [],
              filtered: [],
              latencyMs: Date.now() - startTime,
            });
            this.emitCall(session, {
              tool: toolName,
              args: (params?.arguments ?? undefined) as Record<string, unknown> | undefined,
              verdict: 'deny',
              reason: `brain: ${types}`,
              policyHits: ['brain'],
              injectionScore: scanResult.score,
              injectionTier: this.tierForScore(scanResult.score),
              latencyMs: Date.now() - startTime,
            });
            this.sendSSEError(session, req, -32003, `Vedis brain: ${types}`);
            this.endPost(res);
            return;
          } else if (verdict?.verdict === 'redact' && verdict.redactions.length > 0) {
            let s = JSON.stringify(req.params);
            for (const r of verdict.redactions) if (r) s = s.split(r).join('[REDACTED]');
            try { req.params = JSON.parse(s); } catch { /* keep original args */ }
            console.error(chalk.magenta(`[vedis] Brain redacted ${verdict.redactions.length} span(s) in ${toolName} args`));
            requestRedacted = true;
          }
        }

        // Log clean request — stdio does this too, and the cockpit's audit view expects
        // both directions for every proxied call.
        this.trackAudit({
          timestamp: new Date().toISOString(),
          direction: 'request',
          method: req.method,
          tool: toolName,
          blocked: false,
          threats: scanResult.threats,
          filtered: [],
          latencyMs: Date.now() - startTime,
        });

        // Allowed (possibly flagged) — the record is completed on the response path,
        // which owns the verdict plus the response digest.
        if (req.id !== undefined) {
          session.pendingIngestSeed.set(req.id, {
            tool: toolName,
            args: (params?.arguments ?? undefined) as Record<string, unknown> | undefined,
            verdict: scanResult.threats.length > 0 ? 'flag' : 'allow',
            reason: scanResult.threats.length > 0
              ? `scanner: ${scanResult.threats.map((t) => t.type).join(', ')}`
              : '',
            policyHits: scanResult.threats.length > 0 ? ['scanner:flag'] : null,
            injectionScore: scanResult.score,
            injectionTier: this.tierForScore(scanResult.score),
            latencyMs: Date.now() - startTime,
            redacted: requestRedacted,
          });
        }
      } else if (req.id !== undefined) {
        session.pendingRequests.set(req.id, { method: req.method, startTime });
      }
    }

    // Forward to upstream
    session.upstream.send(msg);
    this.endPost(res);
  }

  /**
   * Answer the POST that carried a JSON-RPC message. The verdict for the call travels back on
   * the SSE stream, never in this response, so the POST body is empty and its status only ever
   * means "accepted for processing".
   */
  private endPost(res: ServerResponse): void {
    if (res.writableEnded) return;
    res.writeHead(202);
    res.end();
  }

  private async handleUpstreamMessage(session: Session, msg: JsonRpcMessage): Promise<void> {
    if (isResponse(msg)) {
      const resp = msg as JsonRpcResponse;
      const pending = resp.id !== undefined ? session.pendingRequests.get(resp.id) : undefined;
      const seed = resp.id !== undefined ? session.pendingIngestSeed.get(resp.id) : undefined;

      if (pending) {
        session.pendingRequests.delete(resp.id);
        if (resp.id !== undefined) session.pendingIngestSeed.delete(resp.id);

        // §F1: tools/list responses are where tool-definition drift (rug pulls) shows up.
        if (this.pins && pending.method === 'tools/list' && resp.result) {
          const checked = this.pins.inspectToolList(resp.result, this.audit);
          if (checked) {
            for (const e of checked.events) {
              console.error(chalk.yellow(`[vedis] pinning: ${e.event} ${e.tool} — ${e.detail}`));
            }
            resp.result = checked.result;
          }
        }

        if (pending.method === 'tools/call' && resp.result) {
          // 3. Fast local output filter (PII / secrets) — always inline.
          const { filtered, result } = this.filter.filterResult(resp.result);
          if (filtered.length > 0) {
            console.error(chalk.magenta(`[vedis] Filtered: ${filtered.join(', ')}`));
            resp.result = result;
          }

          // 4. Deep brain check on the response — tool OUTPUTS carry the untrusted
          // external content where injections hide. Fail-safe: a null verdict keeps
          // the locally-filtered result. Mode gate: 'flagged' only deep-checks
          // responses the local filter already touched; 'all'/'external' always do.
          const checkResponse =
            this.brain.isEnabled && (this.brain.mode !== 'flagged' || filtered.length > 0);
          let brainBlocked = false;
          let outputRedacted = false;
          let classifierBlocked = false;
          let classifierReason = '';
          if (checkResponse) {
            const verdict = await this.brain.analyze({
              direction: 'response',
              payload: resp.result,
              context: { tool: pending.tool },
            });
            if (verdict?.verdict === 'block') {
              const types = verdict.threats.map((t) => t.type).join(', ') || 'threat detected';
              console.error(chalk.red(`[vedis] BLOCKED by brain: ${pending.tool} — ${types}`));
              brainBlocked = true;
              delete (resp as { result?: unknown }).result;
              resp.error = { code: -32003, message: `Vedis brain blocked tool output (${types})` };
            } else if (verdict?.verdict === 'redact' && verdict.redactions.length > 0) {
              let s = JSON.stringify(resp.result);
              for (const r of verdict.redactions) if (r) s = s.split(r).join('[REDACTED]');
              try { resp.result = JSON.parse(s); } catch { /* keep locally-filtered result */ }
              console.error(chalk.magenta(`[vedis] Brain redacted ${verdict.redactions.length} span(s) in ${pending.tool} output`));
              outputRedacted = true;
            }
          }

          // §F3: same classifier on tool responses (tool output is the classic
          // indirect-injection vector). Off unless scan_responses: true.
          if (this.classifier.active && this.classifier.scanResponses) {
            const responseText = responseTextOf(resp.result) ?? '';
            if (responseText.length > 0) {
              const cls = await classifyForProxy(
                this.classifier, responseText, 'response',
                pending.tool, pending.method, { log: (e) => this.trackAudit(e) },
              );
              if (cls.blocked) {
                console.error(chalk.red(`[vedis] Classifier blocked response: ${cls.reason}`));
                delete (resp as { result?: unknown }).result;
                resp.error = { code: -32006, message: `Vedis classifier: ${cls.reason}` };
                classifierBlocked = true;
                classifierReason = cls.reason;
              }
            }
          }

          this.trackAudit({
            timestamp: new Date().toISOString(),
            direction: 'response',
            method: pending.method,
            tool: pending.tool,
            blocked: brainBlocked || classifierBlocked,
            threats: [],
            filtered,
            latencyMs: Date.now() - pending.startTime,
          });

          // One ingest record per tool call, carrying the final verdict + response digest.
          this.emitCall(session, {
            tool: pending.tool ?? 'unknown',
            verdict: brainBlocked ? 'deny' : classifierBlocked ? 'deny' : (seed?.verdict ?? 'allow'),
            reason: brainBlocked ? 'brain blocked tool output' : classifierBlocked ? classifierReason : (seed?.reason ?? ''),
            policyHits: brainBlocked ? ['brain:response'] : classifierBlocked ? ['classifier:response'] : (seed?.policyHits ?? null),
            latencyMs: Date.now() - pending.startTime,
            redacted: filtered.length > 0 || outputRedacted || Boolean(seed?.redacted),
            responseText: responseTextOf(resp.result),
          });
        }
      }
    }

    // Send as SSE event
    if (!session.res.writableEnded) {
      session.res.write(`event: message\ndata: ${JSON.stringify(msg)}\n\n`);
    }
  }

  /**
   * Fold a tool call into exactly one ingest record and hand it to the forwarder.
   * Never throws, never awaited: telemetry must not add latency or break a call (§7).
   */
  private emitCall(session: Session, seed: EventSeed): void {
    if (!this.forwarder) return;
    try {
      this.forwarder.enqueue(buildCallEvent(this.nextEventId(session), session.id, {
        agent: this.config.agent,
        ...seed,
      }));
    } catch {
      /* fail open — a telemetry bug must never surface to the agent */
    }
  }

  private nextEventId(session: Session): string {
    return `call_${session.id.slice(0, 8)}_${(session.eventSeq += 1)}`;
  }

  /** Coarse injection tier for the record's injection_tier column. */
  private tierForScore(score: number): 'low' | 'medium' | 'high' {
    if (score >= 0.7) return 'high';
    if (score >= 0.4) return 'medium';
    return 'low';
  }

  private sendSSEError(session: Session, req: JsonRpcRequest, code: number, message: string): void {
    const errorResp: JsonRpcResponse = {
      jsonrpc: '2.0',
      id: req.id!,
      error: { code, message },
    };
    if (!session.res.writableEnded) {
      session.res.write(`event: message\ndata: ${JSON.stringify(errorResp)}\n\n`);
    }
  }
}
