import { createServer, type ClientRequest, type IncomingMessage, type ServerResponse } from 'node:http';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import chalk from 'chalk';

const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf-8'));
import { MAX_LINE, MessageParser, serializeMessage, isRequest, oneLine, relayLines, requestsIn } from './message.js';
import type { JsonRpcMessage, JsonRpcRequest, VedisConfig, AuditEntry } from '../types.js';
import { Scanner } from '../middleware/scanner.js';
import { AuditLogger } from '../middleware/audit.js';
import { RateLimiter } from '../middleware/rate-limiter.js';
import { Forwarder } from './forwarder.js';
import { errorFor, Guard, MAX_HELD, MAX_HELD_BYTES, MAX_HELD_BYTES_ALL, newLink, type Link } from './guard.js';
import { getDashboardHTML } from '../dashboard.js';
import { getLandingHTML } from '../landing.js';

/** The longest message a client can post, and how many bytes of one session can be on their way in at once. */
const MAX_BODY = 1024 * 1024;
const MAX_READING = 16 * MAX_BODY;
/** Every session runs its own tool server. More can be allowed with `server.maxSessions`. */
const MAX_SESSIONS = 20;

const errorBody = (message: string) => ({ jsonrpc: '2.0', id: null, error: { code: -32000, message } });

/** An address that only this machine itself can reach. */
const isLoopback = (address: string): boolean => /^(?:localhost|(?:::ffff:)?127(?:\.\d{1,3}){3}|::1)$/i.test(address);

/** Asked on this machine itself: not from another one, not through a relay, and not under a name that somebody else's web page gave it. */
function fromHere(req: IncomingMessage): boolean {
  const name = (req.headers.host ?? '').replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  return isLoopback(req.socket.remoteAddress ?? '') && isLoopback(name)
    && !['forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-real-ip', 'cf-connecting-ip', 'via'].some((h) => h in req.headers);
}

/** An origin the way browsers send it. */
const originOf = (text: string): string => text.toLowerCase().replace(/\/$/, '');

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent) return;
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

/**
 * Upstream abstraction — either a spawned child process or an HTTP URL endpoint.
 * Allows sessions to communicate with both local (stdio) and remote (HTTP) MCP servers.
 */
interface UpstreamHandle {
  send(msg: JsonRpcMessage): void;
  /** Bytes sent to the tool server that it has not read yet. */
  unread(): number;
  close(): void;
}

interface Session extends Link {
  upstream: UpstreamHandle;
  res: ServerResponse;
  reading: number; // bytes of posts that are still arriving
}

export class SSEServer {
  private scanner: Scanner;
  private audit: AuditLogger;
  private rateLimiter: RateLimiter;
  private guard: Guard;
  private forwarder: Forwarder | null;
  private config: VedisConfig;
  private sessions = new Map<string, Session>();
  private children = 0; // tool servers that run, also those of sessions that have ended
  private recentLogs: AuditEntry[] = [];
  private statsCounter = { scanned: 0, blocked: 0 };
  private startTime = Date.now();
  private toUrl = { bytes: 0 }; // what is on its way to an upstream.url, of all sessions

  constructor(config: VedisConfig) {
    this.config = config;
    this.scanner = new Scanner(config.scanner);
    this.audit = new AuditLogger(config.audit);
    this.rateLimiter = new RateLimiter(config.rateLimit);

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

    this.guard = new Guard(config, (entry) => this.trackAudit(entry), this.forwarder);
  }

  start(): void {
    const port = this.config.server?.port ?? parseInt(process.env['PORT'] ?? '8080', 10);
    const host = this.config.server?.host || '127.0.0.1';
    const most = this.config.server?.maxSessions;
    if (most !== undefined && !(Number.isInteger(most) && most > 0)) {
      console.error(chalk.red('[vedis] server.maxSessions has to be a whole number above 0'));
      process.exit(1);
    }
    const pages: unknown = this.config.server?.allowedOrigins ?? [];
    if (!Array.isArray(pages) || !pages.every((o) => typeof o === 'string' && /^[a-z][a-z0-9+.-]*:\/\/[^\s/*?#@]+\/?$/i.test(o))) {
      console.error(chalk.red('[vedis] server.allowedOrigins has to be a list of addresses like "https://app.example", without a path or a *'));
      process.exit(1);
    }

    const server = createServer((req, res) => this.handleRequest(req, res));

    // Graceful shutdown
    const shutdown = () => {
      console.error(chalk.yellow('[vedis] Shutting down...'));
      for (const session of this.sessions.values()) this.endSession(session, 'the proxy is shutting down');
      // Bounded flush of telemetry + audit before exit; an unreachable cockpit must
      // never hold the server open (unspooled records survive in the spool either way).
      void Promise.all([
        this.forwarder?.close(2000) ?? Promise.resolve(),
        this.audit.drained(),
      ]).catch(() => { /* fail open */ }).then(() => {
        this.audit.close();
        server.close(() => process.exit(0));
      });
      setTimeout(() => process.exit(1), 5000); // force exit after 5s
    };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);

    server.on('error', (err) => {
      console.error(chalk.red(`[vedis] ${server.listening ? 'Server error' : `Cannot listen on ${host}:${port}`}: ${err.message}`));
      if (!server.listening) process.exit(1);
    });

    server.listen(port, host, () => {
      console.error(chalk.blue(`[vedis] SSE server listening on ${host}:${port}`));
      if (!isLoopback(host)) console.error(chalk.yellow('[vedis] WARNING: other machines can reach this address and there is no login. Everybody who can reach it can use your tools.'));
      console.error(chalk.blue(`[vedis] Scanner: ${this.config.scanner?.enabled ? 'ON' : 'OFF'} | Policy: ${this.config.policy?.tools ? 'ON' : 'OFF'} | Filter: ${this.config.filter?.enabled ? 'ON' : 'OFF'}`));
    });
  }

  /**
   * Any web page the user has open can send requests to this machine, and with them use the tools. The browser puts
   * the page's address in Origin; other programs send none. The Host header proves nothing: the page chooses that name.
   */
  private welcome(req: IncomingMessage, res: ServerResponse, path: string): boolean {
    const { origin } = req.headers;
    if (origin === undefined) return true;
    const { localAddress = '', localPort } = req.socket;
    const here = localAddress.replace(/^::ffff:|%.*$/g, '');
    const own = ['localhost', '127.0.0.1', '[::1]', here.includes(':') ? `[${here}]` : here].map((name) => `http://${name}${localPort === 80 ? '' : `:${localPort}`}`);
    if (![...own, ...(this.config.server?.allowedOrigins ?? []).map(originOf)].includes(origin)) {
      console.error(chalk.red(`[vedis] refused a web page (${oneLine(origin)}) at ${oneLine(path)}: only Vedis' own pages and those in server.allowedOrigins may use it`));
      sendJson(res, 403, { error: 'This web page is not in server.allowedOrigins' });
      return false;
    }
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    return true;
  }

  private handleRequest(req: IncomingMessage, res: ServerResponse): void {
    let url: URL;
    try {
      url = new URL(req.url ?? '/', 'http://localhost');
    } catch { // "//", for one
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not a valid address' }));
      return;
    }

    if (/^\/(?:sse|message|api\/.*)$/.test(url.pathname) && !this.welcome(req, res, url.pathname)) return;
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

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
      this.handleMessage(url, req, res);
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
        descriptions: this.guard.described,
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
      if (!fromHere(req)) return sendJson(res, 403, { error: 'The log can only be read on the machine Vedis runs on' });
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

  /** The body as text, or null when it is over `maxBytes`: the rest is read and thrown away, so the sender still gets an answer. */
  private readBody(req: IncomingMessage, maxBytes: number): Promise<string | null> {
    return new Promise((resolve, reject) => {
      let chunks: Buffer[] = []; // joined before decoding: a chunk can end in the middle of a character
      let size = 0;
      req.on('data', (chunk: Buffer) => {
        size += chunk.byteLength;
        if (size <= maxBytes) return void chunks.push(chunk);
        chunks = [];
        resolve(null);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString()));
      req.on('error', reject);
    });
  }

  private async handleAPIScan(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const body = await this.readBody(req, 102_400); // 100KB max for scan
      if (body === null) {
        console.error(chalk.red('[vedis] refused a text over 102400 bytes for /api/scan'));
        return sendJson(res, 413, { error: 'Request body too large (max 100KB)' });
      }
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
    } catch {
      sendJson(res, 400, { error: 'Invalid JSON body' });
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
   * onEnd is called when it cannot start, stops reading or exits, maybe more than once. If it did start, it gets the child too.
   */
  private spawnProcessUpstream(
    sessionId: string,
    command: string,
    onMessage: (msg: JsonRpcMessage, length: number) => void,
    onEnd: (why: string, detail?: string, child?: ChildProcess) => void,
  ): UpstreamHandle {
    const { args = [], env } = this.config.upstream;

    const child = spawn(command, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, ...env },
    });
    child.on('error', (err) => onEnd('the tool server could not be started', err.message));
    if (child.pid !== undefined) {
      this.children++;
      child.once('exit', () => { this.children--; });
    }

    if (!child.stdin || !child.stdout) throw new Error('no connection to its input and output');
    child.stdin.on('error', (err) => onEnd('the tool server stopped reading', err.message, child));

    const parser = new MessageParser(onMessage, () => onEnd('the tool server sent a message that is too long', `over ${MAX_LINE} characters`, child));
    child.stdout.on('data', (chunk: Buffer) => parser.feed(chunk));

    relayLines(child.stderr, (line) => console.error(chalk.gray(`[tool server ${sessionId.slice(0, 8)}] ${line}`)));

    child.on('exit', () => onEnd('the tool server has stopped', '', child));

    return {
      send(msg: JsonRpcMessage) {
        if (child.stdin!.writableLength > MAX_HELD_BYTES) onEnd('the tool server does not read what it is sent', '', child);
        else child.stdin!.write(serializeMessage(msg));
      },
      unread: () => child.stdin!.writableLength,
      close() {
        child.kill();
        const force = setTimeout(() => child.kill('SIGKILL'), 5000).unref(); // it may not stop when asked
        child.once('exit', () => clearTimeout(force));
      },
    };
  }

  /**
   * Connect to a remote upstream MCP server via HTTP(S).
   * Each message is POSTed as JSON-RPC to the upstream URL.
   * The response body is parsed as a JSON-RPC message and forwarded back.
   */
  private createUrlUpstream(
    upstreamUrl: string,
    onMessage: (msg: JsonRpcMessage, length: number) => void,
    onFail: (msg: JsonRpcMessage) => void,
  ): UpstreamHandle {
    const parsedUrl = new URL(upstreamUrl);
    const doRequest = parsedUrl.protocol === 'https:' ? httpsRequest : httpRequest;
    const allSessions = this.toUrl;
    let sending = 0; // bytes of what is on its way there, and of what is on its way back
    let coming = 0;
    const open = new Map<ClientRequest, { id: unknown; end: (why: string) => void }>();

    return {
      send(msg: JsonRpcMessage) {
        if ('method' in msg && msg.method === 'notifications/cancelled') { // nobody waits for that answer any more
          const id = msg.params?.['requestId'];
          for (const [req, call] of open) if (id !== undefined && call.id === id) { call.end(''); req.destroy(); }
        }
        const body = JSON.stringify(msg);
        const size = Buffer.byteLength(body);
        // Whatever happens, this ends once: with the answer passed on, or with onFail.
        let over = false;
        let req: ClientRequest | undefined;
        const end = (why: string, answer?: () => void) => {
          if (over) return;
          over = true;
          sending -= size;
          allSessions.bytes -= size;
          if (req) open.delete(req);
          answer?.();
          if (why) console.error(chalk.red(`[vedis] Upstream URL: ${why}`));
          onFail(msg); // no answer to this request came: its sender hears that
        };
        sending += size;
        allSessions.bytes += size;
        if (open.size >= MAX_HELD || (sending > size && sending > MAX_HELD_BYTES)
          || (allSessions.bytes > size && allSessions.bytes > MAX_HELD_BYTES_ALL)) return end('too much is on its way there already');
        const opts = {
          method: 'POST',
          hostname: parsedUrl.hostname,
          port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
          path: parsedUrl.pathname + parsedUrl.search,
          headers: { 'Content-Type': 'application/json', 'Content-Length': size },
        };

        req = doRequest(opts, (res) => {
          const chunks: Buffer[] = [];
          let got = 0;
          res.on('data', (chunk: Buffer) => {
            got += chunk.length;
            coming += chunk.length;
            chunks.push(chunk);
            if (coming <= MAX_LINE) return;
            end(`more than ${MAX_LINE} bytes of answers are arriving at once`);
            res.destroy();
          });
          res.on('close', () => {
            coming -= got;
            end('its answer was cut off');
          });
          res.on('error', () => {}); // 'close' follows
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString();
            const status = `status ${res.statusCode}`;
            let answer: JsonRpcMessage;
            try {
              answer = JSON.parse(text) as JsonRpcMessage;
            } catch {
              // An empty body is right for a notification, and no answer to a request.
              return end(isRequest(msg) || text.trim() ? `${text.trim() ? 'answered with something that is not JSON' : 'gave an empty answer'} (${status})` : '');
            }
            end('', () => onMessage(answer, text.length));
          });
        });

        open.set(req, { id: 'method' in msg && 'id' in msg ? msg.id : undefined, end });
        req.on('error', (err) => end(err.message));

        req.write(body);
        req.end();
      },
      unread: () => 0, // `sending` has its own limits
      close() {
        for (const req of open.keys()) req.destroy(); // nobody is left to hear the answer
      },
    };
  }

  private handleSSEConnect(_req: IncomingMessage, res: ServerResponse): void {
    const sessionId = randomUUID();
    const { command, url } = this.config.upstream;

    if (!command && !url) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'No upstream configured — set upstream.command or upstream.url' }));
      return;
    }

    const most = this.config.server?.maxSessions ?? MAX_SESSIONS;
    // Tool servers that are still stopping get as much room again, then they count too.
    if (this.sessions.size >= most || this.children >= 2 * most) {
      console.error(chalk.red(`[vedis] Refused a session: ${most} are open already (server.maxSessions)`));
      return sendJson(res, 503, { error: `Vedis: ${most} sessions are open already, try again later` });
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
      ...newLink(sessionId),
      upstream: null as unknown as UpstreamHandle, // set below
      res,
      reading: 0,
      toClient: (msg) => {
        if (res.writableEnded || res.destroyed) return;
        if (res.writableLength > MAX_HELD_BYTES) {
          res.destroy(); // what waits for this client is dropped, else it would stay in memory
          return this.endSession(session, 'the client does not read what it is sent');
        }
        this.makeRoom();
        if (!res.destroyed) res.write(Buffer.from(`event: message\ndata: ${JSON.stringify(msg)}\n\n`));
      },
      toServer: (msg) => {
        this.makeRoom();
        session.upstream.send(msg);
      },
    };

    const onMessage = (msg: JsonRpcMessage, length: number) => { void this.guard.fromServer(session, msg, length); };
    const onEnd = async (why: string, detail?: string, child?: ChildProcess) => {
      if (child) {
        if (session.ended) return; // the first reason counts
        await this.guard.lastAnswers(session, child);
      }
      this.endSession(session, why, detail);
    };

    this.sessions.set(sessionId, session);
    try {
      // URL mode proxies to a remote MCP server over HTTP(S), process mode spawns a child process per session
      session.upstream = url
        ? this.createUrlUpstream(url, onMessage, (msg) => {
          const id = isRequest(msg) ? (msg as JsonRpcRequest).id : undefined;
          if (id !== undefined) session.cancelled.delete(id); // no late answer can come
          if (id === undefined || !session.pending.delete(id)) return;
          console.error(chalk.red(`[vedis] Session ${session.eventTag}: no answer to ${oneLine((msg as JsonRpcRequest).method)}`));
          session.toClient(errorFor(id, -32000, 'Vedis: the tool server gave no answer'));
        })
        : this.spawnProcessUpstream(sessionId, command!, onMessage, onEnd);
    } catch (err) {
      return this.endSession(session, 'the tool server could not be started', err instanceof Error ? err.message : String(err));
    }
    console.error(chalk.green(`[vedis] Session ${sessionId.slice(0, 8)} connected (${url ? `url: ${url}` : `process: ${command}`})`));

    // Cleanup on client disconnect
    res.on('close', () => this.endSession(session, 'the client has left'));
  }

  /** End one session: its client gets an answer to everything still open, and the others go on. Safe to call twice. */
  /**
   * One limit for what all sessions together have not read yet, clients and tool servers. The one that is furthest
   * behind goes. The message that comes now does not count yet: a session must not end for a large answer to another.
   */
  private makeRoom(): void {
    const behind = [...this.sessions.values()]
      .map((session) => ({ session, client: session.res.writableLength, server: session.upstream?.unread() ?? 0 }))
      .filter((s) => s.client + s.server > 0)
      .sort((a, b) => a.client + a.server - b.client - b.server);
    let all = behind.reduce((sum, s) => sum + s.client + s.server, 0);
    while (all > MAX_HELD_BYTES_ALL && behind.length > 0) {
      const { session, client, server } = behind.pop()!;
      all -= client + server;
      session.res.destroy(); // what waits is dropped, else it would stay in memory
      this.endSession(session, `the ${client >= server ? 'client' : 'tool server'} does not read what it is sent`);
    }
  }

  private endSession(session: Session, why: string, detail = ''): void {
    if (!this.sessions.delete(session.id)) return;
    console.error(chalk.yellow(`[vedis] Session ${session.id.slice(0, 8)} ended: ${why}${detail && ` (${detail})`}`));
    this.guard.giveUp(session, why);
    if (!session.res.writableEnded) session.res.end(`event: close\ndata: ${why}\n\n`);
    setTimeout(() => session.res.destroy(), 5000).unref(); // a client that does not read would keep it in memory
    session.upstream?.close();
  }

  private async handleMessage(url: URL, req: IncomingMessage, res: ServerResponse): Promise<void> {
    const session = this.sessions.get(url.searchParams.get('sessionId') ?? '');
    if (!session) return sendJson(res, 404, { error: 'Session not found' });

    // The size it says it has; without one, the most it can be.
    const size = Math.min(Number(req.headers['content-length'] ?? MAX_BODY) || 0, MAX_BODY);
    if (session.reading > 0 && session.reading + size > MAX_READING) {
      console.error(chalk.red(`[vedis] Session ${session.eventTag}: refused a message, too many are arriving at once`));
      return sendJson(res, 503, errorBody('Vedis: too many messages are arriving at once, try again later'));
    }
    session.reading += size;
    let body: string | null;
    try {
      body = await this.readBody(req, MAX_BODY);
    } catch { // the sender has left
      return void res.destroy();
    } finally {
      session.reading -= size;
    }
    if (body === null) {
      console.error(chalk.red(`[vedis] Session ${session.eventTag}: refused a message over ${MAX_BODY} bytes`));
      return sendJson(res, 413, errorBody(`Vedis: this message is over ${MAX_BODY} bytes`));
    }
    let msg: unknown;
    try { msg = JSON.parse(body); } catch { return sendJson(res, 400, { error: 'Invalid JSON' }); }
    if (!this.rateLimiter.allow(requestsIn(msg))) {
      console.error(chalk.red(`[vedis] Session ${session.eventTag}: rate limited`));
      return sendJson(res, 429, { error: 'Rate limit exceeded' });
    }
    await this.guard.fromClient(session, msg, body.length);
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
}
