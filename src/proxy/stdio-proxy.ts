import { spawn, type ChildProcess } from 'node:child_process';
import { MAX_LINE, MessageParser, serializeMessage, isRequest, oneLine, relayLines, requestsIn } from './message.js';
import type { JsonRpcRequest, VedisConfig } from '../types.js';
import { AuditLogger } from '../middleware/audit.js';
import { RateLimiter } from '../middleware/rate-limiter.js';
import { Forwarder } from './forwarder.js';
import chalk from 'chalk';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { Guard, MAX_HELD_BYTES, errorFor, newLink, type Link } from './guard.js';

/** How long the calls still open get after the client has closed its input. */
const LAST_CALLS_MS = 30_000;

export class StdioProxy {
  private upstream: ChildProcess | null = null;
  private audit: AuditLogger;
  private rateLimiter: RateLimiter;
  private forwarder: Forwarder | null;
  private guard: Guard;
  private link: Link;
  private config: VedisConfig;
  private closing = false;
  private noServer = ''; // why there is none

  constructor(config: VedisConfig) {
    this.config = config;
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

    this.guard = new Guard(config, (entry) => this.audit.log(entry), this.forwarder);
    this.link = {
      ...newLink(`sess_${randomUUID()}`),
      toClient: (msg) => { process.stdout.write(serializeMessage(msg)); },
      toServer: (msg) => {
        const input = this.upstream?.stdin;
        if (input && input.writableLength > MAX_HELD_BYTES) void this.finish('the tool server does not read what it is sent', 1);
        else input?.write(serializeMessage(msg));
      },
    };
  }

  async start(): Promise<void> {
    const { command, args = [], env } = this.config.upstream;

    // Client → Vedis → Upstream. Read from the start: a client also gets an answer when the tool server cannot start.
    const clientParser = new MessageParser((msg, length) => this.handleClientMessage(msg, length), () => {
      console.error(chalk.red(`[vedis] The client sent a message over ${MAX_LINE} characters`));
      void this.finish('a message from the client was too long', 1);
    });
    process.stdin.on('data', (chunk: Buffer) => clientParser.feed(chunk));
    const inputEnd = new Promise<void>((ended) => process.stdin.on('end', ended));

    // The tool server cannot be started. What the client has already asked gets an answer, then the proxy ends.
    const noServer = async (err: Error) => {
      if (this.closing || this.noServer) return;
      this.noServer = 'the tool server could not be started';
      console.error(chalk.red(`[vedis] The tool server could not be started: ${oneLine(err.message, 300)}`));
      this.guard.giveUp(this.link, this.noServer);
      await Promise.race([inputEnd, sleep(1000)]);
      await this.flushed();
      await this.drainAndExit(null, 1);
    };

    if (!command) return noServer(new Error('no command, set upstream.command in vedis.config.yaml'));

    console.error(chalk.blue(`[vedis] Starting upstream: ${command} ${args.join(' ')}`));
    console.error(chalk.blue(`[vedis] Scanner: ${this.config.scanner?.enabled ? 'ON' : 'OFF'} | Policy: ${this.config.policy?.tools ? 'ON' : 'OFF'} | Filter: ${this.config.filter?.enabled ? 'ON' : 'OFF'}`));

    // Spawn the upstream MCP server
    try {
      this.upstream = spawn(command, args, {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: { ...process.env, ...env },
      });
    } catch (err) {
      return noServer(err as Error);
    }
    this.upstream.on('error', (err) => void noServer(err));
    if (!this.upstream.stdin || !this.upstream.stdout) return noServer(new Error('no connection to its input and output'));

    // Forward upstream stderr to our stderr (for debugging), marked as the tool server's
    relayLines(this.upstream.stderr, (line) => console.error(chalk.gray(`[tool server] ${line}`)));

    this.upstream.on('exit', (code) => {
      console.error(chalk.yellow(`[vedis] Upstream exited with code ${code}`));
      void this.finish('the tool server has stopped', code ?? 1);
    });

    this.upstream.stdin.on('error', (err) => {
      if (this.link.ended || this.closing) return;
      console.error(chalk.red(`[vedis] The tool server stopped reading: ${oneLine(err.message, 300)}`));
      void this.finish('the tool server stopped reading', 1);
    });
    process.stdout.on('error', (err) => {
      if (this.closing) return;
      console.error(chalk.red(`[vedis] The client stopped reading: ${oneLine(err.message, 300)}`));
      void this.drainAndExit(this.upstream, 1);
    });

    // Upstream → Vedis → Client
    const upstreamParser = new MessageParser((msg, length) => { void this.guard.fromServer(this.link, msg, length); }, () => {
      console.error(chalk.red(`[vedis] The tool server sent a message over ${MAX_LINE} characters`));
      void this.finish('the tool server sent a message that is too long', 1);
    });
    this.upstream.stdout.on('data', (chunk: Buffer) => upstreamParser.feed(chunk));

    void inputEnd.then(() => this.lastCalls());

    // Graceful shutdown
    const shutdown = () => {
      console.error(chalk.yellow('[vedis] Shutting down...'));
      this.guard.giveUp(this.link, 'the proxy is shutting down');
      void this.drainAndExit(this.upstream, 0);
    };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
  }

  /** The client has closed its input: the calls still open get some time for their answer, then the proxy ends. */
  private async lastCalls(): Promise<void> {
    if (this.noServer) return;
    const end = Date.now() + LAST_CALLS_MS;
    await Promise.race([this.link.turn, sleep(LAST_CALLS_MS)]);
    while (this.link.pending.size > 0 && !this.link.ended && Date.now() < end) await sleep(20);
    await this.finish('the client has closed its input', 0);
  }

  /** What was written to the client has left, or the client does not read: that must not hold us for ever. */
  private async flushed(): Promise<void> {
    await Promise.race([new Promise((written) => process.stdout.write('', written)), sleep(2000)]);
  }

  /** The tool server is gone: its last answers go out, the calls still open get an error, then the proxy ends too. */
  private async finish(why: string, code: number): Promise<void> {
    if (this.link.ended || this.noServer) return; // the first reason sets the exit code
    await this.guard.lastAnswers(this.link, this.upstream!);
    this.guard.giveUp(this.link, why);
    this.noServer = why; // for what the client still asks
    await this.flushed(); // to exit now would cut a long answer short
    await this.drainAndExit(this.upstream, code);
  }

  /**
   * Give the forwarder and the audit stream a bounded window to flush before exiting.
   * Bounded: a cockpit that is unreachable must never hold the proxy open past the timeout
   * (unspooled records survive in the spool either way, so exiting early loses nothing).
   */
  private async drainAndExit(upstream: ChildProcess | null, code: number): Promise<void> {
    if (this.closing) return; // the first reason to stop sets the exit code
    this.closing = true;
    try {
      await Promise.all([
        this.forwarder?.close(2000) ?? Promise.resolve(),
        this.audit.drained(),
      ]);
    } catch { /* fail open */ }
    this.audit.close();
    upstream?.kill();
    process.exit(code);
  }

  private handleClientMessage(msg: unknown, length: number): void {
    const { id, method } = (isRequest(msg) ? msg : {}) as Partial<JsonRpcRequest>;
    if (this.noServer) {
      if (id !== undefined) this.link.toClient(errorFor(id, -32000, `Vedis: ${this.noServer}`));
      return;
    }
    if (!this.rateLimiter.allow(requestsIn(msg))) {
      console.error(chalk.red(`[vedis] Rate limited: ${oneLine(String(method ?? 'a batch'))}`));
      if (id !== undefined) return this.link.toClient(errorFor(id, -32000, 'Rate limit exceeded'));
    }
    void this.guard.fromClient(this.link, msg, length);
  }
}
