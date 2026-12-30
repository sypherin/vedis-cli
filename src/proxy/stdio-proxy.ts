import { spawn, type ChildProcess } from 'node:child_process';
import { MessageParser, serializeMessage, isRequest, oneLine, relayLines } from './message.js';
import type { JsonRpcRequest, VedisConfig } from '../types.js';
import { AuditLogger } from '../middleware/audit.js';
import { RateLimiter } from '../middleware/rate-limiter.js';
import { Forwarder } from './forwarder.js';
import chalk from 'chalk';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { Guard, type Link } from './guard.js';

export class StdioProxy {
  private upstream: ChildProcess | null = null;
  private audit: AuditLogger;
  private rateLimiter: RateLimiter;
  private forwarder: Forwarder | null;
  private guard: Guard;
  private link: Link;
  private config: VedisConfig;
  private closing = false;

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
    const sessionId = randomUUID();
    this.link = {
      id: `sess_${sessionId}`,
      eventTag: sessionId.slice(0, 8),
      eventSeq: 0,
      pending: new Map(),
      turn: Promise.resolve(),
      given: Promise.resolve(),
      ended: false,
      asks: [],
      toClient: (msg) => { process.stdout.write(serializeMessage(msg)); },
      toServer: (msg) => { this.upstream?.stdin?.write(serializeMessage(msg)); },
    };
  }

  async start(): Promise<void> {
    const { command, args = [], env } = this.config.upstream;

    if (!command) {
      console.error(chalk.red('No upstream command configured. Set upstream.command in vedis.config.yaml'));
      process.exit(1);
    }

    console.error(chalk.blue(`[vedis] Starting upstream: ${command} ${args.join(' ')}`));
    console.error(chalk.blue(`[vedis] Scanner: ${this.config.scanner?.enabled ? 'ON' : 'OFF'} | Policy: ${this.config.policy?.tools ? 'ON' : 'OFF'} | Filter: ${this.config.filter?.enabled ? 'ON' : 'OFF'}`));

    // Something Vedis cannot go on without is gone: say which, once, and stop with an error code.
    const fail = (what: string) => (err: Error) => {
      if (this.closing) return;
      console.error(chalk.red(`[vedis] ${what}: ${oneLine(err.message, 300)}`));
      void this.drainAndExit(this.upstream, 1);
    };

    // Spawn the upstream MCP server
    try {
      this.upstream = spawn(command, args, {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: { ...process.env, ...env },
      });
    } catch (err) {
      return fail('The tool server could not be started')(err as Error);
    }
    this.upstream.on('error', fail('The tool server could not be started'));

    if (!this.upstream.stdin || !this.upstream.stdout) {
      console.error(chalk.red('[vedis] Failed to connect to upstream stdin/stdout'));
      process.exit(1);
    }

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
    process.stdout.on('error', fail('The client stopped reading'));

    // Client → Vedis → Upstream
    const clientParser = new MessageParser((msg) => this.handleClientMessage(msg));
    process.stdin.on('data', (chunk: Buffer) => {
      clientParser.feed(chunk);
    });

    // Upstream → Vedis → Client
    const upstreamParser = new MessageParser((msg) => { void this.guard.fromServer(this.link, msg); });
    this.upstream.stdout.on('data', (chunk: Buffer) => {
      upstreamParser.feed(chunk);
    });

    process.stdin.on('end', () => {
      void this.drainAndExit(this.upstream, 0);
    });

    // Graceful shutdown
    const shutdown = () => {
      console.error(chalk.yellow('[vedis] Shutting down...'));
      void this.drainAndExit(this.upstream, 0);
    };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
  }

  /** The tool server is gone: its last answers go out, the calls still open get an error, then the proxy ends too. */
  private async finish(why: string, code: number): Promise<void> {
    if (this.link.ended) return; // the first reason sets the exit code
    await this.guard.lastAnswers(this.link, this.upstream!);
    this.guard.giveUp(this.link, why);
    // To exit now would cut a long answer short; a client that does not read must not hold us for ever.
    await Promise.race([new Promise((written) => process.stdout.write('', written)), sleep(2000)]);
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

  private handleClientMessage(msg: unknown): void {
    if (isRequest(msg) && !this.rateLimiter.allow()) {
      const { id, method } = msg as JsonRpcRequest;
      console.error(chalk.red(`[vedis] Rate limited: ${oneLine(String(method))}`));
      this.link.toClient({ jsonrpc: '2.0', id: id!, error: { code: -32000, message: 'Rate limit exceeded' } });
      return;
    }
    void this.guard.fromClient(this.link, msg);
  }
}
