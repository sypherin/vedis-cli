import { spawn, type ChildProcess } from 'node:child_process';
import { MessageParser, serializeMessage, isRequest, oneLine, relayLines } from './message.js';
import type { JsonRpcRequest, VedisConfig } from '../types.js';
import { AuditLogger } from '../middleware/audit.js';
import { RateLimiter } from '../middleware/rate-limiter.js';
import { Forwarder } from './forwarder.js';
import chalk from 'chalk';
import { randomUUID } from 'node:crypto';
import { Guard, type Link } from './guard.js';

export class StdioProxy {
  private upstream: ChildProcess | null = null;
  private audit: AuditLogger;
  private rateLimiter: RateLimiter;
  private forwarder: Forwarder | null;
  private guard: Guard;
  private link: Link;
  private config: VedisConfig;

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

    // Spawn the upstream MCP server
    this.upstream = spawn(command, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, ...env },
    });

    if (!this.upstream.stdin || !this.upstream.stdout) {
      console.error(chalk.red('[vedis] Failed to connect to upstream stdin/stdout'));
      process.exit(1);
    }

    // Forward upstream stderr to our stderr (for debugging), marked as the tool server's
    relayLines(this.upstream.stderr, (line) => console.error(chalk.gray(`[tool server] ${line}`)));

    this.upstream.on('exit', (code) => {
      console.error(chalk.yellow(`[vedis] Upstream exited with code ${code}`));
      process.exit(code ?? 1);
    });

    this.upstream.on('error', (err) => {
      console.error(chalk.red(`[vedis] Upstream error: ${err.message}`));
      process.exit(1);
    });

    // Client → Vedis → Upstream
    const clientParser = new MessageParser((msg) => this.handleClientMessage(msg));
    process.stdin.on('data', (chunk: Buffer) => {
      clientParser.feed(chunk.toString());
    });

    // Upstream → Vedis → Client
    const upstreamParser = new MessageParser((msg) => { void this.guard.fromServer(this.link, msg); });
    this.upstream.stdout.on('data', (chunk: Buffer) => {
      upstreamParser.feed(chunk.toString());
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

  /**
   * Give the forwarder and the audit stream a bounded window to flush before exiting.
   * Bounded: a cockpit that is unreachable must never hold the proxy open past the timeout
   * (unspooled records survive in the spool either way, so exiting early loses nothing).
   */
  private async drainAndExit(upstream: ChildProcess | null, code: number): Promise<void> {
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
