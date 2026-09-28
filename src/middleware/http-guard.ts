import { createHash, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { ServerConfig } from '../types.js';

/**
 * F5 HTTP request guards: Origin validation, Host validation and bearer-token auth,
 * checked in that order at the top of every request. Returns true when the request was
 * answered here (rejected) and the caller must stop; false means "let it through".
 *
 * The token is never logged, echoed, or placed in a response body — a rejection says
 * "unauthorized", nothing more.
 */

/** Hostnames we answer as ourselves when bound to loopback (DNS-rebinding defence). */
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

/** Origins a browser can only ever send as an opaque/opportunistic match — never allowed. */
const NULL_ORIGIN = 'null';

export interface GuardDeps {
  /** The port the server is listening on — builds the own-origin allowlist. */
  port: number;
  /** True when the server is bound to a loopback address; the Host check only applies then. */
  boundLocal: boolean;
  config?: ServerConfig;
  /** Bearer token to require, or undefined when auth is off. Never logged. */
  token?: string;
  /** One audit event per rejection. `detail` is the route only — never a header value. */
  audit: (event: string, detail: string) => void;
}

/** Strip brackets from an IPv6 literal host and lowercase it. */
function normalizeHost(host: string): string {
  let h = host.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  return h;
}

/** Hostname (no port) of a Host header value. */
function hostName(hostHeader: string): string {
  const h = hostHeader.trim();
  if (h.startsWith('[')) {
    const end = h.indexOf(']');
    return end === -1 ? h : h.slice(0, end + 1);
  }
  const colon = h.indexOf(':');
  return colon === -1 ? h : h.slice(0, colon);
}

function ownOrigins(port: number): Set<string> {
  return new Set([
    `http://127.0.0.1:${port}`,
    `http://localhost:${port}`,
    `http://[::1]:${port}`,
  ]);
}

/**
 * Bearer-token comparison: sha256 both sides and timingSafeEqual the digests, so neither
 * the secret's length nor its content leaks through comparison timing or a length mismatch.
 */
function tokenMatches(presented: string, expected: string): boolean {
  const a = createHash('sha256').update(presented).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}

function jsonError(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

/**
 * Validate one request. Order: Origin, Host, bearer token (token last so a browser
 * preflight from a foreign origin is an Origin problem, not an auth problem).
 */
export function checkRequest(req: IncomingMessage, res: ServerResponse, deps: GuardDeps): boolean {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
  const route = url.pathname;

  // 1. Origin — absent (curl, native clients, same-origin GET navigations) is allowed.
  // A present Origin must be an exact match for an own origin or a configured one.
  const origin = req.headers.origin;
  if (origin !== undefined) {
    const allowed = origin !== NULL_ORIGIN
      && (ownOrigins(deps.port).has(origin) || (deps.config?.allowedOrigins ?? []).includes(origin));
    if (!allowed) {
      deps.audit('origin_rejected', route);
      jsonError(res, 403, {
        jsonrpc: '2.0',
        error: { code: -32600, message: 'Origin not allowed' },
      });
      return true;
    }
  }

  // 2. Host — only when bound to loopback: on a foreign bind the operator already
  // chose who can reach the socket, and a reverse proxy rewrites Host anyway.
  if (deps.boundLocal) {
    const hostHeader = req.headers.host;
    const name = hostHeader ? normalizeHost(hostName(hostHeader)) : '';
    const allowed = LOOPBACK_HOSTS.has(name)
      || (deps.config?.allowedHosts ?? []).some((h) => normalizeHost(h) === name);
    if (!allowed) {
      deps.audit('host_rejected', route);
      jsonError(res, 403, { error: 'Host not allowed' });
      return true;
    }
  }

  // 3. Bearer token — every route except the health check.
  if (deps.token !== undefined && route !== '/health') {
    const header = req.headers.authorization ?? '';
    // Exact scheme, exact token: 'bearer ' (lowercase), 'Bearer x y' or a token with
    // trailing junk must all fail, not just a missing header.
    const presented = header.startsWith('Bearer ') ? header.slice(7) : '';
    if (presented === '' || presented.includes(' ') || !tokenMatches(presented, deps.token)) {
      deps.audit('auth_failed', route);
      res.setHeader('WWW-Authenticate', 'Bearer');
      jsonError(res, 401, { error: 'Unauthorized' });
      return true;
    }
  }

  return false;
}

/**
 * CORS headers for an accepted request. The exact allowed origin is echoed (never '*')
 * so a credentialed cross-origin response stays cache-safe; Vary: Origin keeps caches
 * from serving one origin's response to another.
 */
export function setCorsHeaders(req: IncomingMessage, res: ServerResponse, deps: GuardDeps): void {
  const origin = req.headers.origin;
  if (origin !== undefined && origin !== NULL_ORIGIN) {
    const allowed = ownOrigins(deps.port).has(origin)
      || (deps.config?.allowedOrigins ?? []).includes(origin);
    if (allowed) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
    }
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, Mcp-Method, Mcp-Name, MCP-Protocol-Version');
}

/**
 * True when `host` is the address the server literally listens on ('127.0.0.1',
 * 'localhost', '::1') — the Host check (DNS-rebinding defence) applies only then.
 * A deliberate non-loopback bind such as 127.2.1.1 is the operator speaking to a
 * specific interface, not a loopback bind, and stays out of scope.
 */
export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(normalizeHost(host));
}
