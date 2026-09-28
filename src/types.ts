// JSON-RPC 2.0 types for MCP protocol

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export interface JsonRpcNotification {
  jsonrpc: '2.0';
  method: string;
  params?: Record<string, unknown>;
}

export type JsonRpcMessage = JsonRpcRequest | JsonRpcResponse | JsonRpcNotification;

// MCP-specific types

export interface ToolCallParams {
  name: string;
  arguments?: Record<string, unknown>;
}

export interface ToolResult {
  content: Array<{ type: string; text?: string; data?: string; mimeType?: string }>;
  isError?: boolean;
}

// Vedis config

// Pro-tier types

export interface AgentIsolationConfig {
  enabled: boolean;
  profiles?: Record<string, {
    maxRequestsPerMinute: number;
    maxTokensPerMinute: number;
    allowedTools?: string[];
    deniedTools?: string[];
  }>;
}

export interface SLAConfig {
  enabled: boolean;
  thresholds?: {
    uptime?: number;
    avgLatency?: number;
    p95Latency?: number;
    errorRate?: number;
  };
}

export interface ThreatIntelConfig {
  enabled: boolean;
  remoteUrl?: string;
  apiKey?: string;
  customThreats?: Array<{
    name: string;
    category: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    description: string;
    cwe?: string;
    cve?: string;
    mitre?: string;
  }>;
}

export interface LicenseConfig {
  key?: string;
  filePath?: string;
}

export interface WebhookConfig {
  enabled: boolean;
  url: string;
  events?: string[];
  secret?: string;
}

export interface VedisConfig {
  upstream: UpstreamConfig;
  /**
   * Free-text label for whoever drives this proxy, written to the ingest record's `agent`
   * column (INGEST-API.md §5). Without it every row reads 'unknown' and the cockpit's
   * per-agent detection rules can never match.
   */
  agent?: string;
  /**
   * Monotonic version of the policy set this proxy evaluated with. Sent as the batch envelope's
   * `policy_version`; the cockpit records the difference from its own as `policy_skew` (§3).
   */
  policyVersion?: number;
  scanner?: ScannerConfig;
  policy?: PolicyConfig;
  filter?: FilterConfig;
  audit?: AuditConfig;
  /** Proxy -> cockpit telemetry forwarder (INGEST-API.md). Fail-open, never gates a call. */
  ingest?: IngestConfig;
  rateLimit?: RateLimitConfig;
  /** Hybrid deployment: the Strix vedis-engine brain (deep LLM red-team). */
  brain?: import('./middleware/brain.js').BrainConfig;
  server?: ServerConfig;
  /** Tool-definition pinning: rug-pull drift detection on tools/list (§F1). */
  pinning?: PinningConfig;
  /** Canary/honeytoken egress detection on tools/call arguments (§F2). */
  canaries?: CanaryConfig;
  /** Pluggable remote injection classifier (§F3). */
  classifier?: ClassifierConfig;
}

export interface PinningConfig {
  enabled?: boolean;
  /** 'warn' records drift and passes tools through; 'block' hides added/changed tools
   * from tools/list and refuses tools/call to them. */
  mode?: 'warn' | 'block';
  /** Directory for per-upstream pin store JSON files. Default ~/.vedis/pins/. */
  storePath?: string;
}

export interface CanaryToken {
  id: string;
  value: string;
}

export interface CanaryConfig {
  enabled?: boolean;
  action?: 'block' | 'warn';
  tokens?: CanaryToken[];
}

export interface ClassifierConfig {
  enabled?: boolean;
  /** Classifier service URL: POST {"text":"..."} -> {"score":0..1,"label"?:string} */
  url?: string;
  timeoutMs?: number;
  /** Score at or above which the text is handled like a scanner hit. Default 0.5. */
  threshold?: number;
  /** What a timeout / network error / malformed response does. Default 'open' (pass). */
  failMode?: 'open' | 'closed';
  scanArguments?: boolean;
  scanResponses?: boolean;
  /** Max characters per classifier request; longer texts are split into chunks.
   * Default 2000; 0 or less disables chunking (whole text in one POST). */
  chunkChars?: number;
  /** Characters repeated between consecutive chunks. Default 200. */
  chunkOverlap?: number;
  /** Overall wall-clock deadline for one scan across ALL its chunks. Default 10000.
   * `timeoutMs` bounds a single chunk POST; this bounds the whole scan, so a slow
   * classifier cannot hold one call for (number of chunks) × `timeoutMs`. */
  maxScanMs?: number;
}

export interface UpstreamConfig {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
}

export interface ScannerConfig {
  enabled?: boolean;
  sensitivity?: 'low' | 'medium' | 'high';
  action?: 'block' | 'warn' | 'log';
  customPatterns?: string[];
}

export interface PolicyConfig {
  tools?: {
    allowed?: string[];
    denied?: string[];
    constrained?: ToolConstraint[];
  };
  resources?: {
    allowed?: string[];
    denied?: string[];
  };
  /**
   * What to do when the policy engine itself fails — a malformed rule, or an argument shape
   * it cannot evaluate. 'open' lets the call through: the pre-existing behaviour, and the
   * safe default for a layer that must not take the agent down. 'closed' denies it, which is
   * what a deny-by-default deployment wants. Env `VEDIS_FAIL_MODE` is the fallback; the
   * config file wins. Never applies to the telemetry forwarder (§7(a)).
   */
  failMode?: 'open' | 'closed';
}

export interface ToolConstraint {
  name: string;
  rules: Record<string, unknown>[];
}

export interface FilterConfig {
  enabled?: boolean;
  pii?: boolean;
  secrets?: boolean;
  customPatterns?: Array<{ name: string; pattern: string; replacement: string }>;
}

export interface AuditConfig {
  enabled?: boolean;
  jsonl?: string;
  sqlite?: string;
}

/**
 * Proxy -> cockpit telemetry forwarder (docs/INGEST-API.md). Telemetry only: per §7(a) it
 * fails open unconditionally and VEDIS_FAIL_MODE does not apply to it.
 */
export interface IngestConfig {
  enabled?: boolean;
  /** POST target, e.g. https://cockpit.example/api/ingest/v1/calls */
  endpoint?: string;
  keyId?: string;
  apiKey?: string;
  proxyId?: string;
  clientVersion?: string;
  queueCap?: number;
  spoolPath?: string;
}

export interface RateLimitConfig {
  requestsPerMinute?: number;
  tokensPerMinute?: number;
}

export interface ServerConfig {
  port?: number;
  /** Bind address. Default '127.0.0.1' (F5): a security proxy must not appear on every
   * interface unless the operator says so. */
  host?: string;
  /** Bearer token required on every route except /health. Env VEDIS_SERVE_TOKEN wins.
   * Never logged. */
  authToken?: string;
  /** Extra exact Origin values (scheme://host[:port]) allowed besides the server's own
   * loopback origins. Exact string match, never a wildcard. */
  allowedOrigins?: string[];
  /** Extra Host-header names accepted besides 127.0.0.1 / localhost / [::1] (any port). */
  allowedHosts?: string[];
  /** Max concurrent SSE sessions. Default 16; beyond it GET /sse is 503 and no upstream
   * is spawned. */
  maxSessions?: number;
  /** Wall-clock limit for one /mcp request round-trip (F6). Default 60000; beyond it the
   * client gets JSON-RPC error -32007 and the pending entry is dropped. */
  requestTimeoutMs?: number;
  /** Upstream protocol dialect for the shared /mcp upstream (F6). 'legacy' (default): vedis
   * performs the MCP handshake once per spawn and answers server/discover from the cached
   * result. 'modern': the client's own initialize runs against the upstream and
   * server/discover is forwarded live. */
  upstreamProtocol?: 'legacy' | 'modern';
}

// Middleware types

export interface ScanResult {
  blocked: boolean;
  score: number;
  threats: Threat[];
}

export interface Threat {
  type: string;
  pattern: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  match: string;
  location: string;
}

export interface AuditEntry {
  timestamp: string;
  direction: 'request' | 'response';
  method: string;
  tool?: string;
  blocked: boolean;
  threats: Threat[];
  filtered: string[];
  latencyMs: number;
  /**
   * Security event name for non-tool-call occurrences the audit stream must carry
   * (pin_created, tool_added, tool_removed, tool_readded, tool_duplicate_name,
   * tool_definition_changed, pin_store_corrupt, call_before_list, canary_tripped,
   * classifier_error, classifier_timeout). Absent on ordinary request/response entries.
   */
  event?: string;
  /** Human-readable detail for `event` entries (tool name, changed field, hashes...).
   * Never contains canary values. */
  detail?: string;
}

export interface PolicyDecision {
  allowed: boolean;
  reason: string;
  constraints?: Record<string, unknown>[];
}
