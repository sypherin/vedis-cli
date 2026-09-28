import { readFileSync, existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import YAML from 'yaml';
import type { VedisConfig } from './types.js';

/** A non-numeric or absent policy version must serialize as JSON `null`, not `NaN`. */
function parsePolicyVersion(raw?: string): number | undefined {
  if (!raw) return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? n : undefined;
}

/**
 * §7(b): what the proxy does when the policy engine itself throws. Telemetry is exempt and
 * always fails open (§7(a)), which is why this governs the policy engine only. Anything
 * unrecognised falls back to 'open' — the behaviour that predates this option, and a typo in
 * an env var must not silently turn a permissive deployment into a deny-by-default one.
 */
function parseFailMode(raw?: string): 'open' | 'closed' | undefined {
  const v = raw?.trim().toLowerCase();
  return v === 'closed' || v === 'open' ? v : undefined;
}

/**
 * A numeric classifier option, validated. YAML turns `2k`/`10s`/`2s` into STRINGS, and an
 * unvalidated string reaches either a timer (NaN → every scan "times out" in ~6ms) or the
 * chunker (`chunkChars: "2k"` → one EMPTY chunk, so the classifier never sees the text and
 * every call is allowed with no audit event). A numeric string such as "2000" is accepted
 * and converted; anything else is one stderr warning naming the key and the bad value,
 * then the default — the same fail-loud style as the failMode check below.
 * `wireKey` is the snake_case spelling the operator writes in the YAML file (normalizeKeys
 * has already rewritten it by the time this runs), so the warning names the key as typed.
 */
function checkNum(
  obj: Record<string, unknown> | undefined,
  key: string,
  wireKey: string,
  def: number,
  ok: (n: number) => boolean,
  expect: string,
): void {
  if (!obj || obj[key] === undefined || obj[key] === null) return;
  const raw = obj[key];
  const n = typeof raw === 'number' ? raw : Number(raw);
  if (typeof raw !== 'string' && typeof raw !== 'number') {
    console.error(`[vedis] Warning: invalid classifier ${wireKey} ${JSON.stringify(raw)}, using ${def}`);
    obj[key] = def;
    return;
  }
  if (!Number.isFinite(n) || !ok(n)) {
    console.error(`[vedis] Warning: invalid classifier ${wireKey} ${JSON.stringify(raw)} (expected ${expect}), using ${def}`);
    obj[key] = def;
    return;
  }
  obj[key] = n;
}

// A function, not a module-level const. DEFAULT_CONFIG reads process.env, and a const freezes
// those values at import time, so `VEDIS_AGENT=x vedis proxy` only worked by luck of when the
// module was first loaded, and a caller that set env after import got a stale shared object.
function defaultConfig(): VedisConfig {
  return {
  upstream: {},
  // The label the cockpit groups calls by. 'unknown' is what an unlabelled proxy has always
  // produced, so the default keeps rows comparable rather than inventing a new identity.
  agent: process.env.VEDIS_AGENT ?? 'unknown',
  policyVersion: parsePolicyVersion(process.env.VEDIS_POLICY_VERSION),
  scanner: {
    enabled: true,
    sensitivity: 'medium',
    action: 'block',
  },
  policy: { failMode: parseFailMode(process.env.VEDIS_FAIL_MODE) ?? 'open' },
  filter: {
    enabled: true,
    pii: true,
    secrets: true,
  },
  audit: {
    enabled: true,
    jsonl: 'vedis-audit.jsonl',
  },
  // Ingest is off unless an endpoint is configured: a proxy pointed at no cockpit must
  // behave exactly as it did before the forwarder existed.
  ingest: {
    enabled: Boolean(process.env.VEDIS_INGEST_ENDPOINT),
    endpoint: process.env.VEDIS_INGEST_ENDPOINT || undefined,
    keyId: process.env.VEDIS_INGEST_KEY_ID,
    apiKey: process.env.VEDIS_INGEST_KEY,
    proxyId: process.env.VEDIS_PROXY_ID ?? 'vedis-proxy',
    spoolPath: process.env.VEDIS_SPOOL ?? 'vedis-audit-spool.jsonl',
  },
  rateLimit: {
    requestsPerMinute: 120,
  },
  // Tool pinning is on by default but in 'warn' mode: drift is audited, nothing is
  // hidden from the agent until the operator opts into 'block'.
  pinning: {
    enabled: true,
    mode: 'warn',
    storePath: process.env.VEDIS_PIN_STORE || resolve(homedir(), '.vedis', 'pins'),
  },
  // The remote classifier is off unless configured: a deployment with no classifier
  // service must behave exactly as before it existed.
  classifier: {
    enabled: false,
    timeoutMs: 2000,
    threshold: 0.5,
    failMode: 'open',
    scanArguments: true,
    scanResponses: false,
    chunkChars: 2000,
    chunkOverlap: 200,
    maxScanMs: 10000,
  },
  };
}

/**
 * The wire protocol (INGEST-API.md) and the cockpit's own exports use snake_case
 * (`policy_version`, `key_id`, `spool_path`), while the config object is camelCase. Without
 * this, an operator copying the documented wire key into vedis.config.yaml had it dropped
 * with no warning and the proxy reported `policy_version: null` forever.
 */
const SNAKE_KEYS: Record<string, string> = {
  policy_version: 'policyVersion',
  key_id: 'keyId',
  spool_path: 'spoolPath',
  queue_cap: 'queueCap',
  proxy_id: 'proxyId',
  client_version: 'clientVersion',
  api_key: 'apiKey',
  store_path: 'storePath',
  scan_arguments: 'scanArguments',
  scan_responses: 'scanResponses',
  fail_mode: 'failMode',
  timeout_ms: 'timeoutMs',
  chunk_chars: 'chunkChars',
  chunk_overlap: 'chunkOverlap',
  max_scan_ms: 'maxScanMs',
};

function normalizeKeys(obj: unknown): any {
  if (Array.isArray(obj)) return obj.map(normalizeKeys);
  if (obj === null || typeof obj !== 'object') return obj;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    const mapped = SNAKE_KEYS[k] ?? k;
    if (mapped !== k && out[mapped] !== undefined) continue; // explicit camelCase wins
    out[mapped] = normalizeKeys(v);
  }
  return out;
}

export function loadConfig(configPath?: string): VedisConfig {
  const paths = configPath
    ? [configPath]
    : [
        'vedis.config.yaml',
        'vedis.config.yml',
        'vedis.config.json',
        '.vedis.yaml',
        '.vedis.yml',
      ];

  for (const p of paths) {
    const abs = resolve(p);
    if (existsSync(abs)) {
      const raw = readFileSync(abs, 'utf-8');
      const parsed = abs.endsWith('.json') ? JSON.parse(raw) : YAML.parse(raw);
      return mergeConfig(defaultConfig(), normalizeKeys(parsed));
    }
  }

  return defaultConfig();
}

function mergeConfig(defaults: VedisConfig, overrides: Partial<VedisConfig>): VedisConfig {
  const merged = {
    upstream: { ...defaults.upstream, ...overrides.upstream },
    agent: overrides.agent ?? defaults.agent,
    policyVersion: overrides.policyVersion ?? defaults.policyVersion,
    scanner: { ...defaults.scanner, ...overrides.scanner },
    // `policy` was the one section replaced wholesale instead of merged, so a file that set
    // only `policy.tools` wiped the env-derived failMode. Merge it like every other section.
    policy: { ...defaults.policy, ...overrides.policy },
    filter: { ...defaults.filter, ...overrides.filter },
    audit: { ...defaults.audit, ...overrides.audit },
    ingest: { ...defaults.ingest, ...overrides.ingest },
    rateLimit: { ...defaults.rateLimit, ...overrides.rateLimit },
    brain: { ...defaults.brain, ...overrides.brain },
    server: overrides.server ?? defaults.server,
    pinning: { ...defaults.pinning, ...overrides.pinning },
    canaries: overrides.canaries ?? defaults.canaries,
    classifier: { ...defaults.classifier, ...overrides.classifier },
  };

  // Validate
  if (merged.scanner?.sensitivity && !['low', 'medium', 'high'].includes(merged.scanner.sensitivity)) {
    console.error(`[vedis] Warning: invalid scanner sensitivity "${merged.scanner.sensitivity}", using "medium"`);
    merged.scanner.sensitivity = 'medium';
  }
  if (merged.scanner?.action && !['block', 'warn', 'log'].includes(merged.scanner.action)) {
    console.error(`[vedis] Warning: invalid scanner action "${merged.scanner.action}", using "block"`);
    merged.scanner.action = 'block';
  }
  if (merged.pinning?.mode && !['warn', 'block'].includes(merged.pinning.mode)) {
    console.error(`[vedis] Warning: invalid pinning mode "${merged.pinning.mode}", using "warn"`);
    merged.pinning.mode = 'warn';
  }
  if (merged.canaries?.action && !['block', 'warn'].includes(merged.canaries.action)) {
    console.error(`[vedis] Warning: invalid canaries action "${merged.canaries.action}", using "block"`);
    merged.canaries.action = 'block';
  }
  if (merged.classifier?.failMode && !['open', 'closed'].includes(merged.classifier.failMode)) {
    console.error(`[vedis] Warning: invalid classifier failMode "${merged.classifier.failMode}", using "open"`);
    merged.classifier.failMode = 'open';
  }
  // Numeric classifier options: a bad value must never reach a timer or the chunker (see checkNum).
  const clf = merged.classifier as unknown as Record<string, unknown> | undefined;
  const clfDefaults = defaults.classifier as unknown as Record<string, unknown>;
  const positive = (n: number) => n > 0;
  checkNum(clf, 'timeoutMs', 'timeout_ms', Number(clfDefaults['timeoutMs']), positive, 'a number > 0');
  checkNum(clf, 'maxScanMs', 'max_scan_ms', Number(clfDefaults['maxScanMs']), positive, 'a number > 0');
  // chunkChars: 0 is a documented switch (chunking off, the text goes whole), so >= 0 here;
  // the classifier's own `<= 0 disables` check is what honours the zero.
  checkNum(clf, 'chunkChars', 'chunk_chars', Number(clfDefaults['chunkChars']), (n) => n >= 0, 'a number >= 0');
  checkNum(clf, 'chunkOverlap', 'chunk_overlap', Number(clfDefaults['chunkOverlap']), (n) => n >= 0, 'a number >= 0');
  checkNum(clf, 'threshold', 'threshold', Number(clfDefaults['threshold']), (n) => n >= 0 && n <= 1, 'a number between 0 and 1');
  if (merged.rateLimit?.requestsPerMinute !== undefined && merged.rateLimit.requestsPerMinute < 0) {
    console.error(`[vedis] Warning: invalid rate limit ${merged.rateLimit.requestsPerMinute}, using 120`);
    merged.rateLimit.requestsPerMinute = 120;
  }
  // Server numeric options (F5): a maxSessions that is not a positive integer would either
  // reject every session (0, NaN) or never trip (a string), so validate it like the rest.
  const srv = merged.server as unknown as Record<string, unknown> | undefined;
  if (srv && srv['maxSessions'] !== undefined && srv['maxSessions'] !== null) {
    const raw = srv['maxSessions'];
    const n = typeof raw === 'number' ? raw : Number(raw);
    if ((typeof raw !== 'string' && typeof raw !== 'number') || !Number.isInteger(n) || n < 1) {
      console.error(`[vedis] Warning: invalid server maxSessions ${JSON.stringify(raw)} (expected an integer >= 1), using 16`);
      srv['maxSessions'] = 16;
    } else {
      srv['maxSessions'] = n;
    }
  }
  // requestTimeoutMs (F6): a NaN would reach setTimeout and every /mcp request would either
  // fire its timeout immediately or never, depending on coercion — both silent.
  if (srv && srv['requestTimeoutMs'] !== undefined && srv['requestTimeoutMs'] !== null) {
    const raw = srv['requestTimeoutMs'];
    const n = typeof raw === 'number' ? raw : Number(raw);
    if ((typeof raw !== 'string' && typeof raw !== 'number') || !Number.isFinite(n) || n < 1) {
      console.error(`[vedis] Warning: invalid server requestTimeoutMs ${JSON.stringify(raw)} (expected a number >= 1), using 60000`);
      srv['requestTimeoutMs'] = 60000;
    } else {
      srv['requestTimeoutMs'] = n;
    }
  }
  // upstreamProtocol (F6): anything but the two known dialects leaves the shared /mcp
  // handshake undefined, so a typo warns and falls back to the default 'legacy'.
  if (srv && srv['upstreamProtocol'] !== undefined && srv['upstreamProtocol'] !== null
      && !['legacy', 'modern'].includes(String(srv['upstreamProtocol']))) {
    console.error(`[vedis] Warning: invalid server upstreamProtocol ${JSON.stringify(srv['upstreamProtocol'])} (expected "legacy" or "modern"), using "legacy"`);
    srv['upstreamProtocol'] = 'legacy';
  }

  if (merged.ingest && !merged.ingest.enabled && process.env.VEDIS_INGEST_ENDPOINT) {
    // An explicit endpoint in the env means the operator wants ingest even if the file
    // turned it off and the file was parsed after the default was built.
    merged.ingest.enabled = true;
    merged.ingest.endpoint = merged.ingest.endpoint ?? process.env.VEDIS_INGEST_ENDPOINT;
  }

  return merged;
}
