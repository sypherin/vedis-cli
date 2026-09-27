// Config-resolution tests.
//
// `agent` and `policyVersion` are the two fields the cockpit groups and correlates calls by, and
// both are set from process.env. They were silently dead for exactly the reason this file tests:
// the defaults were a module-level const, so env was read at import time and a caller that set
// env afterwards got a frozen, stale object. Assert the resolution order, not the parse.
//
// Run: npx tsx test/config.test.ts   (from /home/awpapa/vedis-cli)
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';

const results: Array<{ name: string; ok: boolean; error?: string }> = [];

async function t(name: string, fn: () => void): Promise<void> {
  try {
    fn();
    results.push({ name, ok: true });
    console.log(`  ok   ${name}`);
  } catch (e) {
    results.push({ name, ok: false, error: String((e as Error).message ?? e) });
    console.log(`  FAIL ${name}\n         ${String((e as Error).message ?? e)}`);
  }
}

const dir = mkdtempSync(join(tmpdir(), 'vedis-cfg-'));
const yamlPath = join(dir, 'vedis.config.yaml');
writeFileSync(
  yamlPath,
  'upstream:\n  command: echo\nagent: claude-code\npolicyVersion: 7\n',
);
// The wire protocol (INGEST-API.md) and the cockpit's exports are snake_case while the config
// object is camelCase. An operator copying the documented spelling must not have it dropped.
const snakePath = join(dir, 'snake.config.yaml');
writeFileSync(
  snakePath,
  'upstream:\n  command: echo\npolicy_version: 9\ningest:\n  key_id: key_1\n  spool_path: /tmp/s.jsonl\n',
);
// Both spellings present: the explicit camelCase key is the one that must survive.
const clashPath = join(dir, 'clash.config.yaml');
writeFileSync(clashPath, 'upstream:\n  command: echo\npolicyVersion: 3\npolicy_version: 99\n');
// A path that does not exist forces loadConfig down its no-config-file branch.
const MISSING = join(dir, 'nope.yaml');

// loadConfig reads process.env, so every case sets exactly the vars it cares about and clears
// the rest — otherwise a leaked value from a previous case is a passing test for the wrong reason.
function withEnv(env: Record<string, string | undefined>, fn: () => void): void {
  const saved = { ...process.env };
  delete process.env.VEDIS_AGENT;
  delete process.env.VEDIS_POLICY_VERSION;
  for (const [k, v] of Object.entries(env)) if (v !== undefined) process.env[k] = v;
  try {
    fn();
  } finally {
    process.env = saved;
  }
}

async function main() {
  await t('env sets agent and policyVersion (regression: defaults were frozen at import time)', () => {
    withEnv({ VEDIS_AGENT: 'codex', VEDIS_POLICY_VERSION: '12' }, () => {
      const c = loadConfig(MISSING);
      assert.equal(c.agent, 'codex', 'VEDIS_AGENT must reach config.agent');
      assert.equal(c.policyVersion, 12, 'VEDIS_POLICY_VERSION must reach config.policyVersion as a number');
    });
  });

  await t('unset env gives agent=unknown and policyVersion=undefined (never a guessed label)', () => {
    withEnv({}, () => {
      const c = loadConfig(MISSING);
      assert.equal(c.agent, 'unknown', 'an unlabelled proxy stays "unknown", the value its old rows carry');
      assert.equal(c.policyVersion, undefined, 'absent version stays absent so the wire gets JSON null, not 0');
    });
  });

  await t('a non-numeric VEDIS_POLICY_VERSION is dropped, never serialized as NaN', () => {
    withEnv({ VEDIS_POLICY_VERSION: 'bogus' }, () => {
      assert.equal(loadConfig(MISSING).policyVersion, undefined, 'NaN must not survive into config');
    });
  });

  await t('the config file wins over the environment', () => {
    withEnv({ VEDIS_AGENT: 'codex', VEDIS_POLICY_VERSION: '12' }, () => {
      const c = loadConfig(yamlPath);
      assert.equal(c.agent, 'claude-code', 'an explicit file is the operator intent, env is the fallback');
      assert.equal(c.policyVersion, 7, 'same for the policy version');
    });
  });

  await t('the documented snake_case wire spelling is accepted, at top level and nested', () => {
    withEnv({}, () => {
      const c = loadConfig(snakePath);
      assert.equal(c.policyVersion, 9, 'policy_version must map to policyVersion');
      assert.equal(c.ingest?.keyId, 'key_1', 'ingest.key_id must map to keyId');
      assert.equal(c.ingest?.spoolPath, '/tmp/s.jsonl', 'ingest.spool_path must map to spoolPath');
    });
  });

  await t('an explicit camelCase key wins when both spellings are present', () => {
    withEnv({}, () => {
      assert.equal(loadConfig(clashPath).policyVersion, 3, 'camelCase must not be overwritten by the alias');
    });
  });

  await t('two loadConfig calls are independent objects (no shared mutable default)', () => {
    withEnv({}, () => {
      const a = loadConfig(MISSING);
      const b = loadConfig(MISSING);
      assert.notEqual(a, b, 'a shared default lets one proxy mutate another proxy\'s config');
      a.agent = 'mutated';
      assert.equal(b.agent, 'unknown', 'mutating one config must not leak into the next');
    });
  });

  // YAML parses `2k`, `10s`, `2s` as STRINGS. Uvalidated they reach a timer as NaN (every scan
  // "times out" in ~6ms) or the chunker as garbage (chunkChars "2k" -> one EMPTY chunk: the
  // classifier never sees the text, every call allowed, no audit event). A numeric string is
  // converted; anything else warns on stderr naming the key and takes the default.
  function withStderrCapture(fn: () => void): string[] {
    const saved = console.error;
    const lines: string[] = [];
    console.error = (...args: unknown[]) => { lines.push(args.join(' ')); };
    try {
      fn();
    } finally {
      console.error = saved;
    }
    return lines;
  }
  function clfYaml(name: string, body: string): string {
    const p = join(dir, name);
    writeFileSync(p, `upstream:\n  command: echo\nclassifier:\n${body}`);
    return p;
  }

  await t('classifier chunk_chars: 2k warns and falls back to the default 2000', () => {
    withEnv({}, () => {
      const p = clfYaml('clf-2k.yaml', '  chunk_chars: 2k\n');
      let c!: ReturnType<typeof loadConfig>;
      const lines = withStderrCapture(() => { c = loadConfig(p); });
      assert.equal(c.classifier?.chunkChars, 2000, 'a YAML string must never reach the chunker');
      assert.equal(lines.length, 1, 'exactly one warning, got ' + lines.length + ': ' + lines.join(' | '));
      assert.match(lines[0], /chunk_chars/);
      assert.match(lines[0], /2k/);
    });
  });

  await t('classifier max_scan_ms: 10s warns and falls back to the default 10000', () => {
    withEnv({}, () => {
      const p = clfYaml('clf-10s.yaml', '  max_scan_ms: 10s\n');
      let c!: ReturnType<typeof loadConfig>;
      const lines = withStderrCapture(() => { c = loadConfig(p); });
      assert.equal(c.classifier?.maxScanMs, 10000, 'NaN must never reach the scan deadline timer');
      assert.equal(lines.length, 1, 'exactly one warning, got ' + lines.length + ': ' + lines.join(' | '));
      assert.match(lines[0], /max_scan_ms/);
      assert.match(lines[0], /10s/);
    });
  });

  await t('classifier threshold: 1.5 warns and falls back to the default 0.5', () => {
    withEnv({}, () => {
      const p = clfYaml('clf-thresh.yaml', '  threshold: 1.5\n');
      let c!: ReturnType<typeof loadConfig>;
      const lines = withStderrCapture(() => { c = loadConfig(p); });
      assert.equal(c.classifier?.threshold, 0.5, 'a score can never reach 1.5, so the threshold must not either');
      assert.equal(lines.length, 1, 'exactly one warning, got ' + lines.length + ': ' + lines.join(' | '));
      assert.match(lines[0], /threshold/);
      assert.match(lines[0], /1\.5/);
    });
  });

  await t('classifier timeout_ms: 2s warns and falls back to the default 2000', () => {
    withEnv({}, () => {
      const p = clfYaml('clf-timeout.yaml', '  timeout_ms: 2s\n');
      let c!: ReturnType<typeof loadConfig>;
      const lines = withStderrCapture(() => { c = loadConfig(p); });
      assert.equal(c.classifier?.timeoutMs, 2000, 'NaN must never reach the per-chunk POST timer');
      assert.equal(lines.length, 1, 'exactly one warning, got ' + lines.length + ': ' + lines.join(' | '));
      assert.match(lines[0], /timeout_ms/);
      assert.match(lines[0], /2s/);
    });
  });

  await t('classifier chunk_overlap: -5 warns and falls back to the default 200', () => {
    withEnv({}, () => {
      const p = clfYaml('clf-overlap.yaml', '  chunk_overlap: -5\n');
      let c!: ReturnType<typeof loadConfig>;
      const lines = withStderrCapture(() => { c = loadConfig(p); });
      assert.equal(c.classifier?.chunkOverlap, 200, 'a negative overlap must never reach the chunker');
      assert.equal(lines.length, 1, 'exactly one warning, got ' + lines.length + ': ' + lines.join(' | '));
      assert.match(lines[0], /chunk_overlap/);
      assert.match(lines[0], /-5/);
    });
  });

  await t('classifier chunk_chars: the quoted string "2000" converts with no warning', () => {
    withEnv({}, () => {
      const p = clfYaml('clf-quoted.yaml', '  chunk_chars: "2000"\n');
      let c!: ReturnType<typeof loadConfig>;
      const lines = withStderrCapture(() => { c = loadConfig(p); });
      assert.equal(c.classifier?.chunkChars, 2000, 'a numeric string is a documented accept-and-convert');
      assert.equal(typeof c.classifier?.chunkChars, 'number', 'must be a number, not the string "2000"');
      assert.equal(lines.length, 0, 'no warning for a value that is fine, got: ' + lines.join(' | '));
    });
  });

  rmSync(dir, { recursive: true, force: true });
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} config tests pass`);
  process.exit(failed.length ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
