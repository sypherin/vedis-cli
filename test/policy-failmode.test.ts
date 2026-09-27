// §7(b) fail-mode tests for the policy engine.
//
// `PolicyEngine.check()` used to have no guard at all, so a rule it could not evaluate threw out
// of the engine and into the tool-call path — the call died with an unhandled exception instead
// of an allow/deny, and VEDIS_FAIL_MODE (referenced in two source comments) was never
// implemented. These tests drive the REAL throw paths, not a stubbed engine: if the underlying
// bug class changes shape, a mocked test would keep passing while the product still threw.
//
// Run: npx tsx test/policy-failmode.test.ts   (from /home/awpapa/vedis-cli)
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PolicyEngine } from '../src/middleware/policy.js';
import { loadConfig } from '../src/config.js';
import type { PolicyConfig } from '../src/types.js';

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

// Two shapes that make the evaluator throw, each confirmed against a live node rather than
// guessed. `assertEngineThrows` below is what keeps them honest: three of the fixtures I wrote
// here first were plausible guesses that did not throw at all, and would have made every
// assertion further down vacuously true.
//
// A malformed GLOB was one of those guesses and is NOT a throw. `globMatch` escapes
// `[ ] ( ) + | { } \` into regex literals before `*` becomes `.*`, so no pattern can make
// `new RegExp` fail — a broken glob silently mis-matches instead, which is a different bug
// (tracked separately, not a fail-mode case).
const CIRCULAR: Record<string, unknown> = { path: '/etc/passwd' };
CIRCULAR['self'] = CIRCULAR;

/** A config whose evaluation throws for `tool`. */
function throwingConfig(kind: 'circular' | 'bad_deny_values', tool = 'read_file'): PolicyConfig {
  if (kind === 'circular') {
    // `max_length` stringifies the whole argument object.
    return { tools: { constrained: [{ name: tool, rules: [{ max_length: 500 }] }] } };
  }
  // `deny_values` is guarded only by `typeof === 'object'`, so a non-list ELEMENT passes and
  // reaches `blocked.includes(val)` with `blocked` a number.
  return {
    tools: {
      constrained: [{ name: tool, rules: [{ deny_values: { path: 5 } } as Record<string, unknown>] }],
    },
  };
}

function argsFor(kind: string): Record<string, unknown> | undefined {
  if (kind === 'circular') return CIRCULAR;
  return { path: 'a' };
}

const KINDS = ['circular', 'bad_deny_values'] as const;

// Proves the fixture really throws: without this, a test below could pass because the config
// quietly evaluated fine rather than because fail-mode did anything.
function assertEngineThrows(kind: string): void {
  const raw = new PolicyEngine(throwingConfig(kind as never)) as unknown as {
    evaluate(n: string, a?: Record<string, unknown>): unknown;
  };
  let threw = false;
  try {
    raw.evaluate('read_file', argsFor(kind));
  } catch {
    threw = true;
  }
  assert.ok(threw, `fixture "${kind}" must make the evaluator throw, or the fail-mode tests prove nothing`);
}

const dir = mkdtempSync(join(tmpdir(), 'vedis-failmode-'));
const MISSING = join(dir, 'nope.yaml');

function withEnv(env: Record<string, string | undefined>, fn: () => void): void {
  const saved = { ...process.env };
  delete process.env.VEDIS_FAIL_MODE;
  for (const [k, v] of Object.entries(env)) if (v !== undefined) process.env[k] = v;
  try {
    fn();
  } finally {
    process.env = saved;
  }
}

async function main() {
  await t('fixtures genuinely throw inside the evaluator', () => {
    for (const k of KINDS) assertEngineThrows(k);
  });

  for (const kind of KINDS) {
    await t(`a "${kind}" rule fails OPEN by default (call still allowed, reason explains)`, () => {
      const d = new PolicyEngine(throwingConfig(kind)).check('read_file', argsFor(kind));
      assert.equal(d.allowed, true, 'the historical behaviour is fail-open; a throw must not become a deny');
      assert.match(d.reason, /failing open/, 'the reason must say the engine errored, not that policy passed');
    });

    await t(`a "${kind}" rule fails CLOSED when failMode=closed (call denied, not crashed)`, () => {
      const cfg = throwingConfig(kind);
      cfg.failMode = 'closed';
      const d = new PolicyEngine(cfg).check('read_file', argsFor(kind));
      assert.equal(d.allowed, false, 'fail-closed must deny the call the engine could not evaluate');
      assert.match(d.reason, /failing closed/, 'the reason must name the engine failure, not a policy rule');
    });
  }

  await t('a valid policy still evaluates normally under failMode=closed (no blanket deny)', () => {
    const engine = new PolicyEngine({ tools: { denied: ['rm_*'] }, failMode: 'closed' });
    assert.equal(engine.check('read_file').allowed, true, 'a healthy rule must not be denied by fail-closed');
    assert.equal(engine.check('rm_rf').allowed, false, 'the deny pattern must still work');
    assert.equal(engine.check('rm_rf').reason.includes('deny pattern'), true, 'a real deny keeps its real reason');
  });

  await t('VEDIS_FAIL_MODE=closed reaches config.policy.failMode', () => {
    withEnv({ VEDIS_FAIL_MODE: 'closed' }, () => {
      assert.equal(loadConfig(MISSING).policy?.failMode, 'closed', 'the env var the comments promised must work');
    });
  });

  await t('unset or bogus VEDIS_FAIL_MODE stays open (a typo must not flip a deployment to deny-by-default)', () => {
    withEnv({}, () => assert.equal(loadConfig(MISSING).policy?.failMode, 'open'));
    withEnv({ VEDIS_FAIL_MODE: 'colsed' }, () =>
      assert.equal(loadConfig(MISSING).policy?.failMode, 'open', 'an unrecognised value must not be read as closed'));
  });

  await t('a config file setting only policy.tools keeps the env-derived failMode (section was replaced, not merged)', () => {
    const p = join(dir, 'vedis.config.yaml');
    writeFileSync(p, 'upstream:\n  command: echo\npolicy:\n  tools:\n    denied:\n      - rm_rf\n');
    withEnv({ VEDIS_FAIL_MODE: 'closed' }, () => {
      const c = loadConfig(p);
      assert.deepEqual(c.policy?.tools?.denied, ['rm_rf'], 'the file still wins for its own keys');
      assert.equal(c.policy?.failMode, 'closed', 'and must not silently wipe the env-derived fail mode');
    });
  });

  await t('the config file overrides the environment for failMode', () => {
    const p = join(dir, 'override.config.yaml');
    writeFileSync(p, 'upstream:\n  command: echo\npolicy:\n  failMode: closed\n');
    withEnv({ VEDIS_FAIL_MODE: 'open' }, () => {
      assert.equal(loadConfig(p).policy?.failMode, 'closed', 'an explicit file is the operator intent');
    });
  });

  rmSync(dir, { recursive: true, force: true });
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} policy fail-mode tests pass`);
  process.exit(failed.length ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
