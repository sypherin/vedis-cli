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
// A malformed GLOB was one of those guesses and is NOT a throw: only `*` means something in a rule, and
// every other character stands for itself.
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

  const path = (rule: string, args: Record<string, unknown>) =>
    new PolicyEngine({ tools: { constrained: [{ name: 'read_file', rules: [{ path_must_match: rule }] }] } } as PolicyConfig).check('read_file', args).allowed;

  await t('the path rule looks at the place a path leads to', () => {
    for (const p of ['/work/../etc/shadow', '/work//../etc/shadow', '/work/a/../../etc/shadow', '/work/./../etc/shadow', '/work/..', '/work/%2e%2e/etc/shadow',
      '/work/.%2E/etc/shadow', '/work%2f..%2fetc/shadow', '/work/%252e%252e/etc/shadow', '/work\\..\\etc\\shadow', '/work/..%5c..%5cetc', '//work/a', '/etc//work/a']) {
      assert.equal(path('/work/*', { path: p }), false, p);
    }
    for (const key of ['file_path', 'filePath', 'uri', 'url', 'filename']) assert.equal(path('/work/*', { [key]: '/work/../etc/shadow' }), false, key);
    assert.equal(path('file:///work/*', { uri: 'file:///work/../etc/shadow' }), false);
    assert.equal(path('file:///work/*', { uri: 'file:/work/a' }), false);
    assert.equal(path('https://example.com/docs/*', { url: 'https://example.com/docs/../admin' }), false);
    assert.equal(path('https://example.com/docs/*', { url: 'https://example.com/docs/%2e%2e/admin' }), false);
    assert.equal(path('work/*', { path: 'work/../../x' }), false);
    assert.equal(path('C:\\work\\*', { path: 'C:\\work\\..\\Windows\\a' }), false);
  });

  await t('the path rule reads an address the way address parsers do', () => {
    // They drop tabs and line ends anywhere, and spaces and control characters at both ends.
    for (const [rule, root] of [['file:///work/*', 'file:///work/'], ['https://ok.example/pub/*', 'https://ok.example/pub/']]) {
      for (const way of ['.\t./x', '\t../x', '..\t/x', '%2\te%2e/x', 'a/.\t./.\t./x', '..\\\tx/../..', '.. ', '..  ', '..\x01', '..\t ', '.\n./x', '.\r./x']) {
        const address = root + way;
        assert.equal(new URL(address).href.startsWith(root), false, `the test: ${JSON.stringify(address)}`);
        assert.equal(path(rule, { uri: address }), false, JSON.stringify(address));
      }
    }
    for (const end of ['?', '#', '?a=', '#a/b']) assert.equal(path('file:///work/*', { uri: `file:///work/../etc/shadow${end}/../../../work/x` }), false, end);
    assert.equal(path('*/pub/*', { uri: 'ht\ttps://ok.example/pub/../admin' }), false);
    assert.equal(path('*/pub/*', { uri: ' https://ok.example/pub/../admin' }), false);
    for (const ok of ['a\tb.txt', 'a.txt ', 'a/.\t./b', 'a?b=1#c']) assert.equal(path('file:///work/*', { uri: `file:///work/${ok}` }), true, JSON.stringify(ok));
  });

  await t('in a plain path a tab and a space are part of the name', () => {
    for (const p of ['/work/a\tb', '/work/.\t./b', '/work/.. ', '/work/ a ', '/work/\t/a']) assert.equal(path('/work/*', { path: p }), true, JSON.stringify(p));
    assert.equal(path('/work/*', { path: '/work/.\t./../../etc/shadow' }), false);
  });

  await t('a star in a rule: what it covers, also with several of them', () => {
    for (const [rule, p, want] of [['/a/*/c/*', '/a/b/c/d', true], ['/a/*/c/*', '/a/b/d', false], ['*.txt', '/a/b.txt', true], ['*.txt', '/a/b.txt.exe', false], ['/a*a', '/a', false], ['/a*a', '/aa', true],
      ['/work/*b*b', '/work/ab', false], ['/work/*b*b', '/work/abb', true], ['/work/a', '/work/a', true], ['/work/a', '/work/ab', false], ['/work/*', '/work/a\nb', false], ['/w.rk/*', '/work/a', false], ['**', 'x', true]] as [string, string, boolean][]) {
      assert.equal(path(rule, { path: p }), want, `${rule} ${JSON.stringify(p)}`);
    }
    assert.equal(path('https://a.example/find?q=*', { url: 'https://a.example/find?q=tea' }), true);
    assert.equal(path('https://a.example/find?q=*', { url: 'https://a.example/fin/../admin?q=tea' }), false);
  });

  await t('the path rule lets every path inside through, however it is written', () => {
    for (const p of ['/work/a.txt', '/work/a/../b.txt', '/work//a.txt', '/work/./a', '/work/', '/work/a..b', '/work/...', '/work/..a', '/work/100%.txt', '/work/50%20off.txt', '/work/%E4%B8%AD', '/work/a b?c#d', '/work/漢']) {
      assert.equal(path('/work/*', { path: p }), true, p);
    }
    assert.equal(path('./work/*', { path: './work/a' }), true);
    assert.equal(path('../shared/*', { path: '../shared/a' }), true);
    assert.equal(path('*.txt', { path: '../notes.txt' }), true);
    assert.equal(path('*', { path: '../../anything' }), true);
    assert.equal(path('C:\\work\\*', { path: 'C:\\work\\a.txt' }), true);
    assert.equal(path('file:///work/*', { uri: 'file:///work/a.txt' }), true);
    assert.equal(path('https://example.com/docs/*', { url: 'https://example.com/docs/a?next=/../../b//c' }), true);
    assert.equal(path('/work/*', { other: '/etc/shadow' }), true);
  });

  rmSync(dir, { recursive: true, force: true });
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} policy fail-mode tests pass`);
  process.exit(failed.length ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
