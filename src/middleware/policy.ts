import { posix } from 'node:path';
import { oneLine } from '../proxy/message.js';
import type { PolicyConfig, PolicyDecision } from '../types.js';

export class PolicyEngine {
  private allowed: Set<string> | null;
  private denied: Set<string>;
  private constraints: Map<string, Record<string, unknown>[]>;
  private failMode: 'open' | 'closed';

  constructor(config?: PolicyConfig) {
    const tools = config?.tools;

    // null = allow all (no allowlist configured)
    this.allowed = tools?.allowed ? new Set(tools.allowed) : null;
    this.denied = new Set(tools?.denied ?? []);
    this.constraints = new Map();
    this.failMode = config?.failMode === 'closed' ? 'closed' : 'open';

    for (const c of tools?.constrained ?? []) {
      this.constraints.set(c.name, c.rules);
    }
  }

  /**
   * §7(b). A rule the engine cannot evaluate is a security decision that never happened, so it
   * has to resolve to allow or deny deliberately instead of escaping as an exception — which is
   * what it used to do, taking the tool call with it. Concrete throw sources: a malformed glob
   * in a deny/allow pattern or `path_must_match` (SyntaxError from `new RegExp`), a circular
   * `args` (`JSON.stringify` in `max_length`), a non-object `deny_values` (`Object.entries`).
   *
   * 'open' preserves the historical behaviour; 'closed' denies, for deny-by-default installs.
   */
  check(toolName: string, args?: Record<string, unknown>): PolicyDecision {
    try {
      return this.evaluate(toolName, args);
    } catch (e) {
      const detail = String((e as Error)?.message ?? e);
      if (this.failMode === 'closed') {
        return {
          allowed: false,
          reason: `Policy engine could not evaluate "${toolName}" (${detail}); failing closed`,
        };
      }
      console.error(`[vedis] policy: could not evaluate "${oneLine(toolName)}" (${oneLine(detail, 300)}); failing open`);
      return { allowed: true, reason: `Policy engine error, failing open: ${detail}` };
    }
  }

  private evaluate(toolName: string, args?: Record<string, unknown>): PolicyDecision {
    // Deny list takes priority
    if (this.denied.has(toolName)) {
      return { allowed: false, reason: `Tool "${toolName}" is explicitly denied` };
    }

    // Glob-style deny patterns
    for (const pattern of this.denied) {
      if (pattern.includes('*') && globMatch(pattern, toolName)) {
        return { allowed: false, reason: `Tool "${toolName}" matches deny pattern "${pattern}"` };
      }
    }

    // Allow list check (if configured)
    if (this.allowed !== null) {
      let isAllowed = this.allowed.has(toolName);
      if (!isAllowed) {
        for (const pattern of this.allowed) {
          if (pattern.includes('*') && globMatch(pattern, toolName)) {
            isAllowed = true;
            break;
          }
        }
      }
      if (!isAllowed) {
        return { allowed: false, reason: `Tool "${toolName}" is not in the allow list` };
      }
    }

    // Constraint check
    const rules = this.constraints.get(toolName);
    if (rules && args) {
      for (const rule of rules) {
        const result = checkConstraint(toolName, args, rule);
        if (!result.allowed) return result;
      }
    }

    return { allowed: true, reason: 'OK' };
  }
}

function globMatch(pattern: string, value: string): boolean {
  const regex = new RegExp(
    '^' + pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$'
  );
  return regex.test(value);
}

/**
 * The place a path or address leads to: `..`, `.`, doubled and back slashes worked out, also when they are
 * written as %2e, %2f and %5c (or that once more encoded). The query of a web address is left as it is.
 */
function placeOf(path: string): string {
  const scheme = /^[a-z][a-z0-9+.-]+:(?:\/\/[^/\\?#]*)?/i.exec(path)?.[0] ?? '';
  const place = path.slice(scheme.length);
  const cut = scheme && !/^file:/i.test(scheme) ? place.search(/[?#]/) : -1;
  const main = (cut < 0 ? place : place.slice(0, cut))
    .replace(/%(?:25)*(2e|2f|5c)/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\/g, '/');
  return scheme + (main && posix.normalize(main)) + (cut < 0 ? '' : place.slice(cut));
}

function checkConstraint(
  toolName: string,
  args: Record<string, unknown>,
  rule: Record<string, unknown>
): PolicyDecision {
  // path_must_match: glob pattern for file path arguments
  if (rule['path_must_match'] && typeof rule['path_must_match'] === 'string') {
    const pathArgs = ['path', 'file_path', 'filePath', 'uri', 'url', 'filename'];
    for (const key of pathArgs) {
      const val = args[key];
      const rulePath = rule['path_must_match'];
      if (typeof val === 'string' && !(globMatch(rulePath, val) && globMatch(placeOf(rulePath), placeOf(val)))) {
        return {
          allowed: false,
          reason: `Tool "${toolName}" path "${val}" doesn't match constraint "${rule['path_must_match']}"`,
        };
      }
    }
  }

  // max_length: maximum argument string length
  if (rule['max_length'] && typeof rule['max_length'] === 'number') {
    const totalLen = JSON.stringify(args).length;
    if (totalLen > (rule['max_length'] as number)) {
      return {
        allowed: false,
        reason: `Tool "${toolName}" arguments exceed max_length ${rule['max_length']}`,
      };
    }
  }

  // deny_values: specific argument values to block
  if (rule['deny_values'] && typeof rule['deny_values'] === 'object') {
    const deniedVals = rule['deny_values'] as Record<string, string[]>;
    for (const [key, blocked] of Object.entries(deniedVals)) {
      const val = args[key];
      if (typeof val === 'string' && blocked.includes(val)) {
        return {
          allowed: false,
          reason: `Tool "${toolName}" argument "${key}" has denied value "${val}"`,
        };
      }
    }
  }

  return { allowed: true, reason: 'OK' };
}
