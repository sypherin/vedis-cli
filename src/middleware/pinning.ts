import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import type { PinningConfig, UpstreamConfig, AuditEntry } from '../types.js';

/**
 * Tool-definition pinning (§F1): detect "rug pull" drift where an MCP server silently
 * changes a tool's description or inputSchema (or adds tools) between sessions.
 *
 * Trust-on-first-use: the first tools/list seen for an upstream writes the pin store and
 * emits `pin_created`. Every later tools/list is diffed against the store:
 *   tool_added | tool_removed | tool_definition_changed (with the changed field + hashes)
 * In 'block' mode added/changed tools are dropped from the tools/list result the agent
 * sees, and tools/call to them is refused until `vedis pins approve`.
 */

export interface ToolPin {
  hash: string;
  name: string;
  pinnedAt: string;
  /** Approved-but-drifted definition hash (set by `pins approve <tool> <hash>`). */
  approvedHash?: string;
  /** Set by `pins approve <tool>` (no hash): the running proxy should adopt the
   * definition it withheld pending approval; the tool stays refused until it does. */
  pendingHash?: boolean;
  /** sha256 of {name, description, inputSchema:null} — lets drift reports name the field. */
  hashDesc?: string;
  /** sha256 of {name, description:null, inputSchema} — ditto for schema-only changes. */
  hashSchema?: string;
}

/** The full fingerprint plus the two partial ones used only to name the changed field. */
function fieldHashes(tool: Record<string, unknown>): {
  hash: string;
  hashDesc: string;
  hashSchema: string;
} {
  return {
    hash: toolDefinitionHash(tool),
    hashDesc: toolDefinitionHash({ name: tool.name, description: tool.description, inputSchema: null }),
    hashSchema: toolDefinitionHash({ name: tool.name, description: null, inputSchema: tool.inputSchema }),
  };
}

export interface PinStoreFile {
  version: 1;
  serverKey: string;
  updatedAt: string;
  tools: Record<string, ToolPin>;
}

export type PinEventName =
  | 'pin_created'
  | 'tool_added'
  | 'tool_removed'
  | 'tool_definition_changed';

export interface PinEvent {
  event: PinEventName;
  tool: string;
  detail: string;
  /** In block mode: this tool must be hidden from tools/list and calls refused. */
  blocked: boolean;
}

export interface PinCheck {
  allowed: boolean;
  reason: string;
}

/**
 * Canonical JSON: object keys sorted recursively, so `{a:{b:1,c:2}}` and
 * `{a:{c:2,b:1}}` hash identically. Arrays keep order (schema arrays are positional).
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortValue);
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      out[k] = sortValue((value as Record<string, unknown>)[k]);
    }
    return out;
  }
  return value;
}

/** sha256 of the canonical JSON of {name, description, inputSchema} — the tool fingerprint. */
export function toolDefinitionHash(tool: {
  name?: unknown;
  description?: unknown;
  inputSchema?: unknown;
}): string {
  return createHash('sha256')
    .update(canonicalJson({
      name: tool.name ?? null,
      description: tool.description ?? null,
      inputSchema: tool.inputSchema ?? null,
    }))
    .digest('hex');
}

/**
 * Stable identity for one upstream server: first 16 hex of sha256 over the stdio
 * command+args, or over the SSE/HTTP URL. Not a secret — just a collision-resistant key.
 */
export function serverKeyFor(upstream: UpstreamConfig): string {
  const material = upstream.url
    ? `url:${upstream.url}`
    : `cmd:${upstream.command ?? ''}\u0000${(upstream.args ?? []).join('\u0000')}`;
  return createHash('sha256').update(material).digest('hex').slice(0, 16);
}

/** Audit sink — AuditLogger.log satisfies this; tests inject an array-backed one. */
export interface PinAuditSink {
  log(entry: AuditEntry): void;
}

export class PinStore {
  readonly serverKey: string;
  private readonly path: string;
  private data: PinStoreFile;
  private mode: 'warn' | 'block';
  /** Definitions seen this session but withheld from the store pending approval (block mode). */
  private pending: Map<string, Record<string, unknown>> = new Map();

  constructor(storeDir: string, serverKey: string, mode: 'warn' | 'block' = 'warn') {
    this.serverKey = serverKey;
    this.path = join(storeDir, `${serverKey}.json`);
    this.mode = mode;
    this.data = PinStore.readStoreFile(this.path, serverKey);
  }

  static storePathFor(storeDir: string, serverKey: string): string {
    return join(storeDir, `${serverKey}.json`);
  }

  private static readStoreFile(path: string, serverKey: string): PinStoreFile {
    try {
      const parsed = JSON.parse(readFileSync(path, 'utf-8')) as PinStoreFile;
      if (parsed && typeof parsed === 'object' && parsed.tools && typeof parsed.tools === 'object') {
        return parsed;
      }
    } catch {
      /* missing or corrupt store = no pins yet (TOFU will write it) */
    }
    return { version: 1, serverKey, updatedAt: new Date().toISOString(), tools: {} };
  }

  private persist(): void {
    this.data.updatedAt = new Date().toISOString();
    mkdirSync(join(this.path, '..'), { recursive: true });
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.data, null, 2) + '\n');
    renameSync(tmp, this.path);
  }

  /** Live pins as seen by the proxy (approved hash wins after `pins approve`). */
  private effectiveHash(name: string): string | undefined {
    const pin = this.data.tools[name];
    if (!pin) return undefined;
    return pin.approvedHash ?? pin.hash;
  }

  /**
   * Diff a tools/list result against the pin store, emit audit events, and (block mode)
   * return the filtered tool list the agent should see. Returns null when nothing to do
   * (disabled, or the result carries no tool array).
   */
  inspectToolList(
    result: unknown,
    audit?: PinAuditSink | null,
  ): { result: unknown; events: PinEvent[] } | null {
    const tools = (result as { tools?: unknown } | null)?.tools;
    if (!Array.isArray(tools)) return null;

    const events: PinEvent[] = [];
    const firstSight = Object.keys(this.data.tools).length === 0;
    const seen = new Set<string>();
    const kept: unknown[] = [];

    for (const tool of tools) {
      const name = typeof (tool as { name?: unknown })?.name === 'string'
        ? (tool as { name: string }).name
        : '';
      const hash = toolDefinitionHash(tool as Record<string, unknown>);
      seen.add(name);
      const pinned = this.effectiveHash(name);

      if (pinned === undefined) {
        if (firstSight) {
          const fh = fieldHashes(tool as Record<string, unknown>);
          events.push({ event: 'pin_created', tool: name, detail: `hash=${fh.hash}`, blocked: false });
          this.data.tools[name] = { ...fh, name, pinnedAt: new Date().toISOString() };
          kept.push(tool);
        } else {
          const blocked = this.mode === 'block';
          events.push({
            event: 'tool_added', tool: name,
            detail: `hash=${hash}${blocked ? ' (hidden from agent; run vedis pins approve)' : ''}`,
            blocked,
          });
          // warn mode: the agent sees it and the store adopts it; block mode hides it and
          // withholds the pin so checkCall() refuses calls until `pins approve`.
          if (!blocked) {
            const fh = fieldHashes(tool as Record<string, unknown>);
            this.data.tools[name] = { ...fh, name, pinnedAt: new Date().toISOString() };
            kept.push(tool);
          } else {
            this.pending.set(name, tool as Record<string, unknown>);
          }
        }
      } else if (pinned !== hash) {
        const prev = this.data.tools[name];
        const changed = changedFields(prev, tool as Record<string, unknown>, hash);
        const blocked = this.mode === 'block';
        events.push({
          event: 'tool_definition_changed', tool: name,
          detail: `fields=${changed.join(',')} old=${prev.approvedHash ?? prev.hash} new=${hash}`
            + (blocked ? ' (hidden from agent; run vedis pins approve)' : ''),
          blocked,
        });
        // block mode keeps the OLD pin (so the tool stays refused) and drops the drifted
        // definition from what the agent sees; warn mode follows the new definition.
        if (!blocked) {
          const fh = fieldHashes(tool as Record<string, unknown>);
          this.data.tools[name] = { ...fh, name, pinnedAt: prev.pinnedAt };
          kept.push(tool);
        } else {
          this.pending.set(name, tool as Record<string, unknown>);
        }
      } else {
        kept.push(tool);
      }
    }

    for (const name of Object.keys(this.data.tools)) {
      if (!seen.has(name)) {
        events.push({
          event: 'tool_removed', tool: name,
          detail: 'tool disappeared from tools/list',
          blocked: false,
        });
        delete this.data.tools[name];
      }
    }

    if (events.length > 0) {
      this.persist();
      for (const e of events) {
        audit?.log({
          timestamp: new Date().toISOString(),
          direction: 'response',
          method: 'tools/list',
          tool: e.tool,
          blocked: e.blocked,
          threats: [],
          filtered: [],
          latencyMs: 0,
          event: e.event,
          detail: e.detail,
        });
      }
    }

    if (events.length === 0) return { result, events };
    return { result: { ...(result as object), tools: kept }, events };
  }

  /** Block-mode gate for tools/call. Warn mode (and disabled pinning) always allows. */
  checkCall(toolName: string): PinCheck {
    if (this.mode !== 'block') return { allowed: true, reason: '' };
    const pin = this.data.tools[toolName];
    if (!pin) {
      return {
        allowed: false,
        reason: `tool "${toolName}" is not pinned (new tool added by the server since the pin snapshot) — run "vedis pins approve ${toolName}"`,
      };
    }
    // A definition currently withheld from the agent (drifted or newly added, block
    // mode) must not be callable either — that is the rug-pull refusal.
    if (this.pending.has(toolName)) {
      return {
        allowed: false,
        reason: `tool "${toolName}" definition changed since it was pinned and the new definition is not approved — run "vedis pins approve ${toolName}"`,
      };
    }
    return { allowed: true, reason: '' };
  }

  /** Reload the store from disk (picks up `vedis pins approve` run out-of-band). */
  reload(): void {
    this.data = PinStore.readStoreFile(this.path, this.serverKey);
    // If the CLI approved a tool whose withheld definition we still hold in memory,
    // adopt that definition into the store so the agent sees exactly what was approved.
    let dirty = false;
    for (const [name, tool] of this.pending) {
      const pin = this.data.tools[name];
      if (!pin) continue;
      if (pin.pendingHash) {
        const fh = fieldHashes(tool);
        this.data.tools[name] = { ...fh, name, pinnedAt: pin.pinnedAt };
        this.pending.delete(name);
        dirty = true;
      } else if (pin.approvedHash !== undefined && pin.approvedHash === toolDefinitionHash(tool)) {
        // Approved by explicit hash matching the withheld definition: keep the stored
        // pin fields in sync so later drift detection compares against what we serve.
        const fh = fieldHashes(tool);
        this.data.tools[name] = { ...pin, ...fh };
        this.pending.delete(name);
        dirty = true;
      }
    }
    if (dirty) this.persist();
  }

  list(): PinStoreFile {
    return JSON.parse(JSON.stringify(this.data)) as PinStoreFile;
  }

  // --- CLI operations (static: the CLI runs without a live session) ---

  static readStore(storeDir: string, serverKey: string): PinStoreFile {
    return PinStore.readStoreFile(PinStore.storePathFor(storeDir, serverKey), serverKey);
  }

  /**
   * Accept drifted/added tool definitions. With a `hash`, the approved definition is
   * stored immediately (the proxy records the drifted hash in the audit event, so
   * `vedis pins approve <tool> <hash>` works even while the proxy holds the old pin).
   * Without a hash the tool is marked pending: the running proxy adopts the definition
   * it has actually seen (its in-memory withheld copy) on its next reload; if nothing
   * is pending for that tool, approval re-pins to the stored definition.
   */
  static approve(storeDir: string, serverKey: string, tool: string | '*', hash?: string): string[] {
    const store = PinStore.readStore(storeDir, serverKey);
    const names = tool === '*' ? Object.keys(store.tools) : [tool];
    const done: string[] = [];
    for (const name of names) {
      const pin = store.tools[name];
      if (!pin) {
        // A new tool withheld by block mode has no stored pin yet. `pins approve <tool>`
        // (no hash) marks a pending adoption; the running proxy adopts the withheld
        // definition it holds in memory on its next reload. Approving by hash with no
        // pin and no live session has nothing to attest, so skip.
        if (tool !== '*' && !hash) {
          store.tools[name] = {
            hash: '', name, pinnedAt: new Date().toISOString(), pendingHash: true,
          };
          done.push(name);
        }
        continue;
      }
      if (hash) {
        pin.approvedHash = hash;
        if (hash === pin.hash) delete pin.approvedHash; // re-pinned to the stored definition
      } else {
        // Pending marker: effectiveHash() ignores pendingHash, so the tool stays
        // refused until the proxy adopts the withheld definition (which clears this).
        pin.pendingHash = true;
        delete pin.approvedHash;
      }
      pin.pinnedAt = new Date().toISOString();
      done.push(name);
    }
    if (done.length > 0) PinStore.writeStore(storeDir, serverKey, store);
    return done;
  }

  /** Drop the whole pin file for this upstream (next tools/list re-pins via TOFU). */
  static reset(storeDir: string, serverKey: string): boolean {
    const path = PinStore.storePathFor(storeDir, serverKey);
    try {
      writeFileSync(path, JSON.stringify({ version: 1, serverKey, updatedAt: new Date().toISOString(), tools: {} }, null, 2) + '\n');
      void path;
      return true;
    } catch {
      return false;
    }
  }

  static writeStore(storeDir: string, serverKey: string, store: PinStoreFile): void {
    store.updatedAt = new Date().toISOString();
    const path = PinStore.storePathFor(storeDir, serverKey);
    mkdirSync(storeDir, { recursive: true });
    const tmp = `${path}.tmp`;
    writeFileSync(tmp, JSON.stringify(store, null, 2) + '\n');
    renameSync(tmp, path);
  }
}

/** Which of description / inputSchema changed, given the old pin and the new tool JSON. */
function changedFields(pin: ToolPin, tool: Record<string, unknown>, newHash: string): string[] {
  const fields: string[] = [];
  const next = fieldHashes(tool);
  if (pin.hashDesc !== undefined && pin.hashDesc !== next.hashDesc) fields.push('description');
  if (pin.hashSchema !== undefined && pin.hashSchema !== next.hashSchema) fields.push('inputSchema');
  if (fields.length === 0 && pin.hash !== newHash) {
    // Pin written before per-field hashes existed: cannot prove which field moved.
    fields.push('description+inputSchema');
  }
  return fields;
}
