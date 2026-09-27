import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, renameSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import type { PinningConfig, UpstreamConfig, AuditEntry } from '../types.js';

/**
 * Tool-definition pinning (§F1): detect "rug pull" drift where an MCP server silently
 * changes a tool's description or inputSchema (or adds tools) between sessions.
 *
 * Trust-on-first-use: the first tools/list seen for an upstream writes the pin store and
 * emits `pin_created` — but only while the store is UNINITIALISED (its file has never
 * existed). A store that exists with zero tools (the server answered tools/list with [])
 * stays initialised, so a server cannot empty the store and re-TOFU a poisoned definition.
 * Every later tools/list is diffed against the store:
 *   tool_added | tool_removed | tool_readded | tool_duplicate_name | tool_definition_changed
 * In 'block' mode added/changed tools are dropped from the tools/list result the agent
 * sees, and tools/call to them is refused until `vedis pins approve`. Block mode also
 * refuses a tool this proxy session has not seen in a tools/list yet (call-before-list),
 * and fails closed while the store file is corrupt (every call refused, empty tool list)
 * until `vedis pins reset`.
 */

export interface ToolPin {
  hash: string;
  name: string;
  pinnedAt: string;
  /** Approved-but-drifted definition hash (set by `pins approve <tool> [hash]`). */
  approvedHash?: string;
  /** Definition this proxy withheld in block mode, pending approval: its hash plus
   * the fields that differ from the stored pin. `pins approve <tool>` copies this
   * exact hash into approvedHash, so approval is bound to the withheld definition —
   * a server that drifts again afterwards stays withheld. */
  withheldHash?: string;
  /** Field names (description/inputSchema) in which withheldHash differs from the pin. */
  withheldFields?: string[];
  /** sha256 of {name, description, inputSchema:null} — lets drift reports name the field. */
  hashDesc?: string;
  /** sha256 of {name, description:null, inputSchema} — ditto for schema-only changes. */
  hashSchema?: string;
  /** Set when the server stopped listing the tool. The pin (and its drift history) is
   * kept; the same definition returning clears this and emits tool_readded. */
  removedAt?: string;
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
  /** Stamped once, at the first TOFU. Its presence means the store is INITIALISED, so a
   * later empty tools/list cannot re-arm TOFU. Absent on stores written before this
   * field existed (treated as initialised; backfilled on next persist). */
  createdAt?: string;
  updatedAt: string;
  tools: Record<string, ToolPin>;
}

export type PinEventName =
  | 'pin_created'
  | 'tool_added'
  | 'tool_removed'
  | 'tool_readded'
  | 'tool_duplicate_name'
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

/** Outcome of reading the store file at construction/reload time. */
type StoreLoadState = 'missing' | 'valid' | 'corrupt';

export class PinStore {
  readonly serverKey: string;
  private readonly path: string;
  private data!: PinStoreFile;
  private mode: 'warn' | 'block';
  /** Definitions seen this session but withheld from the store pending approval (block mode). */
  private pending: Map<string, Record<string, unknown>> = new Map();
  /** 'corrupt' while the store file exists but cannot be parsed (block mode fails closed). */
  private storeState: StoreLoadState = 'missing';
  /** True once pin_store_corrupt has been audited for the current corrupt stretch. */
  private corruptReported = false;
  /** Set when a corrupt store was quarantined at load time (warn mode): the audit
   * event is raised once at the first call that has a sink, not in the constructor. */
  private quarantinedCorrupt = false;
  /** name -> hash of every tool this proxy session has seen in a tools/list response.
   * Never cleared by reload(); the block-mode call gate requires a matching entry. */
  private seenThisSession = new Map<string, string>();

  constructor(storeDir: string, serverKey: string, mode: 'warn' | 'block' = 'warn') {
    this.serverKey = serverKey;
    this.path = join(storeDir, `${serverKey}.json`);
    this.mode = mode;
    this.load();
    if (this.storeState === 'corrupt') {
      const what = mode === 'block'
        ? 'fail-closed: every tool call is refused and tools/list is emptied until "vedis pins reset"'
        : 'the corrupt copy was kept aside and the next tools/list re-pins (TOFU)';
      process.stderr.write(`[vedis] pin store ${this.basename()} is corrupt — ${what}\n`);
    }
  }

  private basename(): string {
    return this.path.slice(this.path.lastIndexOf('/') + 1);
  }

  static storePathFor(storeDir: string, serverKey: string): string {
    return join(storeDir, `${serverKey}.json`);
  }

  private static parseStoreFile(path: string, serverKey: string): { state: StoreLoadState; data: PinStoreFile } {
    const empty = (): PinStoreFile => ({ version: 1, serverKey, updatedAt: new Date().toISOString(), tools: {} });
    let raw: string;
    try {
      raw = readFileSync(path, 'utf-8');
    } catch {
      return { state: 'missing', data: empty() };
    }
    try {
      const parsed = JSON.parse(raw) as PinStoreFile;
      if (parsed && typeof parsed === 'object' && parsed.tools && typeof parsed.tools === 'object') {
        // A store with tools but no createdAt predates the initialised marker: it IS
        // initialised (no re-TOFU), backfill the marker from its own history.
        if (!parsed.createdAt) parsed.createdAt = typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString();
        return { state: 'valid', data: parsed };
      }
    } catch {
      /* fall through: file exists but is not a parseable store */
    }
    return { state: 'corrupt', data: empty() };
  }

  /**
   * (Re)read the store file. A corrupt file is never silently trusted again: in warn
   * mode it is quarantined to `<name>.corrupt-<timestamp>` and the store re-TOFUs; in
   * block mode the corrupt state stands until `vedis pins reset` (fail closed, and the
   * corrupt file is never overwritten by persist()).
   */
  private load(): void {
    const { state, data } = PinStore.parseStoreFile(this.path, this.serverKey);
    this.storeState = state;
    if (state !== 'corrupt') this.corruptReported = false;
    if (state === 'corrupt' && this.mode === 'warn') {
      try {
        renameSync(this.path, `${this.path}.corrupt-${Date.now()}`);
        this.storeState = 'missing';
        this.quarantinedCorrupt = true;
      } catch {
        /* quarantine failed (permissions): stay corrupt and behave like block mode */
      }
    }
    this.data = data;
  }

  private persist(): void {
    if (this.storeState === 'corrupt') return; // never clobber the corrupt evidence
    this.mergeDiskApprovalsIntoMemory();
    this.data.updatedAt = new Date().toISOString();
    mkdirSync(join(this.path, '..'), { recursive: true });
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.data, null, 2) + '\n');
    renameSync(tmp, this.path);
  }

  /** `vedis pins approve` writes the store from another process between our reads.
   * Before overwriting the file, pull any approval it made into memory — for every
   * tool, including one we are withholding a newer definition for (the withheld copy
   * must keep the approvedHash so drift stays measured against the approved pin).
   * Never rolls memory back: only adds/approves what disk knows and memory lacks. */
  private mergeDiskApprovalsIntoMemory(): void {
    const { state, data } = PinStore.parseStoreFile(this.path, this.serverKey);
    if (state !== 'valid') return;
    for (const [name, diskPin] of Object.entries(data.tools)) {
      if (diskPin.approvedHash === undefined) continue;
      const mem = this.data.tools[name];
      if (mem === undefined) {
        this.data.tools[name] = diskPin;
        continue;
      }
      if (mem.approvedHash !== diskPin.approvedHash) {
        mem.approvedHash = diskPin.approvedHash;
        mem.pinnedAt = diskPin.pinnedAt;
      }
    }
    if (this.data.createdAt === undefined && data.createdAt !== undefined) this.data.createdAt = data.createdAt;
  }

  /** Live pins as seen by the proxy (approved hash wins after `pins approve`). */
  private effectiveHash(name: string): string | undefined {
    const pin = this.data.tools[name];
    if (!pin) return undefined;
    return pin.approvedHash ?? pin.hash;
  }

  /** Remember a definition this proxy withheld from the agent (block mode) by
   * persisting its hash and changed fields into the store entry. `pins approve`
   * binds the approval to exactly this hash, so a definition that drifts again
   * between the withhold and the approval is not silently adopted. */
  private withhold(name: string, tool: Record<string, unknown>, now: string): void {
    const def = tool as Record<string, unknown>;
    const hash = toolDefinitionHash(def);
    this.pending.set(name, def);
    const prev = this.data.tools[name];
    const fields = prev ? changedFields(prev, def, hash) : [];
    const entry: ToolPin = {
      hash: prev?.hash ?? '',
      name,
      pinnedAt: prev?.pinnedAt ?? now,
      withheldHash: hash,
      withheldFields: fields,
    };
    // Keep the approved pin intact while withheld: effectiveHash() and changedFields()
    // must keep measuring drift against the approved definition, not the withheld one.
    if (prev?.approvedHash !== undefined) entry.approvedHash = prev.approvedHash;
    if (prev?.hashDesc !== undefined) entry.hashDesc = prev.hashDesc;
    if (prev?.hashSchema !== undefined) entry.hashSchema = prev.hashSchema;
    if (prev?.removedAt !== undefined) entry.removedAt = prev.removedAt;
    this.data.tools[name] = entry;
  }

  /** One audit entry for the corrupt store (basename only — no home dir in the record).
   * Also raises the once-per-session event for a store quarantined at load (warn mode). */
  private logCorrupt(audit?: PinAuditSink | null): void {
    if (!audit) return;
    if (this.storeState === 'corrupt') {
      if (this.corruptReported) return;
      this.corruptReported = true;
    } else {
      if (!this.quarantinedCorrupt) return;
      this.quarantinedCorrupt = false;
    }
    audit.log({
      timestamp: new Date().toISOString(),
      direction: 'response',
      method: 'tools/list',
      tool: '',
      blocked: this.mode === 'block',
      threats: [],
      filtered: [],
      latencyMs: 0,
      event: 'pin_store_corrupt',
      detail: `pin store ${this.basename()} exists but cannot be parsed — `
        + (this.mode === 'block'
          ? 'failing closed: calls refused and tools/list emptied until "vedis pins reset"'
          : 'quarantined and re-pinning (TOFU)'),
    });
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

    if (this.storeState === 'corrupt') {
      this.logCorrupt(audit);
      if (this.mode === 'block') {
        return { result: { ...(result as object), tools: [] }, events: [] };
      }
    } else {
      this.logCorrupt(audit); // once-per-session event for a store quarantined at load
      // Pull in any `vedis pins approve` that ran out-of-band since our last read, so
      // drift below is measured against the approved hash, not the pre-approval pin.
      this.mergeDiskApprovalsIntoMemory();
    }

    const events: PinEvent[] = [];
    // TOFU only while the store is UNINITIALISED (its file has never existed). A store
    // that exists with zero tools stays initialised, so a server that answers one
    // tools/list with [] cannot empty the store and re-TOFU a poisoned definition.
    const firstSight = this.data.createdAt === undefined;
    const now = new Date().toISOString();

    // Duplicate-name pre-pass: a server listing the same name twice is ambiguous —
    // which definition is the pin? Warn passes all copies; block hides every copy and
    // pins nothing until the server fixes its list.
    const nameCount = new Map<string, number>();
    for (const tool of tools) {
      const n = typeof (tool as { name?: unknown })?.name === 'string'
        ? (tool as { name: string }).name
        : '';
      nameCount.set(n, (nameCount.get(n) ?? 0) + 1);
    }
    const dupNames = new Set<string>();
    for (const [n, c] of nameCount) {
      if (c > 1) {
        dupNames.add(n);
        const hashes = new Set(tools
          .filter((t) => (t as { name?: unknown })?.name === n)
          .map((t) => toolDefinitionHash(t as Record<string, unknown>)));
        events.push({
          event: 'tool_duplicate_name', tool: n,
          detail: `${c} copies of "${n}" in one tools/list (${hashes.size > 1 ? 'definitions differ' : 'identical definitions'})`
            + (this.mode === 'block' ? ' — all copies hidden from agent' : ''),
          blocked: this.mode === 'block',
        });
      }
    }

    const seen = new Set<string>();
    const kept: unknown[] = [];
    let withheldDirty = false; // withhold() wrote into the store entry

    for (const tool of tools) {
      const name = typeof (tool as { name?: unknown })?.name === 'string'
        ? (tool as { name: string }).name
        : '';
      const hash = toolDefinitionHash(tool as Record<string, unknown>);
      seen.add(name);
      this.seenThisSession.set(name, hash);
      if (dupNames.has(name)) {
        // Handled by the pre-pass; never pinned. Warn mode still shows every copy.
        if (this.mode !== 'block') kept.push(tool);
        continue;
      }
      const pinned = this.effectiveHash(name);

      if (pinned === undefined) {
        if (firstSight) {
          const fh = fieldHashes(tool as Record<string, unknown>);
          events.push({ event: 'pin_created', tool: name, detail: `hash=${fh.hash}`, blocked: false });
          this.data.tools[name] = { ...fh, name, pinnedAt: now };
          kept.push(tool);
        } else {
          const prev = this.data.tools[name];
          if (prev) {
            // A previously-removed pin: the same definition returning is a re-add, not
            // a new tool; a different one is drift against the old pin.
            if (prev.hash === hash) {
              delete prev.removedAt;
              events.push({
                event: 'tool_readded', tool: name, detail: `hash=${hash}`, blocked: false,
              });
              kept.push(tool);
              continue;
            }
            const changed = changedFields(prev, tool as Record<string, unknown>, hash);
            const blocked = this.mode === 'block';
            events.push({
              event: 'tool_definition_changed', tool: name,
              detail: `fields=${changed.join(',')} old=${prev.hash} new=${hash} (tool had been removed)`
                + (blocked ? ' (hidden from agent; run vedis pins approve)' : ''),
              blocked,
            });
            if (!blocked) {
              const fh = fieldHashes(tool as Record<string, unknown>);
              this.data.tools[name] = { ...fh, name, pinnedAt: prev.pinnedAt };
              kept.push(tool);
            } else {
              this.withhold(name, tool as Record<string, unknown>, now);
              withheldDirty = true;
            }
            continue;
          }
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
            this.data.tools[name] = { ...fh, name, pinnedAt: now };
            kept.push(tool);
          } else {
            this.withhold(name, tool as Record<string, unknown>, now);
            withheldDirty = true;
          }
        }
      } else if (pinned !== hash) {
        const prev = this.data.tools[name]!;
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
          this.withhold(name, tool as Record<string, unknown>, now);
          withheldDirty = true;
        }
      } else {
        const prev = this.data.tools[name]!;
        if (prev.removedAt !== undefined) {
          delete prev.removedAt;
          events.push({ event: 'tool_readded', tool: name, detail: `hash=${hash}`, blocked: false });
        }
        kept.push(tool);
      }
    }

    for (const name of Object.keys(this.data.tools)) {
      if (!seen.has(name) && this.data.tools[name]!.removedAt === undefined) {
        events.push({
          event: 'tool_removed', tool: name,
          detail: 'tool disappeared from tools/list (pin kept for drift history)',
          blocked: false,
        });
        // The pin is KEPT (with removedAt) so the drift history survives: if the same
        // name returns with a different definition it is drift, not a fresh TOFU.
        this.data.tools[name]!.removedAt = now;
      }
    }

    if (firstSight && Object.keys(this.data.tools).length > 0) this.data.createdAt = now;

    if (events.length > 0 || withheldDirty) {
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
  checkCall(toolName: string, audit?: PinAuditSink | null): PinCheck {
    if (this.mode !== 'block') {
      if (audit && this.data.createdAt !== undefined && !this.seenThisSession.has(toolName)) {
        audit.log({
          timestamp: new Date().toISOString(),
          direction: 'request',
          method: 'tools/call',
          tool: toolName,
          blocked: false,
          threats: [],
          filtered: [],
          latencyMs: 0,
          event: 'call_before_list',
          detail: `tool "${toolName}" was called before this proxy session saw it in a tools/list response`,
        });
      }
      return { allowed: true, reason: '' };
    }
    if (this.storeState === 'corrupt') {
      return {
        allowed: false,
        reason: 'pin store is corrupt and vedis is fail-closed (block mode) — run "vedis pins reset" to re-pin from scratch',
      };
    }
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
    if (pin.removedAt !== undefined) {
      return {
        allowed: false,
        reason: `tool "${toolName}" is no longer listed by the server — run "vedis pins approve ${toolName}" to accept its return`,
      };
    }
    // Drift is only remembered in memory (pending) between sessions: a call arriving
    // before this session has listed the tool with its approved hash could slip past a
    // drifted definition, so require a fresh tools/list first.
    if (this.seenThisSession.get(toolName) !== this.effectiveHash(toolName)) {
      return {
        allowed: false,
        reason: `tool "${toolName}" has not been listed with its approved definition in this proxy session — run tools/list first (vedis block mode refuses call-before-list)`,
      };
    }
    return { allowed: true, reason: '' };
  }

  /** Reload the store from disk (picks up `vedis pins approve` run out-of-band). */
  reload(audit?: PinAuditSink | null): void {
    this.load();
    if (this.storeState === 'corrupt') {
      this.logCorrupt(audit);
      return;
    }
    this.logCorrupt(audit); // once-per-session event for a store quarantined at load
    // If the CLI approved a tool whose withheld definition we still hold in memory,
    // adopt that definition into the store — but ONLY while the approval is bound to
    // exactly the definition we withhold: approvedHash must equal the hash of the
    // withheld copy AND the hash the proxy last persisted for it (withheldHash).
    // A server that drifted again between the withhold and the approval leaves the
    // two hashes differing, so the newer definition stays withheld and refused.
    let dirty = false;
    for (const [name, tool] of this.pending) {
      const pin = this.data.tools[name];
      if (!pin || pin.approvedHash === undefined || pin.withheldHash === undefined) continue;
      const live = toolDefinitionHash(tool);
      const fh = fieldHashes(tool);
      if (live === pin.withheldHash) {
        // Adopt only when the approval is bound to exactly the withheld definition;
        // a diverged approval (or none) leaves the pending copy withheld and refused.
        if (pin.approvedHash !== pin.withheldHash) continue;
        this.data.tools[name] = {
          ...fh, name, pinnedAt: pin.pinnedAt, approvedHash: pin.approvedHash,
        };
        this.pending.delete(name);
        dirty = true;
        continue;
      }
      // The definition drifted again after the withhold: refresh the withheld copy and
      // its hash so `pins approve` always attests to what the proxy is holding now.
      this.data.tools[name] = {
        ...pin, ...fh,
        withheldHash: live,
        withheldFields: changedFields(pin, tool, live),
      };
      dirty = true;
    }
    if (dirty) this.persist();
  }

  list(): PinStoreFile {
    return JSON.parse(JSON.stringify(this.data)) as PinStoreFile;
  }

  // --- CLI operations (static: the CLI runs without a live session) ---

  static readStore(storeDir: string, serverKey: string): PinStoreFile {
    return PinStore.parseStoreFile(PinStore.storePathFor(storeDir, serverKey), serverKey).data;
  }

  /**
   * Accept drifted/added tool definitions. Approval is hash-bound: with a `hash` the
   * operator attests that exact definition (the audit event prints it); without one,
   * the proxy's persisted `withheldHash` is copied into `approvedHash` and returned so
   * the CLI can print it. A tool with nothing withheld on disk is refused — there is no
   * definition to attest. The proxy then adopts on reload only while the live
   * definition still hashes to `approvedHash`, so a server that drifts again between
   * the withhold and the approval stays withheld.
   *
   * Returns `{name, hash}` per approval; throws if `tool` has nothing withheld.
   */
  static approve(storeDir: string, serverKey: string, tool: string | '*', hash?: string): { name: string; hash: string }[] {
    const store = PinStore.readStore(storeDir, serverKey);
    const names = tool === '*'
      ? Object.keys(store.tools).filter((n) => store.tools[n]!.removedAt === undefined)
      : [tool];
    const done: { name: string; hash: string }[] = [];
    for (const name of names) {
      const pin = store.tools[name];
      const target = hash ?? pin?.withheldHash;
      if (target === undefined) continue; // nothing withheld, nothing to attest
      if (pin) {
        // The approval is bound to the withheld hash as persisted. If the proxy has
        // since withheld a NEWER definition, the hashes diverge and reload() refuses
        // to adopt until that newer hash is approved too.
        pin.approvedHash = target;
        pin.pinnedAt = new Date().toISOString();
      } else {
        // A new tool withheld by block mode whose proxy has not persisted its entry
        // yet (or a store edited by hand): attest by hash with no stored pin fields.
        store.tools[name] = {
          hash: '', name, pinnedAt: new Date().toISOString(), approvedHash: target,
        };
      }
      done.push({ name, hash: target });
    }
    if (done.length > 0) PinStore.writeStore(storeDir, serverKey, store);
    if (tool !== '*' && done.length === 0) {
      throw new Error(
        `nothing withheld for "${tool}" — run tools/list through the proxy so it withholds the new definition, `
        + 'or approve the exact hash from the audit event: vedis pins approve ' + tool + ' <hash>',
      );
    }
    return done;
  }

  /**
   * Drop the whole pin file for this upstream. The store is left explicitly
   * UNINITIALISED (no file), so the next tools/list re-pins via TOFU — a store that
   * exists with zero tools must never TOFU, so reset deletes rather than empties.
   */
  static reset(storeDir: string, serverKey: string): boolean {
    const path = PinStore.storePathFor(storeDir, serverKey);
    try {
      unlinkSync(path);
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return true;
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
