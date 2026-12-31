// Vedis hybrid — Brain client (2026-07-14).
//
// The thin client's link to the Strix vedis-engine. After the fast LOCAL rules
// (scanner / policy / filter) run inline, the proxy POSTs each intercepted MCP
// tool call / response here for the DEEP LLM red-team check and enforces the
// returned verdict.
//
// Fail-safe by design: on disabled / timeout / network error / bad response,
// analyze() returns null so the caller falls back to the local rules — a
// sleeping or unreachable Strix brain never hard-breaks the client's agent.
// The heavy analysis + the models stay on Zach's box; only a verdict comes back.

export interface BrainConfig {
  enabled?: boolean;
  url?: string; // e.g. https://vedis-engine.altronis.sg
  token?: string; // per-client bearer token
  timeoutMs?: number; // default 6000
  listTimeoutMs?: number; // how long a list of tools, prompts or resources waits for it, default 15000
  /**
   * Which traffic gets the deep brain check (latency vs coverage):
   *  - 'all'      every tool call + response
   *  - 'flagged'  only what the local rules already flagged
   *  - 'external' tool responses carrying untrusted content (default)
   */
  mode?: 'all' | 'flagged' | 'external';
}

export interface BrainThreat {
  type: string;
  severity: string;
  detail: string;
}

export interface BrainVerdict {
  verdict: 'allow' | 'block' | 'redact';
  threats: BrainThreat[];
  redactions: string[];
  reasoning: string;
  latencyMs?: number;
  model?: string;
  unread_chars?: number; // a very long item: this many characters in the middle were not read
}

export interface BrainItem {
  direction: 'request' | 'response';
  payload: unknown;
  context?: Record<string, unknown>;
}

export class BrainClient {
  private wanted: boolean;
  private enabled: boolean;
  private url: string;
  private token: string;
  private timeoutMs: number;
  private _mode: 'all' | 'flagged' | 'external';

  constructor(config: BrainConfig = {}) {
    this.wanted = Boolean(config.enabled);
    this.enabled = Boolean(config.enabled && config.url && config.token);
    this.url = (config.url ?? '').replace(/\/$/, '');
    this.token = config.token ?? '';
    this.timeoutMs = config.timeoutMs ?? 6000;
    this._mode = config.mode ?? 'external';
  }

  /** Switched on in the config, even if it cannot work for lack of an address or token. */
  get isWanted(): boolean {
    return this.wanted;
  }

  get isEnabled(): boolean {
    return this.enabled;
  }

  get mode(): 'all' | 'flagged' | 'external' {
    return this._mode;
  }

  /**
   * Deep-analyze one intercepted item on the Strix brain. Returns the verdict,
   * or null on ANY failure (disabled, timeout, network, non-2xx, unparseable)
   * so the caller falls back to the local rules. Never throws.
   */
  async analyze(item: BrainItem, note: (why: string, unreadable?: boolean) => void = () => {}, atLeastMs = 0): Promise<BrainVerdict | null> {
    if (!this.enabled) {
      if (this.wanted) note('is on but has no address or token');
      return null;
    }
    const ac = new AbortController();
    const limit = Math.max(this.timeoutMs, atLeastMs);
    const timer = setTimeout(() => ac.abort(), limit);
    let reached = false;
    try {
      const res = await fetch(`${this.url}/analyze`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.token}`,
        },
        body: JSON.stringify({ ...item, payload: item.payload ?? null }), // the service refuses an item without one
        signal: ac.signal,
      });
      if (!res.ok) { // 401 / 502 / etc → fall back to local rules
        note(`answered with error ${res.status}`);
        return null;
      }
      const v = JSON.parse(await res.text().then((t) => (reached = true, t))) as BrainVerdict;
      // The engine says "allow" when it could not read its model's answer. That is no verdict.
      if (v?.verdict === 'allow' && /^unparseable\b/.test(v.reasoning ?? '')) {
        note('gave no readable verdict', true);
        return null;
      }
      if (v && (v.verdict === 'allow' || v.verdict === 'block' || v.verdict === 'redact')) {
        v.threats = v.threats ?? [];
        v.redactions = v.redactions ?? [];
        if (v.verdict !== 'block' && v.unread_chars) note(`left ${v.unread_chars} characters unread`);
        return v;
      }
      note('gave no readable verdict', true);
      return null;
    } catch { // timeout / network error → fall back to local rules
      note(ac.signal.aborted ? `gave no answer in ${limit} ms`
        : reached ? 'gave no readable verdict' : 'could not be reached');
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
}
