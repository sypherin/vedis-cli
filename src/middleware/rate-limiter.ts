import type { RateLimitConfig } from '../types.js';

export class RateLimiter {
  private maxPerMinute: number;
  private timestamps: number[] = [];

  constructor(config?: RateLimitConfig) {
    this.maxPerMinute = config?.requestsPerMinute ?? 120;
  }

  /** Room for `count` more messages? If so they count; if not, none of them does. */
  allow(count = 1): boolean {
    if (this.maxPerMinute <= 0) return true;

    const now = Date.now();
    const windowStart = now - 60_000;

    // Prune old entries
    this.timestamps = this.timestamps.filter(t => t > windowStart);

    if (this.timestamps.length + count > this.maxPerMinute) {
      return false;
    }

    for (let i = 0; i < count; i++) this.timestamps.push(now);
    return true;
  }
}
