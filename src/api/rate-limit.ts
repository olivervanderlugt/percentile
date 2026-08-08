/**
 * Rate limiting — fixed window, in process.
 *
 * ## The limits
 *
 * | Bucket | Limit | Why this number |
 * |---|---|---|
 * | Ingest, per API key | **600 requests / minute** | A batch holds up to 500 events, so this is 300k events/min before anything is refused — far above what an MVP-scale app produces, and low enough that a runaway retry loop cannot exhaust the free tier's request budget overnight. |
 * | Login + signup, per IP | **10 / 15 minutes** | Slows credential stuffing. Deliberately low: a human logging in hits it only if they have genuinely forgotten their password. |
 * | Public PII scan, per IP | **5 / hour** | The scanner makes outbound requests on the caller's behalf, so it is the one endpoint where a cheap request costs us real work. |
 *
 * ## What in-process actually means
 *
 * This is honest about being per-instance. On Cloudflare Workers each isolate keeps its own
 * counter, so the effective global limit is the per-isolate limit times the number of live
 * isolates. That makes it a **runaway-client guard, not a security control** — it will stop
 * an SDK stuck in a retry loop and it will not stop a distributed attacker.
 *
 * The honest fix is a shared counter (Durable Object, or Redis), and both cost money or
 * complexity the MVP does not have. This is written down rather than glossed because the
 * difference matters the first time someone reasons about it as a defence.
 *
 * Memory is bounded by sweeping expired buckets on write; a Worker isolate that lives for
 * hours cannot accumulate a bucket per key seen.
 */

export interface RateLimitResult {
  allowed: boolean;
  /** Requests left in the current window. */
  remaining: number;
  /** Seconds until the window resets — the value for `Retry-After`. */
  retryAfter: number;
}

export interface RateLimitRule {
  limit: number;
  windowSeconds: number;
}

export const INGEST_LIMIT: RateLimitRule = { limit: 600, windowSeconds: 60 };
export const AUTH_LIMIT: RateLimitRule = { limit: 10, windowSeconds: 900 };
export const SCAN_LIMIT: RateLimitRule = { limit: 5, windowSeconds: 3600 };

interface Bucket {
  count: number;
  resetAt: number;
}

export class RateLimiter {
  readonly #buckets = new Map<string, Bucket>();
  #lastSweep = 0;

  /** Consume one unit. `key` should already be scoped — `ingest:<keyHash>`, `auth:<ip>`. */
  check(key: string, rule: RateLimitRule, now = Date.now()): RateLimitResult {
    this.#sweep(now);

    const bucket = this.#buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      this.#buckets.set(key, { count: 1, resetAt: now + rule.windowSeconds * 1000 });
      return { allowed: true, remaining: rule.limit - 1, retryAfter: rule.windowSeconds };
    }

    const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
    if (bucket.count >= rule.limit) return { allowed: false, remaining: 0, retryAfter };

    bucket.count++;
    return { allowed: true, remaining: rule.limit - bucket.count, retryAfter };
  }

  /** Drop expired buckets, at most once a minute, so memory stays bounded. */
  #sweep(now: number): void {
    if (now - this.#lastSweep < 60_000) return;
    this.#lastSweep = now;
    for (const [key, bucket] of this.#buckets) {
      if (bucket.resetAt <= now) this.#buckets.delete(key);
    }
  }

  /** Test seam. */
  reset(): void {
    this.#buckets.clear();
    this.#lastSweep = 0;
  }
}

/**
 * The client IP as the edge reports it. Falls back through the usual proxy headers.
 * Returns a stable string even when nothing is available, so a limiter keyed on it still
 * groups requests rather than silently letting every one through as a fresh bucket.
 */
export function clientIp(headers: Headers): string {
  return (
    headers.get('cf-connecting-ip')?.trim() ||
    headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    headers.get('x-real-ip')?.trim() ||
    'unknown'
  );
}
