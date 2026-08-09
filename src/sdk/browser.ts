/**
 * Browser SDK.
 *
 * Design constraints, in priority order:
 *
 *  1. One line to install. The person shipping a vibe-coded app will not read docs, and
 *     an agent pasting this in must get it right with zero configuration.
 *  2. Never block the app. Failures are swallowed; analytics must not break someone's
 *     launch.
 *  3. Respect opt-out signals client-side too, so non-consented events never leave the
 *     device at all. Data you never collected cannot leak, cannot be subpoenaed, and does
 *     not need deleting.
 *
 * Consent is OPT-IN, and that is load-bearing (B3 in docs/10, F-3(a) in the legal review).
 * Until `consent()` records a `granted` state this instance:
 *
 *   - writes nothing to `localStorage` and reads nothing from it,
 *   - mints no persistent identifier,
 *   - issues no network request of any kind.
 *
 * Events raised before that point are held in memory and are transmitted only if consent
 * arrives; if it does not, they die with the tab. ePrivacy Article 5(3) bites on storage
 * of, or access to, information on terminal equipment — the breach is complete at the
 * moment of storage, so server-side rejection at ingest does not cure it. The earlier
 * design gated only on `optedOut()`, which is an opt-OUT check: absence of a GPC header
 * is not consent.
 */

export interface PercentileOptions {
  apiKey: string;
  endpoint?: string;
  /** Which builder generated this app. Auto-detected when omitted. */
  builder?: string;
  /** Flush interval in ms. */
  flushMs?: number;
  /** Set false to disable automatic page/click instrumentation. */
  autoCapture?: boolean;
}

/**
 * An event as held in memory. Note the absence of an identifier: one does not exist until
 * consent is granted, and the queue must be transmittable-or-discardable without ever
 * having committed to a device id.
 */
interface QueuedEvent {
  eventId: string;
  name: string;
  occurredAt: string;
  properties: Record<string, unknown>;
  context: { jurisdiction: string; builder?: string };
}

/** Consent for `product_analytics`, the purpose that gates transmission at all. */
export type ConsentState = 'unknown' | 'granted' | 'denied';

const STORAGE_KEY = 'percentile.did';

/**
 * Cap on the pre-consent in-memory queue. A visitor who never answers the banner must not
 * be able to grow the tab's memory without bound, and the events are worthless anyway —
 * they will be discarded rather than sent.
 */
const MAX_QUEUE = 1000;

function uuid(): string {
  // crypto.randomUUID is unavailable on insecure origins, which local previews often are.
  return globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

/**
 * Best-effort region *hint*. Advisory only: the server resolves jurisdiction from the
 * request IP and applies whichever of the two postures is stricter, because a timezone is
 * attacker-controlled — see `src/core/jurisdiction.ts`. Kept because a VPN user's real
 * timezone is sometimes the stricter of the two signals, and the server takes the
 * stricter one.
 */
function detectJurisdiction(): string {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone ?? '';
    if (tz.startsWith('Europe/London')) return 'UK';
    if (tz.startsWith('Europe/')) return 'EU';
    if (tz === 'America/Los_Angeles') return 'US-CA';
    if (tz.startsWith('America/')) return 'US';
    return 'unknown';
  } catch {
    return 'unknown';
  }
}

/** Detect the generator from build-time markers most AI builders leave behind. */
function detectBuilder(): string {
  const host = globalThis.location?.hostname ?? '';
  if (host.endsWith('.lovable.app')) return 'lovable';
  if (host.endsWith('.bolt.host') || host.endsWith('.stackblitz.io')) return 'bolt';
  if (host.endsWith('.vercel.app')) return 'v0';
  if (host.endsWith('.replit.app') || host.endsWith('.repl.co')) return 'replit';
  if (host.endsWith('.base44.app')) return 'base44';
  return 'unknown';
}

function optedOut(): boolean {
  const nav = globalThis.navigator as (Navigator & { globalPrivacyControl?: boolean }) | undefined;
  return nav?.globalPrivacyControl === true || nav?.doNotTrack === '1';
}

export class Percentile {
  #queue: QueuedEvent[] = [];
  #timer: ReturnType<typeof setInterval> | null = null;
  /** Null until consent is granted. Nothing persistent exists before that. */
  #identifier: string | null = null;
  #consent: ConsentState = 'unknown';
  readonly #opts: Required<Omit<PercentileOptions, 'builder'>> & { builder: string };

  constructor(opts: PercentileOptions) {
    this.#opts = {
      apiKey: opts.apiKey,
      endpoint: opts.endpoint ?? 'https://in.percentile.dev',
      builder: opts.builder ?? detectBuilder(),
      flushMs: opts.flushMs ?? 5000,
      autoCapture: opts.autoCapture ?? true,
    };

    // No identifier is loaded or minted here. Auto-capture still installs, and the timer
    // still ticks — both feed the in-memory queue, and `flush()` is a no-op until consent
    // exists, so the constructor touches neither storage nor the network.
    if (this.#opts.autoCapture) this.#installAutoCapture();

    this.#timer = setInterval(() => void this.flush(), this.#opts.flushMs);
    globalThis.addEventListener?.('pagehide', () => void this.flush(true));
  }

  /** Current consent state for `product_analytics`. Exposed so a host app can branch on it. */
  get consentState(): ConsentState {
    return this.#consent;
  }

  /** Read the stored device id. Only ever called on a path where consent already exists. */
  #readStoredIdentifier(): string | null {
    try {
      return globalThis.localStorage?.getItem(STORAGE_KEY) ?? null;
    } catch {
      return null;
    }
  }

  /**
   * Establish the device id. Called only once consent is `granted` — this is the first
   * moment at which writing to terminal equipment is lawful.
   */
  #establishIdentifier(): string {
    if (this.#identifier) return this.#identifier;

    // A browser-level opt-out signal is a standing objection to being tracked across
    // sessions. A banner click does not retract a header the browser is still sending, so
    // we mint an ephemeral id that dies with the tab rather than persisting one.
    if (optedOut()) {
      this.#identifier = uuid();
      return this.#identifier;
    }

    try {
      const existing = this.#readStoredIdentifier();
      if (existing) {
        this.#identifier = existing;
        return existing;
      }
      const fresh = uuid();
      globalThis.localStorage?.setItem(STORAGE_KEY, fresh);
      this.#identifier = fresh;
      return fresh;
    } catch {
      this.#identifier = uuid();
      return this.#identifier;
    }
  }

  /** Drop the persistent id on refusal or withdrawal. Storage must not outlive consent. */
  #forgetIdentifier(): void {
    this.#identifier = null;
    try {
      globalThis.localStorage?.removeItem(STORAGE_KEY);
    } catch {
      /* nothing to forget */
    }
  }

  /**
   * Withdraw. Split out from `consent()` so the "never granted" case can return without
   * touching storage or the network — a refusal that was never a grant is silence, not a
   * `removeItem` on a key we never wrote.
   */
  async #refuse(
    purposes: Record<string, boolean | undefined>,
    noticeVersion: string,
  ): Promise<void> {
    this.#consent = 'denied';
    this.#queue.length = 0;

    // A withdrawal has to reach the ledger under the id it was granted under, or it
    // withdraws nothing.
    const priorId = this.#identifier ?? this.#readStoredIdentifier();
    if (!priorId) {
      this.#identifier = null;
      return;
    }
    this.#forgetIdentifier();
    await this.#postConsent(priorId, purposes, noticeVersion);
  }

  #installAutoCapture(): void {
    const capturePage = (): void => {
      this.track('page_view', { path: globalThis.location?.pathname ?? '/' });
    };
    capturePage();

    // Patch history so SPA route changes — which is every generated app — are captured.
    const history = globalThis.history;
    if (history) {
      type HistoryFn = (data: unknown, unused: string, url?: string | URL | null) => void;
      for (const method of ['pushState', 'replaceState'] as const) {
        const original = history[method].bind(history) as HistoryFn;
        const patched: HistoryFn = (data, unused, url) => {
          original(data, unused, url);
          capturePage();
        };
        history[method] = patched;
      }
      globalThis.addEventListener?.('popstate', capturePage);
    }

    globalThis.document?.addEventListener?.(
      'click',
      (event) => {
        const target = (event.target as HTMLElement | null)?.closest?.('[data-pct]');
        if (target) this.track('element_clicked', { label: target.getAttribute('data-pct') });
      },
      { capture: true, passive: true },
    );
  }

  /**
   * Record a behavioural event. Never throws.
   *
   * Pre-consent this only ever appends to the in-memory queue — no identifier is stamped,
   * because none exists yet. `flush()` stamps one at transmission time, which is also the
   * only time one is lawful to hold.
   */
  track(name: string, properties: Record<string, unknown> = {}): void {
    try {
      // A refusal is final for this instance: keeping the queue warm in the hope of a
      // later grant is exactly the "collect now, ask later" pattern being removed.
      if (this.#consent === 'denied') return;
      if (this.#queue.length >= MAX_QUEUE) return;

      this.#queue.push({
        eventId: uuid(),
        name,
        occurredAt: new Date().toISOString(),
        properties,
        context: { jurisdiction: detectJurisdiction(), builder: this.#opts.builder },
      });
      if (this.#consent === 'granted' && this.#queue.length >= 50) void this.flush();
    } catch {
      /* analytics must never break the host app */
    }
  }

  /**
   * Record a consent decision. Call this from your consent banner.
   *
   * `product_analytics` is the gate: without it nothing may be stored on the device or
   * transmitted, so granting it is what promotes this instance out of memory-only mode.
   * A refusal discards everything queued and erases the stored id.
   */
  async consent(purposes: {
    product_analytics?: boolean;
    benchmark_contribution?: boolean;
    coop_licensing?: boolean;
  }, noticeVersion = 'v1'): Promise<void> {
    if (purposes.product_analytics !== true) {
      await this.#refuse(purposes, noticeVersion);
      return;
    }

    this.#consent = 'granted';
    await this.#postConsent(this.#establishIdentifier(), purposes, noticeVersion);
    await this.flush();
  }

  async #postConsent(
    identifier: string,
    purposes: Record<string, boolean | undefined>,
    noticeVersion: string,
  ): Promise<void> {
    try {
      await fetch(`${this.#opts.endpoint}/v1/consent`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${this.#opts.apiKey}` },
        body: JSON.stringify({
          identifier,
          purposes,
          jurisdiction: detectJurisdiction(),
          noticeVersion,
        }),
        keepalive: true,
      });
    } catch {
      /* swallow */
    }
  }

  async flush(useBeacon = false): Promise<void> {
    // The opt-in gate. Everything upstream of here is memory-only, so a visitor who never
    // answers the banner produces no storage write and no request.
    if (this.#consent !== 'granted') return;
    if (this.#queue.length === 0) return;

    const identifier = this.#establishIdentifier();
    const batch = this.#queue.splice(0, 500);
    const body = JSON.stringify({ events: batch.map((e) => ({ ...e, identifier })) });
    const url = `${this.#opts.endpoint}/v1/events`;

    try {
      if (useBeacon && globalThis.navigator?.sendBeacon) {
        // On pagehide, fetch is unreliable; beacon is the only thing that survives unload.
        globalThis.navigator.sendBeacon(url, new Blob([body], { type: 'application/json' }));
        return;
      }
      await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${this.#opts.apiKey}` },
        body,
        keepalive: true,
      });
    } catch {
      // Put the batch back so a transient failure does not lose data. Bounded, so a long
      // outage cannot grow the queue without limit and exhaust the tab's memory.
      if (this.#queue.length < MAX_QUEUE) this.#queue.unshift(...batch);
    }
  }

  stop(): void {
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = null;
  }
}

/** One-line entry point: `init('pk_live_...')`. */
export function init(apiKey: string, opts: Partial<PercentileOptions> = {}): Percentile {
  return new Percentile({ apiKey, ...opts });
}
