/**
 * Browser SDK consent gate — B3 in docs/10-legal-review.md, F-3(a) in the legal review's
 * consent-path section.
 *
 * The property under test is narrow and absolute: an SDK instance that has never been told
 * consent was granted must write nothing to `localStorage` and open no connection. ePrivacy
 * Article 5(3) bites on storage of, or access to, information on terminal equipment, so the
 * breach is complete at the moment of storage — server-side rejection at ingest cannot cure
 * it, and neither can the absence of a GPC header, which is not consent.
 *
 * The old constructor called `#loadIdentifier()`, which minted and persisted a device uuid
 * gated only on `optedOut()`. That is an opt-OUT check. These tests fail against it.
 */

import { test, describe, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import { Percentile } from '../src/sdk/browser.ts';

interface FakeBrowser {
  storage: Map<string, string>;
  /** Every mutating storage call, in order. Reads are recorded separately. */
  writes: Array<{ op: 'set' | 'remove'; key: string }>;
  reads: string[];
  requests: Array<{ url: string; body: unknown }>;
  beacons: string[];
  restore: () => void;
}

/**
 * Install just enough of a browser for the SDK. Everything is recorded rather than
 * simulated, because what these tests assert is the *absence* of calls.
 */
function fakeBrowser(opts: { globalPrivacyControl?: boolean } = {}): FakeBrowser {
  const storage = new Map<string, string>();
  const writes: FakeBrowser['writes'] = [];
  const reads: string[] = [];
  const requests: FakeBrowser['requests'] = [];
  const beacons: string[] = [];

  const g = globalThis as Record<string, unknown>;
  const saved = {
    localStorage: Object.getOwnPropertyDescriptor(globalThis, 'localStorage'),
    navigator: Object.getOwnPropertyDescriptor(globalThis, 'navigator'),
    fetch: g.fetch,
    location: Object.getOwnPropertyDescriptor(globalThis, 'location'),
    history: g.history,
    document: g.document,
    addEventListener: g.addEventListener,
  };

  const define = (name: string, value: unknown): void => {
    Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  };

  define('localStorage', {
    getItem: (k: string) => {
      reads.push(k);
      return storage.get(k) ?? null;
    },
    setItem: (k: string, v: string) => {
      writes.push({ op: 'set', key: k });
      storage.set(k, v);
    },
    removeItem: (k: string) => {
      writes.push({ op: 'remove', key: k });
      storage.delete(k);
    },
  });

  define('navigator', {
    ...(opts.globalPrivacyControl ? { globalPrivacyControl: true } : {}),
    sendBeacon: (url: string) => {
      beacons.push(url);
      return true;
    },
  });

  define('fetch', async (url: string, init?: { body?: string }) => {
    requests.push({ url, body: init?.body ? JSON.parse(init.body) : undefined });
    return { ok: true } as unknown as Response;
  });

  define('location', { hostname: 'example.lovable.app', pathname: '/pricing' });
  define('history', {
    pushState: () => {},
    replaceState: () => {},
  });
  define('document', { addEventListener: () => {} });
  define('addEventListener', () => {});

  return {
    storage,
    writes,
    reads,
    requests,
    beacons,
    restore: () => {
      for (const [name, descriptor] of Object.entries(saved)) {
        if (descriptor && typeof descriptor === 'object' && 'configurable' in descriptor) {
          Object.defineProperty(globalThis, name, descriptor as PropertyDescriptor);
        } else if (descriptor === undefined) {
          delete g[name];
        } else {
          define(name, descriptor);
        }
      }
    },
  };
}

/**
 * Request paths in order. Returned as a fresh array because `node:assert/strict` declares
 * `asserts actual is T`, so asserting `browser.requests` is `[]` narrows the field itself
 * to `never[]` for the rest of the test.
 */
function paths(b: FakeBrowser): string[] {
  return b.requests.map((r) => new URL(r.url).pathname);
}

const sdks: Percentile[] = [];

/** Long flush interval so nothing fires on a timer mid-assertion; stopped in afterEach. */
function newSdk(overrides: Record<string, unknown> = {}): Percentile {
  const sdk = new Percentile({ apiKey: 'pk_test', flushMs: 3_600_000, ...overrides });
  sdks.push(sdk);
  return sdk;
}

let browser: FakeBrowser | null = null;

afterEach(() => {
  for (const sdk of sdks.splice(0)) sdk.stop();
  browser?.restore();
  browser = null;
});

describe('B3: the SDK is opt-in, not opt-out', () => {
  test('a fresh instance with no consent state writes zero localStorage keys and issues zero requests', async () => {
    browser = fakeBrowser();

    // Full default configuration: auto-capture on, which immediately calls capturePage()
    // and patches history. This is the exact path that used to persist a uuid.
    const sdk = newSdk();
    sdk.track('signup_completed', { plan: 'pro' });
    await sdk.flush();
    await sdk.flush(true);

    assert.equal(browser.storage.size, 0, 'no localStorage key was created');
    assert.deepEqual(browser.writes, [], 'no setItem/removeItem call was made at all');
    assert.deepEqual(browser.reads, [], 'localStorage was not even read — Art. 5(3) covers access too');
    assert.deepEqual(paths(browser), [], 'no network request was issued');
    assert.deepEqual(browser.beacons, [], 'not even a pagehide beacon');
    assert.equal(sdk.consentState, 'unknown');
  });

  test('the absence of a GPC signal is not consent', async () => {
    // The old gate was `if (optedOut()) return uuid()` — i.e. a browser sending no opt-out
    // header got a persistent id. This asserts that path is gone.
    browser = fakeBrowser({ globalPrivacyControl: false });
    const sdk = newSdk();
    await sdk.flush();

    assert.equal(browser.storage.size, 0);
    assert.deepEqual(paths(browser), []);
  });

  test('events raised before consent are queued in memory and sent once it is granted', async () => {
    browser = fakeBrowser();
    const sdk = newSdk({ autoCapture: false });

    sdk.track('viewed_pricing');
    sdk.track('signup_completed');
    assert.deepEqual(paths(browser), [], 'still nothing on the wire');

    await sdk.consent({ product_analytics: true, benchmark_contribution: true });

    assert.equal(sdk.consentState, 'granted');
    assert.equal(browser.requests.length, 2, 'one consent POST, then one events POST');
    assert.match(browser.requests[0]!.url, /\/v1\/consent$/);
    assert.match(browser.requests[1]!.url, /\/v1\/events$/);

    const sent = browser.requests[1]!.body as { events: Array<{ name: string; identifier: string }> };
    assert.deepEqual(
      sent.events.map((e) => e.name),
      ['viewed_pricing', 'signup_completed'],
      'the pre-consent queue survived and was transmitted in order',
    );

    // The identifier is minted at this point and not before.
    assert.equal(browser.storage.size, 1);
    const stored = browser.storage.get('percentile.did');
    assert.ok(stored, 'the device id exists only now that consent does');
    assert.equal(sent.events[0]!.identifier, stored, 'events carry the newly established id');
  });

  test('a refusal discards the queue, erases the stored id, and stops later events', async () => {
    browser = fakeBrowser();
    const sdk = newSdk({ autoCapture: false });

    await sdk.consent({ product_analytics: true });
    assert.equal(browser.storage.size, 1, 'precondition: an id exists to be erased');

    browser.requests.length = 0;
    sdk.track('viewed_pricing');
    await sdk.consent({ product_analytics: false });

    assert.equal(sdk.consentState, 'denied');
    assert.equal(browser.storage.size, 0, 'the persistent id does not outlive consent');
    assert.deepEqual(
      paths(browser),
      ['/v1/consent'],
      'only the withdrawal itself goes out — the queued event does not',
    );

    // The withdrawal must reach the ledger under the id it was granted under, or it
    // withdraws nothing.
    const body = browser.requests[0]!.body as { identifier: string; purposes: unknown };
    assert.ok(body.identifier, 'the withdrawal names the subject it withdraws');
    assert.deepEqual(body.purposes, { product_analytics: false });

    browser.requests.length = 0;
    sdk.track('signup_completed');
    await sdk.flush();
    assert.deepEqual(paths(browser), [], 'a refusal is final for this instance');
  });

  test('a refusal that was never a grant opens no connection at all', async () => {
    browser = fakeBrowser();
    const sdk = newSdk({ autoCapture: false });

    sdk.track('viewed_pricing');
    await sdk.consent({ product_analytics: false });

    assert.deepEqual(paths(browser), [], 'nothing to withdraw, so nothing to say');
    assert.deepEqual(browser.writes, []);
  });

  test('under GPC a grant still mints no persistent id', async () => {
    // A banner click does not retract a header the browser is still sending. Events may
    // flow, but the id dies with the tab.
    browser = fakeBrowser({ globalPrivacyControl: true });
    const sdk = newSdk({ autoCapture: false });

    sdk.track('signup_completed');
    await sdk.consent({ product_analytics: true });

    assert.equal(browser.storage.size, 0, 'no device id was persisted');
    assert.deepEqual(browser.writes, []);
    const events = browser.requests.find((r) => r.url.endsWith('/v1/events'));
    assert.ok(events, 'the event itself is still permitted to flow on an explicit grant');
  });

  test('auto-capture fires into memory only, and the page view survives to be sent', async () => {
    browser = fakeBrowser();
    const sdk = newSdk({ autoCapture: true });

    assert.deepEqual(paths(browser), [], 'the constructor-time page_view stayed in memory');

    await sdk.consent({ product_analytics: true });
    const events = browser.requests.find((r) => r.url.endsWith('/v1/events'))?.body as {
      events: Array<{ name: string }>;
    };
    assert.deepEqual(events.events.map((e) => e.name), ['page_view']);
  });
});
