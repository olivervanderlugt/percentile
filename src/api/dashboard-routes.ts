/**
 * The four pages, and the public scanner page.
 *
 * Server-rendered HTML strings from `views.ts`, no build step, no client JavaScript, one
 * stylesheet. The forms post directly to the JSON/form endpoints in `auth-routes.ts`, which
 * content-negotiate and redirect for a form post — which is why there is no duplicate set of
 * form handlers here.
 *
 * Kept out of `server.ts` so that file stays a readable list of the API surface. Registered
 * from there, once.
 */

import type { Hono } from 'hono';

import { currentUser, type AuthDeps } from './auth-routes.ts';
import { scanUrl, validateScanTarget, type ScanReport } from './scanner.ts';
import { clientIp, SCAN_LIMIT, type RateLimiter } from './rate-limit.ts';
import {
  loginPage,
  metricsPage,
  scanPage,
  settingsPage,
  signupPage,
  STYLESHEET,
} from './views.ts';

export interface DashboardDeps extends AuthDeps {
  limiter: RateLimiter;
  /** Base URL shown in the install snippet. Not used for any request. */
  endpoint: string;
}

/**
 * Cache of recent scans, keyed by the normalised URL.
 *
 * Short on purpose. It exists so that a page shared in a Slack channel does not make us
 * fetch the same site twenty times in a minute, not so that we accumulate a record of what
 * anyone scanned. Nothing about a scan is written to the database, and an entry is gone
 * within `SCAN_CACHE_MS` — the brief's "never store the scanned URL beyond that cache" is
 * enforced by there being nowhere else it goes.
 */
const SCAN_CACHE_MS = 5 * 60 * 1000;
const SCAN_CACHE_MAX = 200;

interface CacheEntry {
  report: ScanReport;
  expiresAt: number;
}

const scanCache = new Map<string, CacheEntry>();

function cacheGet(key: string, now: number): ScanReport | null {
  const hit = scanCache.get(key);
  if (!hit) return null;
  if (hit.expiresAt <= now) {
    scanCache.delete(key);
    return null;
  }
  return hit.report;
}

function cachePut(key: string, report: ScanReport, now: number): void {
  // Bounded, and evicting the oldest insertion rather than the least recently used: a Map
  // preserves insertion order, and at this size the difference does not pay for the
  // bookkeeping. An unbounded cache in a long-lived isolate is a memory leak.
  if (scanCache.size >= SCAN_CACHE_MAX) {
    const oldest = scanCache.keys().next();
    if (!oldest.done) scanCache.delete(oldest.value);
  }
  scanCache.set(key, { report, expiresAt: now + SCAN_CACHE_MS });
}

export function registerDashboardRoutes(app: Hono, deps: DashboardDeps): void {
  const { store, limiter, endpoint } = deps;

  app.get('/styles.css', (c) => {
    c.header('content-type', 'text/css; charset=utf-8');
    // Immutable-ish: the stylesheet only changes on deploy, and re-fetching it on every
    // page view is wasted request budget against a 100k/day free-tier ceiling.
    c.header('cache-control', 'public, max-age=3600');
    return c.body(STYLESHEET);
  });

  const html = (body: string, status = 200): Response =>
    new Response(body, {
      status,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        // The pages carry no third-party anything, so the policy can be this tight. It is
        // the backstop behind `escapeHtml`, not a substitute for it.
        'content-security-policy':
          "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
      },
    });

  /** Signed-in users land on their metrics; everyone else gets the scanner. */
  app.get('/', async (c) => {
    const user = await currentUser(c, deps);
    return c.redirect(user ? '/metrics' : '/scan', 302);
  });

  app.get('/signup', async (c) => {
    if (await currentUser(c, deps)) return c.redirect('/metrics', 302);
    return html(signupPage({ error: c.req.query('error') }));
  });

  app.get('/login', async (c) => {
    if (await currentUser(c, deps)) return c.redirect('/metrics', 302);
    return html(loginPage({ error: c.req.query('error') }));
  });

  app.get('/metrics', async (c) => {
    const user = await currentUser(c, deps);
    if (!user) return c.redirect('/login', 302);

    const [last7, last30] = await Promise.all([
      store.dailyCounts(user.workspaceId, 7),
      store.dailyCounts(user.workspaceId, 30),
    ]);

    return html(metricsPage({ workspaceId: user.workspaceId, last7, last30 }));
  });

  app.get('/settings', async (c) => {
    const user = await currentUser(c, deps);
    if (!user) return c.redirect('/login', 302);

    const keys = await store.apiKeysForWorkspace(user.workspaceId);

    // The key arrives once, via the redirect that created it, and is never stored anywhere
    // we could read it back from. `Cache-Control: no-store` because this response body
    // contains it in the clear exactly this once.
    const newKey = c.req.query('new_key');
    const res = html(
      settingsPage({
        workspaceId: user.workspaceId,
        email: user.email,
        keys,
        newKey,
        endpoint,
      }),
    );
    if (newKey) res.headers.set('cache-control', 'no-store');
    return res;
  });

  /**
   * The public PII scanner. No account, no key — that is the point of it: it has to be
   * useful to someone who has never heard of Percentile, or it is not an acquisition wedge.
   */
  app.get('/scan', (c) => html(scanPage({ url: c.req.query('url') ?? '' })));

  app.post('/scan', async (c) => {
    const form = await c.req.parseBody().catch(() => ({}) as Record<string, unknown>);
    const raw = typeof form.url === 'string' ? form.url : '';

    const target = validateScanTarget(raw);
    if (!target.ok) {
      return html(scanPage({ url: raw, error: target.reason }), 400);
    }

    const key = target.url.toString();
    const now = Date.now();

    // Cache first, then the limiter. A cached answer costs us nothing, so spending a
    // caller's budget on it would only make the shared-link case worse for no benefit.
    const cached = cacheGet(key, now);
    if (cached) {
      return html(scanPage({ url: raw, report: cached, cached: true }));
    }

    const gate = limiter.check(`scan:${clientIp(c.req.raw.headers)}`, SCAN_LIMIT, now);
    if (!gate.allowed) {
      const res = html(
        scanPage({
          url: raw,
          error: `Rate limit reached — this endpoint fetches a page on your behalf, so it is capped at ${SCAN_LIMIT.limit} scans per hour per address. Try again in ${Math.ceil(gate.retryAfter / 60)} minute(s).`,
        }),
        429,
      );
      res.headers.set('retry-after', String(gate.retryAfter));
      return res;
    }

    // Production passes no deps: the real fetch and the real DNS resolver are what we want,
    // and the injected versions exist so the tests never touch the network.
    const report = await scanUrl(key);
    if (report.ok) cachePut(key, report, now);

    return html(scanPage({ url: raw, report }));
  });
}
