/**
 * HTTP surface.
 *
 * Deliberately small. Four verbs is the whole public API:
 *
 *   POST /v1/events        ingest (batched)
 *   POST /v1/consent       record or withdraw a consent signal
 *   GET  /v1/insights      first-party metrics for your own workspace
 *   GET  /v1/benchmarks    your metric against your cohort, if the cohort clears the gate
 *
 * Plus two governance endpoints that exist because the business depends on them working:
 *
 *   POST /v1/erasure       subject erasure across every retention epoch
 *   GET  /v1/provenance    verify the consent ledger and fetch its head commitment
 */

import { Hono } from 'hono';

import { SubjectConsentSnapshot } from '../core/consent.ts';
import { ingest } from '../core/ingest.ts';
import { deriveConsentAnchor, subjectKeysForRetentionWindow } from '../core/identity.ts';
import { gateRelease } from '../core/privacy/release-gate.ts';
import { PrivacyBudget } from '../core/privacy/differential-privacy.ts';
import { compare } from '../core/aggregate/benchmarks.ts';
import { createStore } from './store-factory.ts';
import { hashApiKey } from './api-key.ts';
import { registerAuthRoutes, type AuthDeps } from './auth-routes.ts';
import { registerDashboardRoutes } from './dashboard-routes.ts';
import { INGEST_LIMIT, RateLimiter } from './rate-limit.ts';
import type { CohortKey, ConsentPurpose, ConsentRecord, RawEvent } from '../core/types.ts';

const ROOT_SECRET = process.env.PERCENTILE_ROOT_SECRET ?? '';
const RETENTION_DAYS = Number(process.env.PERCENTILE_RETENTION_DAYS ?? 400);

if (!ROOT_SECRET || ROOT_SECRET.length < 32) {
  // Refuse to boot rather than run with a weak secret. A weak secret turns every
  // pseudonym into personal data and silently invalidates the entire privacy posture.
  throw new Error('PERCENTILE_ROOT_SECRET must be set to at least 32 characters');
}

const identity = { rootSecret: ROOT_SECRET };
const { store, kind: storeKind } = createStore();
const budget = new PrivacyBudget();
const limiter = new RateLimiter();

/**
 * Cookies are Secure unless explicitly told otherwise. The opt-out exists because a Secure
 * cookie is silently dropped over plain http, and the resulting bug looks like "login does
 * nothing" rather than like a configuration mistake.
 */
const SECURE_COOKIES = process.env.PERCENTILE_INSECURE_COOKIES !== '1';

/** Purposes withdrawn together by the erasure endpoint, in ledger order. */
const ALL_PURPOSES: ConsentPurpose[] = [
  'product_analytics',
  'benchmark_contribution',
  'coop_licensing',
];

export const app = new Hono();

const authDeps: AuthDeps = {
  store,
  rootSecret: ROOT_SECRET,
  limiter,
  secureCookies: SECURE_COOKIES,
};
registerAuthRoutes(app, authDeps);

// The four pages plus the public scanner. Registered after the auth endpoints so the form
// targets exist, and kept in their own module so this file stays a readable list of the API.
registerDashboardRoutes(app, {
  ...authDeps,
  limiter,
  endpoint: process.env.PERCENTILE_PUBLIC_URL ?? 'https://percentile.example.workers.dev',
});

/**
 * Resolve the workspace from the presented API key.
 *
 * The key is hashed before lookup and only its digest is ever stored, so the table cannot
 * be read back into working credentials. Rate limiting is applied by the caller — see
 * `rateLimit()` in `auth.ts` — because it needs the key identity this returns.
 */
async function workspaceFromRequest(authorization: string | undefined): Promise<string | null> {
  if (!authorization?.startsWith('Bearer ')) return null;
  const key = authorization.slice(7).trim();
  if (!key) return null;
  return store.workspaceForKeyHash(hashApiKey(key));
}

/**
 * Honour browser-level opt-out signals before anything else.
 * Global Privacy Control is legally binding in several US states; treating it as
 * advisory is one of the fastest routes to an enforcement action.
 */
function optedOutBySignal(headers: Headers): boolean {
  return headers.get('sec-gpc') === '1' || headers.get('dnt') === '1';
}

/**
 * The IP the request actually arrived from, for jurisdiction resolution (B4).
 *
 * Taken from the proxy headers rather than from the event payload: `raw.context.ip` is
 * client-supplied and so is exactly as forgeable as the `jurisdiction` string this
 * replaces. The first hop of `x-forwarded-for` is the client as seen by our edge.
 *
 * A payload-supplied IP is still honoured when no proxy header is present, because that
 * is the only thing available to a direct-to-origin deployment — but the header wins.
 */
function requestIp(headers: Headers, fallback: string | undefined): string | undefined {
  const forwarded = headers.get('x-forwarded-for')?.split(',')[0]?.trim();
  return forwarded || headers.get('x-real-ip')?.trim() || fallback;
}

/**
 * Country as determined by the edge platform, from the headers it adds to every request.
 *
 * This is the half of B4 that makes the fix actually bind. `resolveJurisdiction` needs a
 * server-side signal to compare the client hint against, and an IP database is a paid
 * dependency this project does not have. Cloudflare (and Vercel) already report the
 * country they resolved the connection from, for free, on every request — so the
 * deployment target supplies the signal and no IP has to be geolocated by us at all.
 *
 * Returns `undefined` when there is no platform geo signal, which is different from `null`:
 * `undefined` means "no server determination exists" (the client hint stands alone, the
 * residual recorded as VULN-11r), while `null` means "the platform looked and could not
 * place this request", which fails closed to the strictest posture.
 *
 * `XX`, `T1` and the empty string are Cloudflare's own "unknown / Tor" markers and are
 * deliberately mapped to `null` rather than passed through as a country code.
 */
function platformCountry(headers: Headers): string | null | undefined {
  const raw = headers.get('cf-ipcountry') ?? headers.get('x-vercel-ip-country');
  if (raw === null) return undefined;
  const code = raw.trim().toUpperCase();
  if (!code || code === 'XX' || code === 'T1') return null;
  return code;
}

/**
 * Fallback IP→country lookup for deployments that are not behind an edge reporting country
 * (a self-hosted Docker/Fly target, say). Deliberately injectable rather than bundled, so
 * the choice of provider — and its own data-protection posture — is a deployment decision.
 */
let geoLookup: ((ip: string) => string | null) | undefined;

export function configureGeoLookup(lookup: ((ip: string) => string | null) | undefined): void {
  geoLookup = lookup;
}

app.get('/health', async (c) =>
  c.json({ ok: true, store: storeKind, ledgerEntries: await store.ledgerLength() }),
);

app.post('/v1/events', async (c) => {
  const workspaceId = await workspaceFromRequest(c.req.header('authorization'));
  if (!workspaceId) return c.json({ error: 'unauthorized' }, 401);

  // Keyed on the presented key's digest, not the workspace, so revoking a leaked key that
  // is being hammered also drops its share of the budget.
  const gate = limiter.check(
    `ingest:${hashApiKey(c.req.header('authorization')!.slice(7).trim())}`,
    INGEST_LIMIT,
  );
  if (!gate.allowed) {
    c.header('retry-after', String(gate.retryAfter));
    return c.json({ error: 'rate limit exceeded', retryAfter: gate.retryAfter }, 429);
  }

  const body = await c.req.json<{ events: RawEvent[] }>().catch(() => null);
  if (!body?.events || !Array.isArray(body.events)) {
    return c.json({ error: 'expected { events: [...] }' }, 400);
  }
  if (body.events.length > 500) return c.json({ error: 'batch too large (max 500)' }, 413);

  const signalOptOut = optedOutBySignal(c.req.raw.headers);
  const results = { accepted: 0, rejected: 0, findings: [] as Array<{ key: string; rule: string }> };

  const ip = requestIp(c.req.raw.headers, undefined);
  const country = platformCountry(c.req.raw.headers);
  const geo = country === undefined ? undefined : { country };

  for (const raw of body.events) {
    // The workspace is taken from the API key, never from the payload — otherwise a
    // leaked client key could write into somebody else's dataset. The IP is taken from
    // the connection for the same reason: it decides the jurisdiction, so a payload-
    // supplied one would be as forgeable as the jurisdiction string itself (B4).
    const event = {
      ...raw,
      workspaceId,
      context: { ...raw.context, ip: ip ?? raw.context?.ip },
    };
    // The subject's consent is loaded before the pipeline runs, so ingest itself stays a
    // pure function. One indexed lookup per event; the anchor is stable per identifier, so
    // a batch from one visitor hits the same row.
    const anchor = deriveConsentAnchor(identity, workspaceId, raw.identifier);
    const ledger = new SubjectConsentSnapshot(await store.consentForSubject(workspaceId, anchor));
    const outcome = ingest(event, { identity, ledger, geo, geoLookup });

    if (!outcome.accepted) {
      results.rejected++;
      continue;
    }
    // A GPC/DNT signal keeps the event out of the co-op even if a ledger grant exists;
    // the most recent expression of a subject's wishes wins.
    const permitted = signalOptOut
      ? outcome.event.permittedPurposes.filter((p) => p === 'product_analytics')
      : outcome.event.permittedPurposes;

    await store.putEvent({ ...outcome.event, permittedPurposes: permitted });
    results.accepted++;
    results.findings.push(...outcome.findings);
  }

  // Persisted so `check_pii_leaks` has something to read. Property names and rules only —
  // the values were destroyed by the redactor before anything was written, and keeping them
  // here to produce a richer report would recreate the leak this pipeline exists to stop.
  if (results.findings.length > 0) {
    await store.recordRedactionFindings(workspaceId, results.findings);
  }

  return c.json({
    accepted: results.accepted,
    rejected: results.rejected,
    // Surfacing findings turns our redaction into a product feature: the developer
    // learns their generated code is leaking PII, from us, before a regulator tells them.
    redactions: dedupeFindings(results.findings),
  });
});

app.post('/v1/consent', async (c) => {
  const workspaceId = await workspaceFromRequest(c.req.header('authorization'));
  if (!workspaceId) return c.json({ error: 'unauthorized' }, 401);

  const body = await c.req
    .json<{
      identifier: string;
      purposes: Partial<Record<ConsentPurpose, boolean>>;
      jurisdiction: string;
      noticeVersion: string;
      occurredAt?: string;
    }>()
    .catch(() => null);

  if (!body?.identifier || !body.purposes) {
    return c.json({ error: 'expected { identifier, purposes, jurisdiction, noticeVersion }' }, 400);
  }

  const at = body.occurredAt ?? new Date().toISOString();
  // Recorded against the stable anchor so the decision outlives the 30-day pseudonym
  // epoch. Recording against the rotating key would expire this consent — and, worse,
  // expire a *withdrawal* back to a jurisdiction default that is `granted` in the US.
  const subjectKey = deriveConsentAnchor(identity, workspaceId, body.identifier);

  const records: ConsentRecord[] = (
    Object.entries(body.purposes) as Array<[ConsentPurpose, boolean]>
  ).map(([purpose, granted]) => ({
    workspaceId,
    subjectKey,
    purpose,
    state: granted ? 'granted' : 'denied',
    source: 'explicit_ui',
    recordedAt: at,
    jurisdiction: body.jurisdiction || 'unknown',
    noticeVersion: body.noticeVersion || 'unversioned',
  }));
  await store.appendConsent(records);

  return c.json({ recorded: true, ledgerHead: await store.ledgerHead() });
});

app.post('/v1/erasure', async (c) => {
  const workspaceId = await workspaceFromRequest(c.req.header('authorization'));
  if (!workspaceId) return c.json({ error: 'unauthorized' }, 401);

  const body = await c.req.json<{ identifier: string; jurisdiction?: string }>().catch(() => null);
  if (!body?.identifier) return c.json({ error: 'expected { identifier }' }, 400);

  const now = new Date().toISOString();
  const keys = subjectKeysForRetentionWindow(
    identity,
    workspaceId,
    body.identifier,
    now,
    RETENTION_DAYS,
  );

  // Rows are stored under rotating keys, so deletion has to sweep every epoch in the
  // window. Withdrawal is recorded once, against the stable anchor — writing it against
  // the rotating keys would make the withdrawal itself expire at the next epoch, which
  // is the whole bug this anchor exists to prevent.
  let deleted = 0;
  for (const key of keys) {
    deleted += await store.deleteSubject(workspaceId, key);
  }
  const anchor = deriveConsentAnchor(identity, workspaceId, body.identifier);
  await store.appendConsent(
    ALL_PURPOSES.map((purpose) => ({
      workspaceId,
      subjectKey: anchor,
      purpose,
      state: 'withdrawn' as const,
      source: 'explicit_ui' as const,
      recordedAt: now,
      jurisdiction: body.jurisdiction ?? 'unknown',
      noticeVersion: 'withdrawal',
    })),
  );

  // Already-published aggregates are not recalled: they are anonymous, contain no
  // personal data, and cannot be attributed back to this subject. Saying so plainly
  // here is what makes the erasure promise honest rather than over-claimed.
  return c.json({
    erased: true,
    rowsDeleted: deleted,
    epochsSwept: keys.length,
    note: 'Future aggregates exclude this subject. Previously published aggregates are anonymous and are not recalled.',
  });
});

app.get('/v1/insights', async (c) => {
  const workspaceId = await workspaceFromRequest(c.req.header('authorization'));
  if (!workspaceId) return c.json({ error: 'unauthorized' }, 401);
  return c.json({ workspaceId, metrics: await store.metricsFor(workspaceId) });
});

/**
 * What this workspace is leaking into event properties.
 *
 * Backs the `check_pii_leaks` MCP tool, which is the tool the whole acquisition story rests
 * on: the developer learns their generated code is leaking personal data *from us*, before
 * a regulator tells them. The tool called this path before the path existed, so it 404'd
 * against a real server and only ever passed against a stub.
 *
 * Returns names and rules, never values.
 */
app.get('/v1/insights/redactions', async (c) => {
  const workspaceId = await workspaceFromRequest(c.req.header('authorization'));
  if (!workspaceId) return c.json({ error: 'unauthorized' }, 401);

  const findings = await store.redactionFindings(workspaceId);
  return c.json({
    workspaceId,
    leaks: findings.map((f) => ({
      property: f.property,
      rule: f.rule,
      occurrences: f.occurrences,
      lastSeen: f.lastSeen,
    })),
    note:
      findings.length === 0
        ? 'No redaction rule has fired for this workspace. That means nothing we scanned matched a PII pattern — not that the app is free of personal data.'
        : 'These property names carried values matching a PII rule. The values were redacted before storage and are not recoverable here. Stop sending them.',
  });
});

app.get('/v1/benchmarks', async (c) => {
  const workspaceId = await workspaceFromRequest(c.req.header('authorization'));
  if (!workspaceId) return c.json({ error: 'unauthorized' }, 401);

  const metricName = c.req.query('metric');
  if (!metricName) return c.json({ error: 'metric query parameter is required' }, 400);

  const profile = await store.workspaceProfile(workspaceId);
  if (!profile) return c.json({ error: 'workspace not profiled yet' }, 404);

  const cohort: CohortKey = {
    builder: profile.builder,
    vertical: profile.vertical,
    sizeBucket: profile.sizeBucket,
    period: c.req.query('period') ?? currentPeriod(),
  };

  const observations = await store.observationsForCohort(cohort, metricName);
  // Eligibility is two independent facts, and both must hold. The workspace-level flag
  // says the developer signed the co-op addendum; `consentedSubjectCount` says how many
  // of the observation's own subjects granted `coop_licensing` (resolved against the
  // ledger at ingest, counted at rollup). The flag alone was F-2 in docs/11: it let a
  // developer's toggle license subjects who had explicitly withdrawn. The gate also
  // enforces the per-subject half itself, so this predicate could not reintroduce that
  // bug even if it regressed.
  // Co-op eligibility is resolved up front rather than inside the gate predicate, because
  // the predicate is synchronous by design and the workspace lookup is not.
  const coopEnrolled = new Set<string>();
  for (const id of new Set(observations.map((o) => o.workspaceId))) {
    if (await store.hasCoopConsent(id)) coopEnrolled.add(id);
  }
  const outcome = gateRelease(
    cohort,
    { name: metricName, lo: 0, hi: 1 },
    observations,
    (o) => coopEnrolled.has(o.workspaceId) && o.consentedSubjectCount > 0,
    await store.ledgerHead(),
    { budget },
  );

  if (!outcome.released) {
    // A suppression is a sales moment, not an error: it tells the developer exactly
    // what has to happen for the number to appear, which is usually "more apps like yours".
    return c.json({ available: false, reason: outcome.reason, explanation: outcome.explanation }, 200);
  }

  const yourValue = await store.metricValue(workspaceId, metricName);
  if (yourValue === null) {
    return c.json({ available: true, release: outcome.release, yourValue: null });
  }

  return c.json({
    available: true,
    release: outcome.release,
    comparison: compare(outcome.release, yourValue, {
      label: metricName.replace(/_/g, ' '),
      format: (v) => `${(v * 100).toFixed(1)}%`,
    }),
  });
});

app.get('/v1/provenance', async (c) => {
  const verification = await store.verifyLedger();
  return c.json({
    ledgerHead: await store.ledgerHead(),
    entries: await store.ledgerLength(),
    chainValid: verification.ok,
    ...(verification.ok ? {} : { brokenAt: verification.brokenAt }),
  });
});

function dedupeFindings(
  findings: Array<{ key: string; rule: string }>,
): Array<{ key: string; rule: string; count: number }> {
  const counts = new Map<string, { key: string; rule: string; count: number }>();
  for (const f of findings) {
    const k = `${f.key}:${f.rule}`;
    const existing = counts.get(k);
    if (existing) existing.count++;
    else counts.set(k, { ...f, count: 1 });
  }
  return [...counts.values()];
}

function currentPeriod(): string {
  const now = new Date();
  const target = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  // ISO week number.
  const dayNum = (target.getUTCDay() + 6) % 7;
  target.setUTCDate(target.getUTCDate() - dayNum + 3);
  const firstThursday = new Date(Date.UTC(target.getUTCFullYear(), 0, 4));
  const week =
    1 +
    Math.round(
      ((target.getTime() - firstThursday.getTime()) / 86_400_000 -
        3 +
        ((firstThursday.getUTCDay() + 6) % 7)) /
        7,
    );
  return `${target.getUTCFullYear()}-W${String(week).padStart(2, '0')}`;
}

/**
 * No listener is started here, and `@hono/node-server` is deliberately not imported.
 *
 * A static import of it would pull Node's TCP server internals into the Cloudflare Workers
 * bundle, which has no sockets — and an `import.meta.url` guard around the *call* does not
 * help, because the import is hoisted and evaluated regardless of whether the branch runs.
 * The two runtimes therefore get two entry points, both of which import this module:
 *
 *   src/api/node-entry.ts   Node — `npm start`, local dev, the test suite
 *   src/worker.ts           Cloudflare Workers — `wrangler deploy`
 */
