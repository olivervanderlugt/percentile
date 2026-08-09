/**
 * PostgresStore integration test.
 *
 * Skipped unless `DATABASE_URL` is set, so the default suite stays fast and offline. Run it
 * against a scratch Neon branch:
 *
 *   DATABASE_URL="postgresql://..." npm test
 *
 * What it is actually for: proving the *durability* claim, which no unit test can. Every
 * assertion here is about state surviving something — a new client, a deletion, a sweep.
 * The store is re-instantiated between write and read wherever that matters, because a
 * driver that passes only while its own process holds the data has not demonstrated
 * anything.
 *
 * It also cross-checks the two ledger implementations. The chain hash is computed in SQL on
 * write and in JavaScript on verify; if those two ever disagree about canonical field order
 * or the genesis value, `verifyLedger()` fails and this test catches it. That is the one
 * piece of duplicated logic in the driver and it is duplicated deliberately — see the
 * header of `postgres-store.ts`.
 */

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { neon } from '@neondatabase/serverless';

import { PostgresStore } from '../src/api/postgres-store.ts';
import { SubjectConsentSnapshot } from '../src/core/consent.ts';
import { ingest } from '../src/core/ingest.ts';
import { deriveConsentAnchor } from '../src/core/identity.ts';
import type { CleanEvent, ConsentRecord } from '../src/core/types.ts';

const DATABASE_URL = process.env.DATABASE_URL;
const IDENTITY = { rootSecret: 'p'.repeat(48) };

// A per-run workspace id, so a shared scratch database does not make two runs interfere.
const WS = `ws_test_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

function event(overrides: Partial<CleanEvent> = {}): CleanEvent {
  return {
    workspaceId: WS,
    eventId: 'e1',
    name: 'signup_completed',
    occurredAt: new Date().toISOString(),
    subjectKey: 'subject-1',
    properties: { plan: 'pro' },
    jurisdiction: 'US',
    country: 'US',
    builder: 'lovable',
    permittedPurposes: ['product_analytics'],
    ...overrides,
  };
}

describe('PostgresStore (integration)', { skip: !DATABASE_URL }, () => {
  let store: PostgresStore;

  before(async () => {
    const sql = neon(DATABASE_URL!);
    // Apply the schema directly rather than shelling out to the migration runner: the
    // migration is idempotent, and this keeps the test a single process.
    await sql.query(await readFile(path.join(ROOT, 'migrations', '001_init.sql'), 'utf8'));
    store = new PostgresStore(DATABASE_URL!);
    await store.upsertProfile({
      workspaceId: WS,
      builder: 'lovable',
      vertical: 'b2b_saas',
      sizeBucket: '1-100',
      coopEnrolled: false,
    });
  });

  after(async () => {
    if (!DATABASE_URL) return;
    const sql = neon(DATABASE_URL);
    await sql`DELETE FROM events WHERE workspace_id = ${WS}`;
    await sql`DELETE FROM consent_ledger WHERE workspace_id = ${WS}`;
    await sql`DELETE FROM api_keys WHERE workspace_id = ${WS}`;
    await sql`DELETE FROM users WHERE workspace_id = ${WS}`;
    await sql`DELETE FROM workspaces WHERE workspace_id = ${WS}`;
  });

  test('an ingested event and its consent record survive a restart', async () => {
    const anchor = deriveConsentAnchor(IDENTITY, WS, 'alice');

    await store.appendConsent([
      {
        workspaceId: WS,
        subjectKey: anchor,
        purpose: 'product_analytics',
        state: 'granted',
        source: 'explicit_ui',
        recordedAt: '2026-08-08T10:00:00.000Z',
        jurisdiction: 'EU',
        noticeVersion: 'v1',
      },
    ]);

    // Ingest under EU rules, which refuse without that explicit grant — so this event
    // arriving at all is itself evidence the consent record was read back correctly.
    const snapshot = new SubjectConsentSnapshot(await store.consentForSubject(WS, anchor));
    const outcome = ingest(
      {
        workspaceId: WS,
        eventId: 'e_durable',
        name: 'signup_completed',
        occurredAt: '2026-08-08T10:05:00.000Z',
        identifier: 'alice',
        properties: { plan: 'pro' },
        context: { jurisdiction: 'US', builder: 'lovable' },
      },
      { identity: IDENTITY, ledger: snapshot, geo: { country: 'NL' } },
    );
    assert.equal(outcome.accepted, true, 'the stored grant permitted the event under EU rules');
    assert.equal(outcome.accepted === true && outcome.event.jurisdiction, 'EU');
    await store.putEvent(outcome.accepted === true ? outcome.event : event());

    // The restart. A brand new client, holding none of the previous one's state.
    const restarted = new PostgresStore(DATABASE_URL!);

    const metrics = await restarted.metricsFor(WS);
    assert.equal(metrics.total_events, 1, 'the event is still there after a restart');
    assert.equal(metrics.signup_completed, 1);

    const consent = await restarted.consentForSubject(WS, anchor);
    assert.deepEqual(
      consent,
      [{ purpose: 'product_analytics', state: 'granted' }],
      'the consent record is still there after a restart',
    );
  });

  test('the SQL-written chain verifies against the JavaScript definition of it', async () => {
    const anchor = deriveConsentAnchor(IDENTITY, WS, 'bob');
    const records: ConsentRecord[] = (['product_analytics', 'benchmark_contribution'] as const).map(
      (purpose) => ({
        workspaceId: WS,
        subjectKey: anchor,
        purpose,
        state: 'granted',
        source: 'explicit_ui',
        recordedAt: '2026-08-08T11:00:00.000Z',
        jurisdiction: 'EU',
        noticeVersion: 'v1',
      }),
    );

    const entries = await store.appendConsent(records);
    assert.equal(entries.length, 2);
    assert.equal(entries[1]!.prevHash, entries[0]!.hash, 'each entry commits to its predecessor');
    assert.notEqual(entries[0]!.hash, entries[1]!.hash);

    // verifyLedger() recomputes every hash in JavaScript. Passing means the SQL and the JS
    // agree on canonical form — the whole point of the cross-check.
    assert.deepEqual(await store.verifyLedger(), { ok: true });
    assert.equal(await store.ledgerHead(), entries.at(-1)!.hash);
  });

  test('ingest is idempotent on eventId, because the SDK resends', async () => {
    const e = event({ eventId: 'e_dupe', subjectKey: 'subject-dupe' });
    await store.putEvent(e);
    await store.putEvent(e);
    await store.putEvent({ ...e, name: 'something_else' });

    const rows = await store.dailyCounts(WS, 7);
    const dupes = rows.filter((r) => r.name === 'signup_completed' || r.name === 'something_else');
    const total = dupes.reduce((n, r) => n + r.events, 0);
    assert.equal(total, 1, 'the resend was absorbed, not counted twice');
  });

  test('erasure sweeps a subject and reports a real number', async () => {
    await store.putEvent(event({ eventId: 'e_erase_1', subjectKey: 'doomed' }));
    await store.putEvent(event({ eventId: 'e_erase_2', subjectKey: 'doomed' }));
    await store.putEvent(event({ eventId: 'e_erase_3', subjectKey: 'kept' }));

    assert.equal(await store.deleteSubject(WS, 'doomed'), 2);
    assert.equal(await store.deleteSubject(WS, 'doomed'), 0, 'a second sweep finds nothing');
    assert.ok((await store.metricsFor(WS)).total_events! > 0, 'other subjects are untouched');
  });

  test('the retention sweep drops events past the window and keeps the rest', async () => {
    const old = new Date(Date.now() - 500 * 86_400_000).toISOString();
    await store.putEvent(event({ eventId: 'e_ancient', occurredAt: old, subjectKey: 'ancient' }));
    await store.putEvent(event({ eventId: 'e_recent', subjectKey: 'recent' }));

    const before = (await store.metricsFor(WS)).total_events!;
    const removed = await store.enforceRetention(400);

    assert.ok(removed >= 1, 'the 500-day-old event was past a 400-day window');
    const after = (await store.metricsFor(WS)).total_events!;
    assert.equal(after, before - removed);

    // The recent one is still there — a sweep that deleted everything would also satisfy
    // the assertion above, so this is the half that actually pins the behaviour.
    const rows = await store.dailyCounts(WS, 30);
    assert.ok(rows.length > 0, 'recent events survived the sweep');
  });

  test('users and API keys round-trip, and a revoked key stops resolving', async () => {
    await store.createUser({
      userId: 'u_1',
      email: `Test.User+${WS}@Example.com`,
      passwordHash: 'scrypt$fake',
      workspaceId: WS,
      createdAt: new Date().toISOString(),
    });

    const found = await store.userByEmail(`test.user+${WS}@example.com`);
    assert.ok(found, 'email lookup is case-insensitive');
    assert.equal(found.workspaceId, WS);

    await store.insertApiKey({
      keyId: 'k_1',
      workspaceId: WS,
      keyHash: `hash_${WS}`,
      prefix: 'pk_live_abcd1234',
      createdAt: new Date().toISOString(),
      revokedAt: null,
    });

    assert.equal(await store.workspaceForKeyHash(`hash_${WS}`), WS);
    assert.equal(await store.revokeApiKey(WS, 'k_1'), true);
    assert.equal(
      await store.workspaceForKeyHash(`hash_${WS}`),
      null,
      'a revoked key resolves to nothing',
    );
    assert.equal(await store.revokeApiKey(WS, 'k_1'), false, 'revoking twice is not a success');
  });
});
