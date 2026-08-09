/**
 * Postgres driver for the `Store` interface, over Neon's serverless HTTP client.
 *
 * HTTP rather than a TCP pool because the deployment target is Cloudflare Workers, which
 * has no long-lived sockets and no connection pooling across isolates. Each query is one
 * HTTPS request to Neon's edge, which is also why the query count per request matters more
 * here than the query cost — the code below batches where it can and avoids N+1 entirely.
 *
 * The connection string comes from `DATABASE_URL` and is never written down in the repo.
 *
 * ## The consent chain
 *
 * `appendConsent` is the only genuinely delicate query. The ledger is hash-chained, so an
 * append must read the current head and write a row committing to it, atomically — two
 * concurrent appends that both read the same head produce a fork, and a forked legal record
 * cannot be un-forked. Doing that read-modify-write from JavaScript would need a
 * transaction spanning round trips, which the HTTP driver does not offer.
 *
 * So the whole operation is one statement: an advisory lock serialises appenders, the
 * previous head is read in a CTE, and the SHA-256 is computed in SQL over the same
 * canonical field order `hashLedgerEntry()` uses. The two implementations are verified
 * against each other by the integration test — a drift in either would produce a chain that
 * `verifyLedger()` rejects.
 */

import { neon, type NeonQueryFunction } from '@neondatabase/serverless';

import { GENESIS_HASH, hashLedgerEntry, type LedgerEntry } from '../core/consent.ts';
import { cohortKeyString } from '../core/privacy/release-gate.ts';
import type {
  CleanEvent,
  CohortKey,
  ConsentPurpose,
  ConsentRecord,
  ConsentState,
  WorkspaceObservation,
} from '../core/types.ts';
import type {
  ApiKeyRecord,
  DailyCount,
  RedactionFinding,
  Store,
  UserRecord,
  WorkspaceProfile,
} from './store.ts';

/**
 * Advisory lock id for consent appends. Arbitrary but fixed — every appender must ask for
 * the same one or the lock serialises nothing.
 */
const CONSENT_LOCK_ID = 8_140_2026;

export class PostgresStore implements Store {
  readonly #sql: NeonQueryFunction<false, false>;

  constructor(connectionString: string) {
    if (!connectionString) throw new Error('PostgresStore requires a connection string');
    this.#sql = neon(connectionString);
  }

  /* --- workspaces --------------------------------------------------------- */

  async upsertProfile(p: WorkspaceProfile): Promise<void> {
    await this.#sql`
      INSERT INTO workspaces (workspace_id, builder, vertical, size_bucket, coop_enrolled)
      VALUES (${p.workspaceId}, ${p.builder}, ${p.vertical}, ${p.sizeBucket}, ${p.coopEnrolled})
      ON CONFLICT (workspace_id) DO UPDATE SET
        builder = EXCLUDED.builder,
        vertical = EXCLUDED.vertical,
        size_bucket = EXCLUDED.size_bucket,
        coop_enrolled = EXCLUDED.coop_enrolled
    `;
  }

  async workspaceProfile(workspaceId: string): Promise<WorkspaceProfile | null> {
    const rows = (await this.#sql`
      SELECT workspace_id, builder, vertical, size_bucket, coop_enrolled
      FROM workspaces WHERE workspace_id = ${workspaceId}
    `) as Array<Record<string, unknown>>;
    const row = rows[0];
    if (!row) return null;
    return {
      workspaceId: row.workspace_id as string,
      builder: row.builder as WorkspaceProfile['builder'],
      vertical: row.vertical as string,
      sizeBucket: row.size_bucket as WorkspaceProfile['sizeBucket'],
      coopEnrolled: row.coop_enrolled as boolean,
    };
  }

  async hasCoopConsent(workspaceId: string): Promise<boolean> {
    const rows = (await this.#sql`
      SELECT coop_enrolled FROM workspaces WHERE workspace_id = ${workspaceId}
    `) as Array<{ coop_enrolled: boolean }>;
    return rows[0]?.coop_enrolled ?? false;
  }

  /* --- users and keys ----------------------------------------------------- */

  async createUser(u: UserRecord): Promise<void> {
    // The workspace row must exist first — api_keys and users both reference it.
    await this.#sql`
      INSERT INTO workspaces (workspace_id) VALUES (${u.workspaceId})
      ON CONFLICT (workspace_id) DO NOTHING
    `;
    await this.#sql`
      INSERT INTO users (user_id, email, password_hash, workspace_id, created_at)
      VALUES (${u.userId}, ${u.email.toLowerCase()}, ${u.passwordHash}, ${u.workspaceId}, ${u.createdAt})
    `;
  }

  async userByEmail(email: string): Promise<UserRecord | null> {
    const rows = (await this.#sql`
      SELECT user_id, email, password_hash, workspace_id, created_at
      FROM users WHERE lower(email) = ${email.toLowerCase()}
    `) as Array<Record<string, unknown>>;
    return rows[0] ? toUser(rows[0]) : null;
  }

  async userById(userId: string): Promise<UserRecord | null> {
    const rows = (await this.#sql`
      SELECT user_id, email, password_hash, workspace_id, created_at
      FROM users WHERE user_id = ${userId}
    `) as Array<Record<string, unknown>>;
    return rows[0] ? toUser(rows[0]) : null;
  }

  async insertApiKey(k: ApiKeyRecord): Promise<void> {
    await this.#sql`
      INSERT INTO api_keys (key_id, workspace_id, key_hash, prefix, created_at, revoked_at)
      VALUES (${k.keyId}, ${k.workspaceId}, ${k.keyHash}, ${k.prefix}, ${k.createdAt}, ${k.revokedAt})
    `;
  }

  async workspaceForKeyHash(keyHash: string): Promise<string | null> {
    const rows = (await this.#sql`
      SELECT workspace_id FROM api_keys WHERE key_hash = ${keyHash} AND revoked_at IS NULL
    `) as Array<{ workspace_id: string }>;
    return rows[0]?.workspace_id ?? null;
  }

  async apiKeysForWorkspace(workspaceId: string): Promise<ApiKeyRecord[]> {
    const rows = (await this.#sql`
      SELECT key_id, workspace_id, key_hash, prefix, created_at, revoked_at
      FROM api_keys WHERE workspace_id = ${workspaceId} ORDER BY created_at
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      keyId: r.key_id as string,
      workspaceId: r.workspace_id as string,
      keyHash: r.key_hash as string,
      prefix: r.prefix as string,
      createdAt: iso(r.created_at),
      revokedAt: r.revoked_at ? iso(r.revoked_at) : null,
    }));
  }

  async revokeApiKey(workspaceId: string, keyId: string): Promise<boolean> {
    const rows = (await this.#sql`
      UPDATE api_keys SET revoked_at = now()
      WHERE key_id = ${keyId} AND workspace_id = ${workspaceId} AND revoked_at IS NULL
      RETURNING key_id
    `) as Array<{ key_id: string }>;
    return rows.length > 0;
  }

  /* --- consent ledger ----------------------------------------------------- */

  async appendConsent(records: ConsentRecord[]): Promise<LedgerEntry[]> {
    const out: LedgerEntry[] = [];
    for (const r of records) {
      // One statement, so the lock, the head read and the insert cannot be interleaved.
      // `concat_ws(' ', ...)` reproduces the `.join(' ')` in hashLedgerEntry() exactly;
      // every field is NOT NULL, so concat_ws cannot silently drop one and shift the rest.
      const rows = (await this.#sql`
        WITH lock AS (
          SELECT pg_advisory_xact_lock(${CONSENT_LOCK_ID}) AS acquired
        ),
        head AS (
          SELECT
            COALESCE((SELECT max(seq) + 1 FROM consent_ledger), 0) AS seq,
            COALESCE(
              (SELECT hash FROM consent_ledger ORDER BY seq DESC LIMIT 1),
              ${GENESIS_HASH}
            ) AS prev_hash
          FROM lock
        )
        INSERT INTO consent_ledger (
          seq, workspace_id, subject_key, purpose, state, source,
          recorded_at, jurisdiction, notice_version, prev_hash, hash
        )
        SELECT
          head.seq, ${r.workspaceId}, ${r.subjectKey}, ${r.purpose}, ${r.state}, ${r.source},
          ${r.recordedAt}, ${r.jurisdiction}, ${r.noticeVersion}, head.prev_hash,
          encode(sha256(convert_to(concat_ws(' ',
            head.seq, head.prev_hash, ${r.workspaceId}, ${r.subjectKey}, ${r.purpose},
            ${r.state}, ${r.source}, ${r.recordedAt}, ${r.jurisdiction}, ${r.noticeVersion}
          ), 'UTF8')), 'hex')
        FROM head
        RETURNING seq, prev_hash, hash
      `) as Array<{ seq: string | number; prev_hash: string; hash: string }>;

      const row = rows[0]!;
      out.push({
        seq: Number(row.seq),
        record: r,
        prevHash: row.prev_hash,
        hash: row.hash,
      });
    }
    return out;
  }

  async consentForSubject(
    workspaceId: string,
    subjectKey: string,
  ): Promise<Array<{ purpose: ConsentPurpose; state: ConsentState }>> {
    // The latest entry per purpose. DISTINCT ON is the cheap way to say that in Postgres
    // and rides the (workspace_id, subject_key, purpose, seq DESC) index directly.
    const rows = (await this.#sql`
      SELECT DISTINCT ON (purpose) purpose, state
      FROM consent_ledger
      WHERE workspace_id = ${workspaceId} AND subject_key = ${subjectKey}
      ORDER BY purpose, seq DESC
    `) as Array<{ purpose: ConsentPurpose; state: ConsentState }>;
    return rows;
  }

  async ledgerHead(): Promise<string> {
    const rows = (await this.#sql`
      SELECT hash FROM consent_ledger ORDER BY seq DESC LIMIT 1
    `) as Array<{ hash: string }>;
    return rows[0]?.hash ?? GENESIS_HASH;
  }

  async ledgerLength(): Promise<number> {
    const rows = (await this.#sql`SELECT count(*)::int AS n FROM consent_ledger`) as Array<{
      n: number;
    }>;
    return rows[0]?.n ?? 0;
  }

  async verifyLedger(): Promise<{ ok: true } | { ok: false; brokenAt: number }> {
    // Verification is deliberately done in JavaScript, against the same function that
    // writes the in-memory chain. Verifying the SQL with more SQL would only prove the SQL
    // is self-consistent; this proves the row Postgres wrote is the row the application's
    // own definition of the chain says it should be.
    const rows = (await this.#sql`
      SELECT seq, workspace_id, subject_key, purpose, state, source,
             recorded_at, jurisdiction, notice_version, prev_hash, hash
      FROM consent_ledger ORDER BY seq
    `) as Array<Record<string, unknown>>;

    let prevHash = GENESIS_HASH;
    for (const row of rows) {
      const seq = Number(row.seq);
      const record: ConsentRecord = {
        workspaceId: row.workspace_id as string,
        subjectKey: row.subject_key as string,
        purpose: row.purpose as ConsentPurpose,
        state: row.state as ConsentState,
        source: row.source as ConsentRecord['source'],
        recordedAt: row.recorded_at as string,
        jurisdiction: row.jurisdiction as string,
        noticeVersion: row.notice_version as string,
      };
      if (row.prev_hash !== prevHash) return { ok: false, brokenAt: seq };
      if (row.hash !== hashLedgerEntry(seq, record, prevHash)) return { ok: false, brokenAt: seq };
      prevHash = row.hash as string;
    }
    return { ok: true };
  }

  /* --- events ------------------------------------------------------------- */

  async putEvent(e: CleanEvent): Promise<void> {
    // DO NOTHING on conflict is the idempotency guarantee: the SDK re-queues failed
    // batches and will resend them.
    await this.#sql`
      INSERT INTO events (
        workspace_id, event_id, name, occurred_at, subject_key,
        properties, jurisdiction, country, builder, permitted_purposes
      )
      VALUES (
        ${e.workspaceId}, ${e.eventId}, ${e.name}, ${e.occurredAt}, ${e.subjectKey},
        ${JSON.stringify(e.properties)}::jsonb, ${e.jurisdiction}, ${e.country},
        ${e.builder}, ${e.permittedPurposes}
      )
      ON CONFLICT (workspace_id, event_id) DO NOTHING
    `;
  }

  async deleteSubject(workspaceId: string, subjectKey: string): Promise<number> {
    const rows = (await this.#sql`
      DELETE FROM events
      WHERE workspace_id = ${workspaceId} AND subject_key = ${subjectKey}
      RETURNING event_id
    `) as Array<{ event_id: string }>;
    return rows.length;
  }

  async metricsFor(workspaceId: string): Promise<Record<string, number>> {
    const rows = (await this.#sql`
      SELECT name, count(*)::int AS events FROM events
      WHERE workspace_id = ${workspaceId} GROUP BY name
    `) as Array<{ name: string; events: number }>;
    const totals = (await this.#sql`
      SELECT count(*)::int AS total, count(DISTINCT subject_key)::int AS subjects
      FROM events WHERE workspace_id = ${workspaceId}
    `) as Array<{ total: number; subjects: number }>;

    const out: Record<string, number> = {};
    for (const r of rows) out[r.name] = r.events;
    out.distinct_subjects = totals[0]?.subjects ?? 0;
    out.total_events = totals[0]?.total ?? 0;
    return out;
  }

  async dailyCounts(workspaceId: string, days: number): Promise<DailyCount[]> {
    const rows = (await this.#sql`
      SELECT to_char(date_trunc('day', occurred_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
             name,
             count(*)::int AS events,
             count(DISTINCT subject_key)::int AS subjects
      FROM events
      WHERE workspace_id = ${workspaceId}
        AND occurred_at >= now() - make_interval(days => ${days})
      GROUP BY 1, 2
      ORDER BY 1, 2
    `) as Array<{ day: string; name: string; events: number; subjects: number }>;
    return rows;
  }

  async purgeWorkspace(workspaceId: string): Promise<number> {
    const rows = (await this.#sql`
      DELETE FROM events WHERE workspace_id = ${workspaceId} RETURNING event_id
    `) as Array<{ event_id: string }>;
    // api_keys and users cascade from the workspace row. The consent ledger deliberately
    // does not: it is the legal record that a decision was made, and it outlives the
    // account. It holds no direct identifier — only the HMAC anchor.
    await this.#sql`DELETE FROM workspaces WHERE workspace_id = ${workspaceId}`;
    return rows.length;
  }

  async enforceRetention(retentionDays: number): Promise<number> {
    const rows = (await this.#sql`
      DELETE FROM events
      WHERE occurred_at < now() - make_interval(days => ${retentionDays})
      RETURNING event_id
    `) as Array<{ event_id: string }>;
    return rows.length;
  }

  /* --- redaction findings -------------------------------------------------- */

  async recordRedactionFindings(
    workspaceId: string,
    findings: Array<{ key: string; rule: string }>,
  ): Promise<void> {
    if (findings.length === 0) return;

    // Collapse in memory first: one batch commonly trips the same property many times, and
    // this turns 500 upserts into one per distinct (property, rule).
    const counts = new Map<string, { property: string; rule: string; n: number }>();
    for (const f of findings) {
      const id = `${f.key}\u0000${f.rule}`;
      const hit = counts.get(id);
      if (hit) hit.n++;
      else counts.set(id, { property: f.key, rule: f.rule, n: 1 });
    }

    for (const c of counts.values()) {
      await this.#sql`
        INSERT INTO redaction_findings (workspace_id, property, rule, occurrences)
        VALUES (${workspaceId}, ${c.property}, ${c.rule}, ${c.n})
        ON CONFLICT (workspace_id, property, rule) DO UPDATE SET
          occurrences = redaction_findings.occurrences + EXCLUDED.occurrences,
          last_seen = now()
      `;
    }
  }

  async redactionFindings(workspaceId: string): Promise<RedactionFinding[]> {
    const rows = (await this.#sql`
      SELECT property, rule, occurrences, last_seen
      FROM redaction_findings
      WHERE workspace_id = ${workspaceId}
      ORDER BY occurrences DESC, property
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      property: r.property as string,
      rule: r.rule as string,
      occurrences: Number(r.occurrences),
      lastSeen: iso(r.last_seen),
    }));
  }

  /* --- co-op plane (dormant) ---------------------------------------------- */

  async putObservation(o: WorkspaceObservation): Promise<void> {
    await this.#sql`
      INSERT INTO observations (
        workspace_id, cohort_key, metric, value, subject_count, consented_subject_count, period
      )
      VALUES (
        ${o.workspaceId}, ${cohortKeyString(o.cohort)}, ${o.metric}, ${o.value},
        ${o.subjectCount}, ${o.consentedSubjectCount}, ${o.cohort.period}
      )
      ON CONFLICT (workspace_id, cohort_key, metric, period) DO UPDATE SET
        value = EXCLUDED.value,
        subject_count = EXCLUDED.subject_count,
        consented_subject_count = EXCLUDED.consented_subject_count
    `;
  }

  async observationsForCohort(cohort: CohortKey, metric: string): Promise<WorkspaceObservation[]> {
    const rows = (await this.#sql`
      SELECT workspace_id, value, subject_count, consented_subject_count
      FROM observations
      WHERE cohort_key = ${cohortKeyString(cohort)} AND metric = ${metric}
    `) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      workspaceId: r.workspace_id as string,
      cohort,
      metric,
      value: Number(r.value),
      subjectCount: Number(r.subject_count),
      consentedSubjectCount: Number(r.consented_subject_count),
    }));
  }

  async metricValue(workspaceId: string, metric: string): Promise<number | null> {
    const rows = (await this.#sql`
      SELECT value FROM observations
      WHERE workspace_id = ${workspaceId} AND metric = ${metric}
      ORDER BY created_at DESC LIMIT 1
    `) as Array<{ value: number }>;
    return rows[0] ? Number(rows[0].value) : null;
  }
}

function toUser(r: Record<string, unknown>): UserRecord {
  return {
    userId: r.user_id as string,
    email: r.email as string,
    passwordHash: r.password_hash as string,
    workspaceId: r.workspace_id as string,
    createdAt: iso(r.created_at),
  };
}

/** Neon returns timestamptz as a Date; the interface speaks ISO strings throughout. */
function iso(value: unknown): string {
  return value instanceof Date ? value.toISOString() : String(value);
}
