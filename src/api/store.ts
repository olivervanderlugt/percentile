/**
 * The storage interface, and the in-memory driver that satisfies it.
 *
 * `docs/03-architecture.md` describes a ClickHouse + Kafka + Postgres tier. That is the
 * someday shape; the MVP runs on one Postgres database (see `postgres-store.ts`), which is
 * enough for the event volumes the first hundred apps produce and costs nothing on Neon's
 * free tier. The interface below is what both drivers implement, so the someday shape stays
 * a driver change rather than a rewrite — which was the original point of this file.
 *
 * ## Why every method is async
 *
 * `MemoryStore` used to be synchronous, and a synchronous interface cannot be satisfied by
 * anything that crosses a network. Making the contract async is not a concession to
 * Postgres — it is what the interface always had to be to keep its promise. The in-memory
 * driver simply resolves immediately.
 *
 * ## What is deliberately NOT here
 *
 * The co-op observation methods (`putObservation`, `observationsForCohort`, `metricValue`)
 * remain on the interface and remain implemented, because the co-op code stays live and
 * tested. They are not built on and are not reachable from the UI.
 */

import type {
  BuilderTag,
  CleanEvent,
  CohortKey,
  ConsentPurpose,
  ConsentRecord,
  ConsentState,
  SizeBucket,
  WorkspaceObservation,
} from '../core/types.ts';
import { cohortKeyString } from '../core/privacy/release-gate.ts';
import { GENESIS_HASH, hashLedgerEntry, type LedgerEntry } from '../core/consent.ts';

export interface WorkspaceProfile {
  workspaceId: string;
  builder: BuilderTag;
  vertical: string;
  sizeBucket: SizeBucket;
  /** Whether the workspace has signed the co-op addendum. Off by default. */
  coopEnrolled: boolean;
}

/** A user account. One user owns exactly one workspace in the MVP — no teams, no roles. */
export interface UserRecord {
  userId: string;
  email: string;
  /** scrypt output, encoded by `src/api/password.ts`. Never the password itself. */
  passwordHash: string;
  workspaceId: string;
  createdAt: string;
}

/** An issued API key. The key itself is never stored — only its SHA-256 digest. */
export interface ApiKeyRecord {
  keyId: string;
  workspaceId: string;
  /** SHA-256 of the full key string. */
  keyHash: string;
  /** `pk_live_a1b2c3d4` — enough to recognise a key in a log without it being usable. */
  prefix: string;
  createdAt: string;
  revokedAt: string | null;
}

/**
 * A property whose value tripped a redaction rule. Note what is absent: the value itself.
 * Redaction destroys it before persistence, and storing it here to make a prettier report
 * would recreate the breach the redactor exists to prevent.
 */
export interface RedactionFinding {
  property: string;
  rule: string;
  occurrences: number;
  lastSeen: string;
}

/** Counts for the dashboard, bucketed by day so a 7- and 30-day window are both cheap. */
export interface DailyCount {
  day: string;
  name: string;
  events: number;
  subjects: number;
}

export interface Store {
  /* --- workspaces and auth ------------------------------------------------ */
  upsertProfile(profile: WorkspaceProfile): Promise<void>;
  workspaceProfile(workspaceId: string): Promise<WorkspaceProfile | null>;
  hasCoopConsent(workspaceId: string): Promise<boolean>;

  createUser(user: UserRecord): Promise<void>;
  userByEmail(email: string): Promise<UserRecord | null>;
  userById(userId: string): Promise<UserRecord | null>;

  insertApiKey(key: ApiKeyRecord): Promise<void>;
  /** Resolve a presented key to its workspace. Returns null for unknown or revoked keys. */
  workspaceForKeyHash(keyHash: string): Promise<string | null>;
  apiKeysForWorkspace(workspaceId: string): Promise<ApiKeyRecord[]>;
  revokeApiKey(workspaceId: string, keyId: string): Promise<boolean>;

  /* --- consent ledger ----------------------------------------------------- */
  /**
   * Append hash-chained entries. The driver is responsible for doing this under a lock
   * strong enough that two concurrent appends cannot claim the same sequence number — the
   * chain is the legal record and a fork in it is unrecoverable.
   */
  appendConsent(records: ConsentRecord[]): Promise<LedgerEntry[]>;
  /** Current state of one subject's purposes. The only read `ingest()` needs. */
  consentForSubject(
    workspaceId: string,
    subjectKey: string,
  ): Promise<Array<{ purpose: ConsentPurpose; state: ConsentState }>>;
  ledgerHead(): Promise<string>;
  ledgerLength(): Promise<number>;
  verifyLedger(): Promise<{ ok: true } | { ok: false; brokenAt: number }>;

  /* --- events ------------------------------------------------------------- */
  putEvent(event: CleanEvent): Promise<void>;
  deleteSubject(workspaceId: string, subjectKey: string): Promise<number>;
  metricsFor(workspaceId: string): Promise<Record<string, number>>;
  /** Per-day counts within the last `days`, for the dashboard's windows. */
  dailyCounts(workspaceId: string, days: number): Promise<DailyCount[]>;
  /** Delete everything belonging to a workspace. Backs "delete everything" in settings. */
  purgeWorkspace(workspaceId: string): Promise<number>;
  /** Drop events older than the retention window. Returns rows removed. */
  enforceRetention(retentionDays: number): Promise<number>;

  /* --- redaction findings -------------------------------------------------- */
  /** Record that these property/rule pairs tripped the redactor. Names only, never values. */
  recordRedactionFindings(
    workspaceId: string,
    findings: Array<{ key: string; rule: string }>,
  ): Promise<void>;
  /** What this workspace is leaking, for `check_pii_leaks` and the settings page. */
  redactionFindings(workspaceId: string): Promise<RedactionFinding[]>;

  /* --- co-op plane (dormant, kept working) -------------------------------- */
  putObservation(o: WorkspaceObservation): Promise<void>;
  observationsForCohort(cohort: CohortKey, metric: string): Promise<WorkspaceObservation[]>;
  metricValue(workspaceId: string, metric: string): Promise<number | null>;
}

/** Day key in UTC, matching the `date_trunc('day', ...)` the Postgres driver groups on. */
function dayOf(iso: string): string {
  return new Date(iso).toISOString().slice(0, 10);
}

export class MemoryStore implements Store {
  #events = new Map<string, CleanEvent[]>();
  #profiles = new Map<string, WorkspaceProfile>();
  #observations = new Map<string, WorkspaceObservation[]>();
  #users = new Map<string, UserRecord>();
  #keys = new Map<string, ApiKeyRecord>();
  #consent: LedgerEntry[] = [];
  #consentCurrent = new Map<string, LedgerEntry>();
  #redactions = new Map<string, Map<string, RedactionFinding>>();

  async upsertProfile(profile: WorkspaceProfile): Promise<void> {
    this.#profiles.set(profile.workspaceId, profile);
  }

  async workspaceProfile(workspaceId: string): Promise<WorkspaceProfile | null> {
    return this.#profiles.get(workspaceId) ?? null;
  }

  async hasCoopConsent(workspaceId: string): Promise<boolean> {
    return this.#profiles.get(workspaceId)?.coopEnrolled ?? false;
  }

  async createUser(user: UserRecord): Promise<void> {
    this.#users.set(user.email.toLowerCase(), user);
  }

  async userByEmail(email: string): Promise<UserRecord | null> {
    return this.#users.get(email.toLowerCase()) ?? null;
  }

  async userById(userId: string): Promise<UserRecord | null> {
    for (const u of this.#users.values()) if (u.userId === userId) return u;
    return null;
  }

  async insertApiKey(key: ApiKeyRecord): Promise<void> {
    this.#keys.set(key.keyId, key);
  }

  async workspaceForKeyHash(keyHash: string): Promise<string | null> {
    for (const k of this.#keys.values()) {
      if (k.keyHash === keyHash && !k.revokedAt) return k.workspaceId;
    }
    return null;
  }

  async apiKeysForWorkspace(workspaceId: string): Promise<ApiKeyRecord[]> {
    return [...this.#keys.values()].filter((k) => k.workspaceId === workspaceId);
  }

  async revokeApiKey(workspaceId: string, keyId: string): Promise<boolean> {
    const key = this.#keys.get(keyId);
    if (!key || key.workspaceId !== workspaceId || key.revokedAt) return false;
    key.revokedAt = new Date().toISOString();
    return true;
  }

  async appendConsent(records: ConsentRecord[]): Promise<LedgerEntry[]> {
    const out: LedgerEntry[] = [];
    for (const record of records) {
      const prevHash = this.#consent.at(-1)?.hash ?? GENESIS_HASH;
      const seq = this.#consent.length;
      const entry: LedgerEntry = {
        seq,
        record,
        prevHash,
        hash: hashLedgerEntry(seq, record, prevHash),
      };
      this.#consent.push(entry);
      this.#consentCurrent.set(
        `${record.workspaceId} ${record.subjectKey} ${record.purpose}`,
        entry,
      );
      out.push(entry);
    }
    return out;
  }

  async consentForSubject(
    workspaceId: string,
    subjectKey: string,
  ): Promise<Array<{ purpose: ConsentPurpose; state: ConsentState }>> {
    const out: Array<{ purpose: ConsentPurpose; state: ConsentState }> = [];
    for (const [key, entry] of this.#consentCurrent) {
      if (key.startsWith(`${workspaceId} ${subjectKey} `)) {
        out.push({ purpose: entry.record.purpose, state: entry.record.state });
      }
    }
    return out;
  }

  async ledgerHead(): Promise<string> {
    return this.#consent.at(-1)?.hash ?? GENESIS_HASH;
  }

  async ledgerLength(): Promise<number> {
    return this.#consent.length;
  }

  async verifyLedger(): Promise<{ ok: true } | { ok: false; brokenAt: number }> {
    let prevHash = GENESIS_HASH;
    for (const entry of this.#consent) {
      if (entry.prevHash !== prevHash) return { ok: false, brokenAt: entry.seq };
      if (entry.hash !== hashLedgerEntry(entry.seq, entry.record, entry.prevHash)) {
        return { ok: false, brokenAt: entry.seq };
      }
      prevHash = entry.hash;
    }
    return { ok: true };
  }

  async putEvent(event: CleanEvent): Promise<void> {
    const bucket = this.#events.get(event.workspaceId) ?? [];
    // Idempotent ingest: the SDK retries on network failure and must not double-count.
    if (bucket.some((e) => e.eventId === event.eventId)) return;
    bucket.push(event);
    this.#events.set(event.workspaceId, bucket);
  }

  /** Returns rows removed, so the erasure endpoint can report a real number. */
  async deleteSubject(workspaceId: string, subjectKey: string): Promise<number> {
    const bucket = this.#events.get(workspaceId);
    if (!bucket) return 0;
    const before = bucket.length;
    this.#events.set(
      workspaceId,
      bucket.filter((e) => e.subjectKey !== subjectKey),
    );
    return before - (this.#events.get(workspaceId)?.length ?? 0);
  }

  async metricsFor(workspaceId: string): Promise<Record<string, number>> {
    const bucket = this.#events.get(workspaceId) ?? [];
    const byName: Record<string, number> = {};
    const subjects = new Set<string>();
    for (const e of bucket) {
      byName[e.name] = (byName[e.name] ?? 0) + 1;
      subjects.add(e.subjectKey);
    }
    return { ...byName, distinct_subjects: subjects.size, total_events: bucket.length };
  }

  async dailyCounts(workspaceId: string, days: number): Promise<DailyCount[]> {
    const cutoff = Date.now() - days * 86_400_000;
    const grouped = new Map<string, { events: number; subjects: Set<string> }>();
    for (const e of this.#events.get(workspaceId) ?? []) {
      if (Date.parse(e.occurredAt) < cutoff) continue;
      const key = `${dayOf(e.occurredAt)} ${e.name}`;
      const cell = grouped.get(key) ?? { events: 0, subjects: new Set<string>() };
      cell.events++;
      cell.subjects.add(e.subjectKey);
      grouped.set(key, cell);
    }
    return [...grouped.entries()]
      .map(([key, cell]) => {
        const [day, name] = key.split(' ');
        return { day: day!, name: name!, events: cell.events, subjects: cell.subjects.size };
      })
      .sort((a, b) => (a.day === b.day ? a.name.localeCompare(b.name) : a.day.localeCompare(b.day)));
  }

  async purgeWorkspace(workspaceId: string): Promise<number> {
    const removed = this.#events.get(workspaceId)?.length ?? 0;
    this.#events.delete(workspaceId);
    this.#redactions.delete(workspaceId);
    this.#profiles.delete(workspaceId);
    for (const [id, key] of this.#keys) if (key.workspaceId === workspaceId) this.#keys.delete(id);
    return removed;
  }

  async enforceRetention(retentionDays: number): Promise<number> {
    const cutoff = Date.now() - retentionDays * 86_400_000;
    let removed = 0;
    for (const [workspaceId, bucket] of this.#events) {
      const kept = bucket.filter((e) => Date.parse(e.occurredAt) >= cutoff);
      removed += bucket.length - kept.length;
      this.#events.set(workspaceId, kept);
    }
    return removed;
  }

  async recordRedactionFindings(
    workspaceId: string,
    findings: Array<{ key: string; rule: string }>,
  ): Promise<void> {
    const bucket = this.#redactions.get(workspaceId) ?? new Map<string, RedactionFinding>();
    const now = new Date().toISOString();
    for (const f of findings) {
      const id = `${f.key}\u0000${f.rule}`;
      const existing = bucket.get(id);
      if (existing) {
        existing.occurrences++;
        existing.lastSeen = now;
      } else {
        bucket.set(id, { property: f.key, rule: f.rule, occurrences: 1, lastSeen: now });
      }
    }
    this.#redactions.set(workspaceId, bucket);
  }

  async redactionFindings(workspaceId: string): Promise<RedactionFinding[]> {
    return [...(this.#redactions.get(workspaceId)?.values() ?? [])].sort(
      (a, b) => b.occurrences - a.occurrences,
    );
  }

  async putObservation(o: WorkspaceObservation): Promise<void> {
    const key = `${cohortKeyString(o.cohort)}::${o.metric}`;
    const list = this.#observations.get(key) ?? [];
    list.push(o);
    this.#observations.set(key, list);
  }

  async observationsForCohort(cohort: CohortKey, metric: string): Promise<WorkspaceObservation[]> {
    return this.#observations.get(`${cohortKeyString(cohort)}::${metric}`) ?? [];
  }

  async metricValue(workspaceId: string, metric: string): Promise<number | null> {
    for (const list of this.#observations.values()) {
      const hit = list.find((o) => o.workspaceId === workspaceId && o.metric === metric);
      if (hit) return hit.value;
    }
    return null;
  }
}
