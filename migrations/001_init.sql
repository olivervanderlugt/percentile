-- 001_init.sql — the whole MVP schema in one Postgres database.
--
-- docs/03-architecture.md describes ClickHouse for events and Postgres for the ledger.
-- That split earns its keep at billions of rows; at the volumes the first hundred apps
-- produce it buys nothing and costs a second system to operate. One database, Neon free
-- tier. The store interface is unchanged, so the split remains a driver swap later.
--
-- Conventions:
--   * Timestamps are `timestamptz`. Everything is stored and compared in UTC.
--   * Identifiers are text, not uuid — they are already opaque strings from HMAC output
--     and generated ids, and forcing them through uuid buys nothing.
--   * No ON DELETE CASCADE to the ledger. Consent entries outlive the workspace on
--     purpose: the legal record of a decision must survive the deletion of the account
--     that prompted it.

CREATE TABLE IF NOT EXISTS workspaces (
  workspace_id   text PRIMARY KEY,
  builder        text        NOT NULL DEFAULT 'unknown',
  vertical       text        NOT NULL DEFAULT 'unknown',
  size_bucket    text        NOT NULL DEFAULT '1-100',
  -- Co-op enrolment. Off by default and left off: product 2 is cut. The column stays so
  -- the dormant co-op code keeps compiling and testing against a real schema.
  coop_enrolled  boolean     NOT NULL DEFAULT false,
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
  user_id       text PRIMARY KEY,
  -- Stored lower-cased by the application; the unique index is what actually prevents two
  -- accounts differing only in case.
  email         text        NOT NULL,
  password_hash text        NOT NULL,
  workspace_id  text        NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS users_email_key ON users (lower(email));

CREATE TABLE IF NOT EXISTS api_keys (
  key_id       text PRIMARY KEY,
  workspace_id text        NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  -- SHA-256 of the key. The key itself is shown once at creation and never stored, so a
  -- dump of this table does not yield a working credential.
  key_hash     text        NOT NULL UNIQUE,
  prefix       text        NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  revoked_at   timestamptz
);

CREATE INDEX IF NOT EXISTS api_keys_workspace_idx ON api_keys (workspace_id);

-- The consent ledger. Append-only and hash-chained: every row commits to its predecessor's
-- hash, so the chain can be replayed and proven un-tampered.
--
-- `seq` is a plain bigint rather than a sequence because the hash chain requires a dense,
-- gapless ordering — a Postgres sequence gives neither under concurrency or rollback. The
-- application takes an advisory lock and computes the next seq inside the same statement.
CREATE TABLE IF NOT EXISTS consent_ledger (
  seq            bigint PRIMARY KEY,
  workspace_id   text        NOT NULL,
  subject_key    text        NOT NULL,
  purpose        text        NOT NULL,
  state          text        NOT NULL,
  source         text        NOT NULL,
  recorded_at    text        NOT NULL,  -- the exact string that was hashed, not a timestamptz
  jurisdiction   text        NOT NULL,
  notice_version text        NOT NULL,
  prev_hash      text        NOT NULL,
  hash           text        NOT NULL
);

-- The lookup ingest does on every event: current state of one subject's purposes.
CREATE INDEX IF NOT EXISTS consent_subject_idx
  ON consent_ledger (workspace_id, subject_key, purpose, seq DESC);

CREATE TABLE IF NOT EXISTS events (
  workspace_id       text        NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  event_id           text        NOT NULL,
  name               text        NOT NULL,
  occurred_at        timestamptz NOT NULL,
  subject_key        text        NOT NULL,
  properties         jsonb       NOT NULL DEFAULT '{}'::jsonb,
  jurisdiction       text        NOT NULL,
  country            text,
  builder            text        NOT NULL DEFAULT 'unknown',
  permitted_purposes text[]      NOT NULL DEFAULT '{}',
  ingested_at        timestamptz NOT NULL DEFAULT now(),
  -- Idempotency is a correctness requirement, not an optimisation: the SDK re-queues a
  -- failed batch and will resend it, and a double-counted funnel is a wrong answer.
  PRIMARY KEY (workspace_id, event_id)
);

-- Serves both dashboard windows (7d, 30d) and the retention sweep.
CREATE INDEX IF NOT EXISTS events_workspace_time_idx ON events (workspace_id, occurred_at DESC);
-- Serves erasure, which sweeps every rotating subject key in the retention window.
CREATE INDEX IF NOT EXISTS events_subject_idx ON events (workspace_id, subject_key);
-- Serves the global retention sweep across all workspaces.
CREATE INDEX IF NOT EXISTS events_occurred_idx ON events (occurred_at);

-- Co-op plane. Dormant — nothing writes here in the MVP — but kept so the release gate,
-- k-anonymity and revenue-share code stay live against a real schema.
CREATE TABLE IF NOT EXISTS observations (
  workspace_id            text        NOT NULL,
  cohort_key              text        NOT NULL,
  metric                  text        NOT NULL,
  value                   double precision NOT NULL,
  subject_count           integer     NOT NULL DEFAULT 0,
  consented_subject_count integer     NOT NULL DEFAULT 0,
  period                  text        NOT NULL,
  created_at              timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, cohort_key, metric, period)
);

CREATE INDEX IF NOT EXISTS observations_cohort_idx ON observations (cohort_key, metric);
