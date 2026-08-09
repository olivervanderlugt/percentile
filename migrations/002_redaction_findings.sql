-- 002_redaction_findings.sql
--
-- Redaction findings, aggregated per workspace.
--
-- `/v1/events` already returns the findings for the batch it just processed, but nothing
-- kept them, so `check_pii_leaks` — the MCP tool a coding agent calls to ask "is my
-- generated code leaking personal data" — had no endpoint to read and 404'd against a real
-- server. This is the table that fixes that.
--
-- What is stored is deliberately thin: the property NAME that tripped a rule, the rule, a
-- count, and when it was last seen. **Never the value.** The whole point of redaction is
-- that the leaked value is destroyed before persistence; writing it into a findings table
-- to make a nicer report would recreate the breach this system exists to prevent, and put
-- it somewhere with a longer retention than the events themselves.
--
-- Aggregated rather than append-only because the question is "which of my properties leak",
-- not "when did each individual leak happen". One row per (workspace, property, rule) also
-- bounds the table by the app's schema size rather than by its traffic.

CREATE TABLE IF NOT EXISTS redaction_findings (
  workspace_id text        NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  property     text        NOT NULL,
  rule         text        NOT NULL,
  occurrences  bigint      NOT NULL DEFAULT 0,
  first_seen   timestamptz NOT NULL DEFAULT now(),
  last_seen    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, property, rule)
);

CREATE INDEX IF NOT EXISTS redaction_findings_workspace_idx
  ON redaction_findings (workspace_id, last_seen DESC);
