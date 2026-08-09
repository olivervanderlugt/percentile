# Status — mvp/launchable

All six phases of the MVP brief are complete, committed and green. **338 tests passing,
typecheck clean.** Open as PR #3 against `main`. Not merged.

## What is built and reachable

| | |
|---|---|
| **Ingest** | `POST /v1/events` — redact → pseudonymise → consent → persist, idempotent on `eventId` |
| **Consent** | `POST /v1/consent`, `POST /v1/erasure`, `GET /v1/provenance` — hash-chained ledger in Postgres |
| **Metrics** | `GET /v1/insights`, `GET /v1/insights/redactions` |
| **Auth** | signup, login, logout, key regenerate, key revoke, workspace delete |
| **Pages** | `/signup`, `/login`, `/metrics`, `/settings`, plus public `/scan` |
| **MCP** | four tools, verified running over stdio |
| **Storage** | one Neon Postgres behind the `Store` interface; `MemoryStore` for tests |

## What is deliberately not built

- **The benchmark network (product 2) is cut.** Its code — release gate, k-anonymity,
  differential privacy, revenue share — stays in the repo, tested and dormant. Nothing
  writes cohort observations, so `/v1/benchmarks` reads an empty set and always suppresses.
  `get_benchmark` says so honestly rather than returning zeros.
- **ClickHouse and Kafka.** One Postgres instead. See `docs/03-architecture.md` for the
  three things that trade costs.
- **Email verification and password reset.** A forgotten password is currently an
  unrecoverable account. First thing to build next.

## Not verified by the session that built it

- **Nothing is deployed.** `wrangler.toml` and `DEPLOY.md` are written; no account exists,
  no secret is set, nothing has been run. Phase 0's exit criterion — 10 apps sending real
  events — cannot be met until it is.
- **The Postgres integration test has never been run.** It is skipped without
  `DATABASE_URL`, and running it needs a real Neon database. The durability claim is
  written and untested by me.
- **The `.ts`-import behaviour under wrangler's bundler** is inferred from esbuild's
  documented resolver, not from a Cloudflare page. If `wrangler deploy` complains about
  import resolution, that is the reason.

## The contradiction worth resolving

`docs/01-strategy.md` names the benchmark comparison as *the* wedge and explicitly rejects
competing on the dashboard: *"A better dashboard. We will ship a competent one. We will not
win on it."* With product 2 cut, the shipped product is the thing that document says does
not win. `docs/07-roadmap.md` now carries a status note flagging this. Reconciling it is a
founder decision, not a documentation edit.

## Working notes for the next session

- **Check for other sessions before writing.** Four ran against this project on 8 Aug 2026;
  one committed to a shared clone mid-test-run, and a `git checkout` in a shared checkout
  deleted a branch. `git reflog --date=iso` and `ps aux | grep claude` will tell you.
- `/workspace` cannot be created on this Mac — the root volume is read-only. This clone is
  at `~/Claude/Projects/percentile-launchable`.
- `CLAUDE.md` still says *"Work directly on `main`. This repo has no PR requirement"*, which
  contradicts how this branch was built. Worth correcting.
- Backup of the pre-merge state: `~/percentile-premerge.bundle`.
