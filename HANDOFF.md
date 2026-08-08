# Handoff — mvp/launchable

Stopped 8 Aug 2026, mid-brief, at a clean point. Phases 1–3 are done, committed and green.
Phases 4–6 are not started. Nothing is half-built.

## Where the work is

**`/Users/oliverlugt/Claude/Projects/percentile-launchable`**, branch `mvp/launchable`.

This is *not* the clone at `Projects/percentile`. Three other Claude sessions were running
this same brief concurrently and writing to `Projects/percentile`, `Projects/percentile-mvp`
and `Projects/percentile-consent`; one of them committed to the shared tree while this
session's tests were running. This clone was made to get out of the way. Before resuming,
check whether those other branches contain work worth keeping — and ideally run only one
session against a given clone.

`/workspace/percentile` from the brief is not usable: macOS mounts the root volume
read-only, so `/workspace` cannot be created.

## State

```
9079e76  Add signup, login, API keys and rate limiting          (phase 3)
4b26854  Replace the in-memory store with one Postgres database (phase 2)
83fd133  Bind the jurisdiction fix to a geo signal              (phase 1)
98a2e74  Resolve jurisdiction from the request IP               (phase 1b, inherited)
ce43e26  Make the SDK opt-in                                    (phase 1a, inherited)
```

`npm test` → **234 pass, 0 fail**. `npm run typecheck` → clean. Green at every commit.

The two inherited commits came from another session's `fix/consent-and-jurisdiction` branch
and were reviewed, not taken on trust.

## Done

**Phase 1 — consent bugs.** SDK is opt-in: nothing written to or read from `localStorage`,
no identifier, no request, until consent is `granted`; events queue in memory and flush on
grant. Jurisdiction is resolved server-side, stricter-of-both-wins, client value advisory.
Closed the residual the inherited work left: the fix needed a geo database this project
cannot buy, so it now reads the edge platform's own country header (`CF-IPCountry`), which
is free and present on every request. `VULN-11r` deliberately still passes — a deployment
wiring neither signal is still exposed. Dated notes for B3 and B4 in `docs/10`.

**Phase 2 — storage.** One Postgres database via Neon's HTTP driver, behind an unchanged
`Store` interface with `MemoryStore` and `PostgresStore` both implementing it. Plain `.sql`
migrations in `migrations/`, applied by `scripts/migrate.ts`. Retention is a scheduled query
(`npm run retention`) because Postgres has no TTL. `ingest()` stays synchronous and pure —
it takes a `SubjectConsentSnapshot`, so the async boundary sits at the edge.

**Phase 3 — auth.** Signup, login, logout, key regeneration, key revocation, workspace
delete. scrypt passwords, SHA-256 key digests, stateless signed httpOnly cookies, per-key
and per-IP rate limits. Two real bugs found and fixed while testing: `promisify(scrypt)`
silently dropped the cost parameters, and a hash with an empty digest verified against any
password.

## Not done

Phases 4 (deploy config), 5 (dashboard + MCP), 6 (public PII scanner). No PR opened.

## The decision waiting for Ollie

**`node:crypto` `scrypt` is not implemented on Cloudflare Workers** under `nodejs_compat`.
`src/api/password.ts` calls it on every signup and login, so on Workers every auth request
would fail at call time. `src/api/server.ts` also imports `@hono/node-server` statically,
which pulls Node TCP internals into the bundle — that one is trivial to fix.

Everything else audits clean for Workers, including the Neon HTTP driver and the rest of the
`node:crypto` usage (`createHash`, `createHmac`, `hkdfSync`, `randomBytes`, `timingSafeEqual`).

Three ways forward, and this is a product call rather than a technical one:

1. **Swap the password hash** to something Workers supports — `pbkdf2` is in `nodejs_compat`,
   or a WASM Argon2id. Keeps the free, no-card Cloudflare target. Costs a change to auth
   code that is currently tested and working, and `pbkdf2` is a weaker choice than scrypt
   against GPU attack at equivalent cost settings.
2. **Fall back to Dockerfile + Fly.io**, running the existing Node entry point unchanged
   with real scrypt. Zero code change — but the research flagged that Fly.io has at points
   required a card even for free allowances, which would violate the zero-cost constraint.
   Verify before committing.
3. **Split**: static/ingest on Workers, auth on a Node host. More moving parts than an MVP
   should have.

Recommendation: option 1, but it is Ollie's call because it trades a cryptographic choice
against a hosting constraint.

## Free-tier facts

`docs/12-deploy-research.md` — sourced, with confidence markers. The load-bearing one:
**neither Cloudflare nor Neon offers a dollar-denominated hard cap.** Both *fail closed* on
free-tier limits (Cloudflare returns error 1027; Neon suspends compute or blocks writes),
and that protection is a property of staying on the free plan. The only real spend guard is
never adding a payment method. Cloudflare's "budget alerts" are email-only and do not stop
anything — they must not be described as a cap.

Anything marked `unverified` in that document — including "no credit card required for
Cloudflare Workers", which could not be confirmed on Cloudflare's own developer docs — needs
checking before it goes into `DEPLOY.md` as fact.

## Next steps

1. Decide the Workers-vs-Fly question above.
2. Phase 4: `wrangler.toml`, `.env.example`, `DEPLOY.md`, spend-guard section. Facts are
   already gathered in `docs/12`. **Write only — do not deploy, create accounts or set
   secrets.**
3. Phase 5: four server-rendered pages, no build step, one stylesheet. Verify the MCP
   server's four tools; `get_benchmark` must say honestly that the co-op is cut rather than
   return zeros.
4. Phase 6: public PII scanner, only if 1–5 are green.
5. One PR from `mvp/launchable`. Do not merge.

## Constraints that still bind

Zero cost, no card, no paid dependency. Do not deploy, create accounts, or touch secrets.
Never commit to `main`, never force-push. `npm test` and `npm run typecheck` green at every
phase. `test/adversarial.test.ts`: `VULN-*` tests pass *because an attack works* — read the
header before touching it, and never make one pass by weakening it.

Note `CLAUDE.md` says "Work directly on `main`. This repo has no PR requirement", which
contradicts the brief. The brief was followed. That line is worth correcting so the next
session does not inherit the conflict.
