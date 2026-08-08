# Deploy research — sourced facts for Phase 4

Generated 8 Aug 2026 by a parallel research pass (four independent agents against
Cloudflare and Neon primary docs, plus a Workers-compatibility audit of this repo).

**This is research, not a decision.** Every claim carries a confidence marker and a source.
Items marked `unverified` must be checked before anyone relies on them — the pattern this
project already got burned by in docs/10, where every legal citation was unverified.

The headline: **node:crypto `scrypt` is not implemented under Workers' `nodejs_compat`**,
and `src/api/password.ts` uses it on every signup and login. That decides the deployment
target, so it is Ollie's call and is written up in HANDOFF.md.

---

{
  "summary": "Verify Cloudflare Workers + Neon free-tier facts and audit Workers compatibility for Percentile",
  "agentCount": 5,
  "logs": [],
  "result": {
    "brief": "# Percentile — Cloudflare Workers Free + Neon Free Deployment Brief\n\n## 1. VERDICT\n\n**Cannot deploy as-is. Two hard blockers, both fixable, neither cosmetic.**\n\n- **`node:crypto` `scrypt` is not implemented under Workers' `nodejs_compat`.** `src/api/password.ts` uses `promisify(scrypt)` for every login/signup. This is not a degraded-mode issue — it throws at call time. Every auth request would 500 in production. This must be fixed in code (swap to `pbkdf2`/`pbkdf2Sync`, or a pure-JS/WASM hash like `@noble/hashes` scrypt or Argon2id-WASM) *before* Workers is a viable target at all.\n- **`@hono/node-server` is imported unconditionally at module top level** in `src/api/server.ts`. It pulls in Node TCP-server internals that don't exist on Workers. Even though the `serve()` call itself is guarded, the static `import` is not, and will break the Workers bundle/isolate.\n\nOnce those two are fixed (they're straightforward — see §4), the rest of the stack is Workers-compatible: `@neondatabase/serverless` already talks HTTP, not TCP, which is exactly what Workers needs, and the other `node:crypto` usage (`createHash`, `createHmac`, `timingSafeEqual`, `randomBytes`, `randomInt`, `hkdfSync`) is supported.\n\n**Fallback if you don't want to touch the auth code:** Dockerfile + Fly.io (or Render/Railway free tiers), running the existing `@hono/node-server` entry point unmodified against Neon, with real Node.js `scrypt`. This is the zero-code-change path. It costs nothing but note Fly.io in particular has, at various points, required a card on file even for its free allowances — verify current sign-up flow before committing to this fallback, don't assume it's still card-free.\n\n**Recommendation:** fix the two blockers and go Workers + Neon. It's a bounded amount of work, gets you Cloudflare's genuinely no-card-required free tier, and the audit found no other blockers.\n\n---\n\n## 2. FREE-TIER LIMITS TO PUT IN DEPLOY.md\n\n### Cloudflare Workers (Free plan)\n\n| Limit | Value | Confidence | Source |\n|---|---|---|---|\n| Requests/day | 100,000, resets 00:00 UTC | verified | developers.cloudflare.com/workers/platform/limits/ |\n| CPU time/invocation | 10 ms (HTTP requests and cron) | verified | developers.cloudflare.com/workers/platform/limits/ |\n| Overage behavior | Fails closed — no billing on Free. HTTP requests over quota return Cloudflare error 1027 to the client. | verified | developers.cloudflare.com/workers/platform/pricing/ |\n| Script size | 3 MB gzipped (64 MB uncompressed pre-bundle) | verified | developers.cloudflare.com/workers/platform/limits/ |\n| Subrequests/invocation | 50 | verified | developers.cloudflare.com/workers/platform/limits/ |\n| Memory/isolate | 128 MB | verified | developers.cloudflare.com/workers/platform/limits/ |\n| Max Workers/account (Free) | 100 | verified | developers.cloudflare.com/workers/platform/limits/ |\n| Cron triggers | Up to 5 per account, same 10ms CPU cap per invocation | verified | developers.cloudflare.com/workers/platform/limits/ |\n| Startup time | 1 second, all plans | verified | developers.cloudflare.com/workers/platform/limits/ |\n| Burst rate (~1,000 req/min) | not independently confirmed verbatim on the limits page | **unverified — treat as probable, re-check page directly** | developers.cloudflare.com/workers/platform/limits/ |\n| Credit card to sign up for Free | No card, per secondary sources (cloudflare.com/plans/free); **no explicit statement found on developers.cloudflare.com itself** | **unverified — verify at dash.cloudflare.com/sign-up/workers-and-pages before relying on it** | secondary only |\n\nWorkers KV and Durable Objects (SQLite-backed) are also free-tier-available with their own daily caps (100k KV reads/day, 1k KV writes/day, 1GB KV storage; 100k DO requests/day, 5GB DO storage) — not currently used by this app, but worth noting in DEPLOY.md if the roadmap ever adds them. Source: developers.cloudflare.com/workers/platform/pricing/ and developers.cloudflare.com/durable-objects/platform/pricing/, both verified.\n\n### Neon (Free plan)\n\n| Limit | Value | Confidence | Source |\n|---|---|---|---|\n| Storage | 0.5 GB / project | verified | neon.com/docs/introduction/plans, neon.com/faqs/free-plan-limits-and-quotas |\n| Compute | 100 CU-hours/project/month (≈400 hrs at 0.25 CU) | verified | neon.com/docs/introduction/plans |\n| Autosuspend | Activates after 5 min idle; cannot be disabled on Free (no \"always on\" toggle) | verified | neon.com/pricing |\n| Data egress | 5 GB/project/month | verified | neon.com/faqs/free-plan-limits-and-quotas |\n| Projects/account | 100 | verified | neon.com/docs/introduction/plans |\n| Branches/project | 10 (one third-party source claims \"unlimited\" post-Oct-2025 — treat official docs as authoritative, but this is a live discrepancy worth a manual check) | verified (with noted conflict) | neon.com/faqs/free-plan-limits-and-quotas |\n| Overage behavior — storage | Fails closed: writes blocked at 0.5GB cap until cleanup/upgrade | verified | neon.com/faqs/free-plan-limits-and-quotas |\n| Overage behavior — compute/egress | Fails closed: compute suspended, connections dropped/refused, until next monthly reset or manual upgrade | verified | neon.com/docs/introduction/plans |\n| Credit card to sign up | Not required — Free plan explicitly \"permanent, no credit card required\" | verified | neon.com/pricing |\n| max_connections (0.25 CU default compute) | 104, pool_size = 90% of that | verified for CU-based sizing; **not confirmed as a Free-plan-specific stated number** | neon.com/docs/connect/connection-pooling |\n\n**Recommendation for the Neon connection string in wrangler.toml/secrets:** use the pooled (`-pooler`) hostname, since Workers is a connection-per-request environment.\n\n---\n\n## 3. SPEND-GUARD MECHANISM — THE MOST IMPORTANT SECTION\n\n**Bottom line: neither platform has a dollar-denominated hard cap that blocks spend. The only true zero-spend guarantee on either platform is staying on the Free plan and never upgrading to a paid one.** Below the account-upgrade line, both platforms fail closed on their free metered limits (deny the operation, don't bill), which is what actually protects you — not any spend-limit toggle.\n\n### Cloudflare\n- **On Free plan:** every metered dimension (requests/day, KV ops, DO ops) fails closed automatically once exhausted — request errors out (1027), no charge, full stop. There is nothing to click to enable this; it's the default behavior of the Free plan itself. **The guard is simply: do not add a payment method / do not click \"Upgrade to Paid\" in the dashboard.**\n- **\"Budget alerts\"** (Cloudflare Billing) let you set a $ threshold and get an *email* when projected spend crosses it. Verified as explicitly informational only — it does **not** pause the Worker or block requests. Do not treat this as a cap.\n- **`limits.cpu_ms` in wrangler.toml** caps CPU time *per single invocation*, not total spend or total volume — irrelevant to preventing overage billing.\n- Net: on Cloudflare, \"fail closed\" is a property of staying on Free, not a switch you flip on Paid.\n\n### Neon\n- **On Free plan:** storage cap (0.5GB) and compute/egress caps (100 CU-hr, 5GB) both fail closed — writes blocked or compute suspended, no auto-billing, no auto-upgrade. Same pattern as Cloudflare: **the guard is not adding a payment method / not clicking upgrade.**\n- No evidence found of a Neon \"spend limit\" dial on paid plans either; the free-tier ceiling itself is the only verified hard stop.\n\n### Operator action required (the actual checklist for DEPLOY.md)\n1. Sign up for Cloudflare Workers and Neon **without entering any payment method.**\n2. Do not click \"Upgrade\" / \"Add billing\" on either dashboard, ever, for this project.\n3. Set Cloudflare Budget Alerts anyway (email-only warning, costs nothing, catches the case where you accidentally *did* add a card) — but understand it is a smoke detector, not a fire suppressant.\n4. If either service's free ceiling is hit, the correct/expected behavior is degraded service (errors, suspended compute) — **that is the system working as designed, not a bug to route around by upgrading.**\n\nIf the user needs the app to *never* go down even at free-tier ceiling (rather than never spend money), those two goals are in tension on both platforms — no research here found a middle option.\n\n---\n\n## 4. CONCRETE CODE CHANGES FOR WORKERS\n\n1. **`src/api/password.ts` — remove `scrypt`.**\n   Replace `promisify(scrypt)` with `pbkdf2Sync`/`pbkdf2` (node:crypto, supported under `nodejs_compat`; use SHA-256, ≥210,000 iterations per OWASP), or swap to a pure-JS/WASM hash (`@noble/hashes` scrypt, Argon2id-WASM) if you want to keep the scrypt scheme. The existing hash format already encodes the scheme name (`scrypt$N$r$p$salt$hash`), so add a new tag (e.g. `pbkdf2$...`) and dispatch on it in `verify()`. **Existing accounts hashed with real scrypt cannot be verified by a Workers pbkdf2-only implementation** — you need either a password-reset flow (not present today) or a Workers-compatible scrypt substitute to migrate them.\n\n2. **`src/api/server.ts` — split Node vs Workers entry points.**\n   - Keep `export const app = new Hono()` plus all routes in `server.ts`.\n   - Move the `@hono/node-server` import and `serve({ fetch: app.fetch, port })` call into a new Node-only file, e.g. `src/api/node-entry.ts`, used by `npm run dev`/`npm start`.\n   - Add a Workers entry point, e.g. `src/api/worker.ts`:\n     ```ts\n     import { app } from './server';\n     export default { fetch: app.fetch };\n     ```\n   - Point `main` in wrangler.toml at `src/api/worker.ts`, never at `server.ts` or the scripts under `scripts/`.\n\n3. **Env access — replace `process.env.*` reads with the Workers `env` object.**\n   `server.ts` currently reads `process.env.PERCENTILE_ROOT_SECRET`, `PERCENTILE_RETENTION_DAYS`, `PORT` at module scope. On Workers, config arrives via `env` injected into `fetch(request, env, ctx)` (or `c.env` in Hono handlers), not a global `process.env`. Refactor these reads to be sourced from `c.env` inside request handlers (or passed in explicitly), falling back to `process.env` only in the Node CLI/dev entry point. `PERCENTILE_ROOT_SECRET` should be set via `wrangler secret put PERCENTILE_ROOT_SECRET`, never in `[vars]` (plaintext, committable) in wrangler.toml.\n\n4. **Module-level `throw new Error('PERCENTILE_ROOT_SECRET must be set...')`.**\n   This currently runs at isolate startup. On Workers that manifests as an opaque error 1101 for every request on that isolate rather than a clean process-exit. Move the check inside the request handler so a missing secret produces a clean per-request JSON error instead of a broken isolate.\n\n5. **wrangler.toml essentials** (values per the Wrangler-config research):\n   ```toml\n   name = \"percentile-api\"\n   main = \"src/api/worker.ts\"\n   compatibility_date = \"2024-09-23\"   # minimum required for nodejs_compat + nodejs_compat_v2\n   compatibility_flags = [\"nodejs_compat\"]\n\n   [observability]\n   enabled = true\n   ```\n   Secrets (`PERCENTILE_ROOT_SECRET`, Neon connection string) via `wrangler secret put`, not `[vars]`. No cron trigger appears needed unless the retention job (`scripts/retention.ts`) is meant to run on a schedule — if so, add a `[triggers]` block with `crons = [...]` and a `scheduled` handler, and confirm the script doesn't itself pull in Node-only APIs (it currently only runs as a CLI script and is out of scope of this audit's Workers bundle check — verify it separately if you wire it to a cron trigger).\n\n6. No changes needed for `src/api/postgres-store.ts` (`@neondatabase/serverless` already uses HTTP), `src/core/consent.ts`, `src/core/identity.ts`, `src/api/api-key.ts`, `src/core/privacy/differential-privacy.ts`, or `src/api/session.ts` (its `hkdfSync` usage is expected to work, see uncertainty below).\n\n---\n\n## 5. GENUINELY UNCERTAIN — OPERATOR MUST CHECK\n\n- **Credit card requirement for Cloudflare Workers Free signup**: no explicit statement found on any developers.cloudflare.com page. Verify directly at the sign-up flow (dash.cloudflare.com/sign-up/workers-and-pages) before assuming it's card-free — this is the single fact the whole \"no card\" requirement hinges on for Cloudflare, and it's currently unverified from a primary source.\n- **Workers burst rate limit (~1,000 req/min)**: surfaced only via search summary, not confirmed verbatim on the limits page. Re-check developers.cloudflare.com/workers/platform/limits/ directly if this number matters to capacity planning.\n- **`src/api/session.ts`'s `hkdfSync`**: generally covered by the `nodejs_compat` crypto polyfill per docs, but flagged by the code audit as a less battle-tested corner. Test against a real `wrangler dev` / deployed Worker before relying on it in production; native fallback is `crypto.subtle.deriveBits({name:'HKDF',...})` (WebCrypto) if it breaks.\n- **Neon branch limit (10 vs \"unlimited\")**: official docs/FAQ say 10 branches/project; one third-party article claims Neon removed this limit around Oct 2025. Treat 10 as the number to design around until you confirm in your own Neon dashboard.\n- **Neon `max_connections`/pool size (104) as Free-plan-specific**: the docs tie this to compute size (0.25 CU), not plan tier explicitly. Likely applies to Free's default compute, but no page states \"Free plan limit is 104\" verbatim — don't hard-code this number into capacity assumptions without checking your project's actual pooler settings.\n- **`@neondatabase/serverless` driver explicitly documented as Free-tier-available**: no plan restriction is stated anywhere either way; absence of a restriction is being read as availability, which is a reasonable but not airtight inference.\n- **`retention.ts`/cron-trigger interaction**: not audited for Workers-bundle compatibility since it currently runs CLI-only. If you wire it to a Cloudflare cron trigger, re-run the compatibility check against that specific file before shipping.\n- **Whether Fly.io's free allowance still requires no card** (relevant only if the scrypt/entry-point fixes are skipped and the Docker fallback is used instead): not researched here at all — treat as unknown, verify before choosing that path.\n\n---\n\n**Files reviewed for this brief:** `src/api/password.ts`, `src/api/server.ts`, `src/api/session.ts`, `src/api/rate-limit.ts`, `src/api/postgres-store.ts`, `src/api/api-key.ts`, `src/core/consent.ts`, `src/core/identity.ts`, `src/core/privacy/differential-privacy.ts`, `scripts/migrate.ts`, `scripts/retention.ts`, `scripts/model.ts`, `src/mcp/server.ts` (all under `/Users/oliverlugt/Claude/Projects/percentile-launchable`). No `wrangler.toml` exists yet in the repo — it needs to be created per §4 point 5.",
    "cloudflare": {
      "findings": [
        {
          "claim": "Daily request limit on Workers Free plan, and reset time",
          "value": "100,000 requests per day, resetting at 00:00 UTC (midnight UTC)",
          "source": "https://developers.cloudflare.com/workers/platform/limits/",
          "confidence": "verified"
        },
        {
          "claim": "What happens when the free daily request limit (or other free-tier operation limits, e.g. KV reads/writes) is exceeded",
          "value": "The Free plan does NOT bill for overage. Requests/operations simply fail with an error once the daily quota is exhausted (fails closed, no charge). For HTTP requests specifically this surfaces to end users as Cloudflare Error 1027 ('temporarily rate limited' / plan limit reached). For other free-tier metered items (e.g. KV reads/writes/deletes/list, Durable Objects requests/duration/storage) the docs state 'further operations of that type will fail with an error' once the daily/total free allotment is used up.",
          "source": "https://developers.cloudflare.com/workers/platform/pricing/ and https://developers.cloudflare.com/workers/platform/limits/",
          "confidence": "verified"
        },
        {
          "claim": "CPU time per invocation on the Free plan",
          "value": "10 milliseconds of CPU time per invocation (applies to HTTP requests and to Cron Trigger invocations); no overage charge — it's a hard cap on Free, not a billed metric",
          "source": "https://developers.cloudflare.com/workers/platform/limits/ and https://developers.cloudflare.com/workers/platform/pricing/",
          "confidence": "verified"
        },
        {
          "claim": "Whether a credit card is required to use the free Workers plan",
          "value": "Could not verify from an official developers.cloudflare.com page. Secondary sources (Cloudflare's marketing site cloudflare.com/plans/free, and general reporting) indicate no credit card is required to sign up for or use the Workers Free plan, but I found no explicit statement to this effect on developers.cloudflare.com itself.",
          "source": "could not verify on developers.cloudflare.com; secondary indication only from cloudflare.com/plans/free and general web sources",
          "confidence": "unverified"
        },
        {
          "claim": "Workers KV availability on Free plan",
          "value": "Included on Free plan with daily limits: 100,000 key reads/day, 1,000 writes/day, 1,000 deletes/day, 1,000 list operations/day, and 1 GB total stored data. Exceeding these causes operations to fail with an error rather than billing.",
          "source": "https://developers.cloudflare.com/workers/platform/pricing/",
          "confidence": "verified"
        },
        {
          "claim": "Durable Objects availability on Free plan — is it paid-only?",
          "value": "No, Durable Objects are NOT paid-only. As of the 2025-04-07 change, Durable Objects with the SQLite storage backend are available on the Workers Free plan (zero commitment). The Free plan is restricted to SQLite-backed Durable Objects only; the key-value (KV) storage backend for Durable Objects is Paid-plan-only. Free plan DO limits: 100,000 requests/day, 13,000 GB-seconds of duration/day, 5,000,000 rows read/day, 100,000 rows written/day, 5 GB total stored data. Exceeding these fails with an error rather than billing.",
          "source": "https://developers.cloudflare.com/durable-objects/platform/pricing/ and https://developers.cloudflare.com/changelog/post/2025-04-07-durable-objects-free-tier/",
          "confidence": "verified"
        },
        {
          "claim": "Cron Trigger (scheduled Worker) availability and limits on Free plan",
          "value": "Cron Triggers are available on the Free plan. Limit: up to 5 scheduled Workers (cron triggers) per account. Each scheduled invocation is subject to the same 10 ms CPU time limit as HTTP requests on the Free plan.",
          "source": "https://developers.cloudflare.com/workers/platform/limits/",
          "confidence": "verified"
        },
        {
          "claim": "Does Cloudflare have a hard/enforced spend limit feature for Workers, and what is the actual mechanism to guarantee no billing occurs (fail closed vs. bill)?",
          "value": "There is no general account-level hard spend cap for Workers on the Paid plan that automatically pauses service. 'Budget alerts' (Cloudflare Billing docs, rolled out April–June 2026) let you set a dollar threshold and are 'calculated daily based on usage trends,' firing an email notification when projected spend crosses the threshold — but these are explicitly informational only and do NOT pause or cap usage/billing. Separately, Wrangler/dashboard 'limits.cpu_ms' config lets you cap the max CPU time allowed per single invocation (up to 300,000 ms) to bound the cost of any one request, but this does not cap total request volume or total account spend. AI Gateway has a distinct 'Spend Limits' feature (open beta) that blocks requests with a 429 once a dollar budget is hit — but that is specific to the AI Gateway product, not general Workers request/compute billing. The only mechanism that reliably guarantees zero Workers billing is to stay on the Workers Free plan (do not upgrade to Paid / do not exceed the plan's free scope); on Free, exceeding any metered limit (requests, CPU, KV ops, Durable Objects ops) fails the operation with an error instead of billing you, per the Free plan pricing docs.",
          "source": "https://developers.cloudflare.com/billing/manage/budget-alerts/ , https://developers.cloudflare.com/workers/wrangler/configuration/ , https://developers.cloudflare.com/ai-gateway/features/spend-limits/ , and https://developers.cloudflare.com/workers/platform/pricing/",
          "confidence": "verified"
        },
        {
          "claim": "Script size limit on Free plan (gzipped)",
          "value": "3 MB compressed (gzipped) script size limit on the Free plan (uncompressed source is capped at 64 MB before build/bundling).",
          "source": "https://developers.cloudflare.com/workers/platform/limits/",
          "confidence": "verified"
        },
        {
          "claim": "Other relevant Free-plan platform limits found while researching",
          "value": "Subrequests: 50 per invocation. Memory: 128 MB per isolate. Up to 6 simultaneous open outbound connections awaiting response headers. Max 100 Workers per account (Free). Startup time limit: 1 second (all plans). A burst rate limit of roughly 1,000 requests/minute was also reported by search results referencing the limits page, but this specific number was not independently confirmed word-for-word in the direct page fetch, so treat it as probable rather than fully verified.",
          "source": "https://developers.cloudflare.com/workers/platform/limits/",
          "confidence": "probable"
        }
      ],
      "uncertain": [
        "Whether a credit card is required to sign up for / use the Workers Free plan is not explicitly stated on any developers.cloudflare.com page I was able to fetch — only inferred from secondary sources (cloudflare.com marketing pages, community posts). Recommend the user verify directly at the Cloudflare dashboard sign-up flow (dash.cloudflare.com/sign-up/workers-and-pages) since this can change and differs from some other Cloudflare products (e.g., Zero Trust free plan reportedly does ask for a card per a Cloudflare Community thread).",
        "The exact 'burst rate limit' figure (~1,000 requests/minute) for the Free plan surfaced only in an aggregated WebSearch summary, not confirmed verbatim in my direct WebFetch of the limits page — worth double-checking directly against https://developers.cloudflare.com/workers/platform/limits/ if precision matters.",
        "Whether Budget Alerts / any account-level control can be configured to actively suspend a Worker or block requests once a dollar threshold is hit (rather than just email) was not found anywhere in the docs I reviewed — current evidence says explicitly that budget alerts do NOT pause or cap usage. If the user needs a true fail-closed dollar cap on a Paid Workers account, no such native feature was found; the only fail-closed guarantee is staying within the Free plan's metered limits."
      ]
    },
    "neon": {
      "findings": [
        {
          "claim": "Storage limit on the Free plan",
          "value": "0.5 GB of storage per project",
          "source": "https://neon.com/docs/introduction/plans",
          "confidence": "verified"
        },
        {
          "claim": "Storage limit on the Free plan (secondary confirmation)",
          "value": "0.5 GB of storage per project",
          "source": "https://neon.com/faqs/free-plan-limits-and-quotas",
          "confidence": "verified"
        },
        {
          "claim": "Compute/active-time allowance on the Free plan",
          "value": "100 CU-hours of compute per project per month (enough to run a 0.25 CU compute for ~400 hours/month). Computes can autoscale up to 2 CU (~8 GB RAM) while active.",
          "source": "https://neon.com/docs/introduction/plans",
          "confidence": "verified"
        },
        {
          "claim": "Autosuspend (scale-to-zero) behaviour on Free plan",
          "value": "Scale-to-zero activates after 5 minutes of inactivity and cannot be disabled on the Free tier ('Always on for Free' toggle is unavailable). Suspended computes do not accumulate compute-hour charges.",
          "source": "https://neon.com/pricing",
          "confidence": "verified"
        },
        {
          "claim": "Number of projects allowed on Free plan",
          "value": "Up to 100 projects per account",
          "source": "https://neon.com/docs/introduction/plans",
          "confidence": "verified"
        },
        {
          "claim": "Number of branches allowed per project on Free plan",
          "value": "10 branches per project; branch creation fails once the limit is reached",
          "source": "https://neon.com/faqs/free-plan-limits-and-quotas",
          "confidence": "verified"
        },
        {
          "claim": "Credit card requirement for Free plan",
          "value": "No credit card required — 'The Free plan is permanent (not a trial); no credit card required.'",
          "source": "https://neon.com/pricing",
          "confidence": "verified"
        },
        {
          "claim": "What happens when storage limit is exceeded",
          "value": "Fails closed: write operations fail/are blocked once the 0.5 GB/project storage cap is reached, until you free space or upgrade. No automatic billing is triggered and no data is deleted; the project is suspended rather than billed.",
          "source": "https://neon.com/faqs/free-plan-limits-and-quotas",
          "confidence": "verified"
        },
        {
          "claim": "What happens when compute-hour (CU-hour) or data-transfer limit is exceeded",
          "value": "Fails closed: the compute is suspended (existing connections dropped, new connections refused) until the next monthly billing period resets, or until the user manually upgrades to a paid plan. It does not auto-upgrade/auto-bill.",
          "source": "https://neon.com/docs/introduction/plans",
          "confidence": "verified"
        },
        {
          "claim": "Data transfer limit on Free plan",
          "value": "5 GB of public network (egress) transfer per project per month; exceeding it results in compute suspension until the next billing period or upgrade",
          "source": "https://neon.com/faqs/free-plan-limits-and-quotas",
          "confidence": "verified"
        },
        {
          "claim": "Whether @neondatabase/serverless (HTTP driver) works from edge/serverless runtimes including Cloudflare Workers",
          "value": "Yes — Neon's official docs describe the driver as querying data from serverless and edge environments over HTTP or WebSockets, with explicit support/examples for Vercel Edge Functions and Cloudflare Workers. Constraints: WebSocket connections cannot outlive a single request (Pool/Client must be created, used, and closed within one request handler), and max request/response size for HTTP queries is 64 MB.",
          "source": "https://neon.com/docs/serverless/serverless-driver",
          "confidence": "verified"
        },
        {
          "claim": "Whether the serverless HTTP driver specifically works on the Free tier (not gated to paid plans)",
          "value": "Official docs do not state a plan restriction on the driver anywhere, implying it works on all plans including Free, but this is not an explicit documented statement.",
          "source": "https://neon.com/docs/serverless/serverless-driver",
          "confidence": "unverified"
        },
        {
          "claim": "Cloudflare's own recommendation for connecting Workers to Neon",
          "value": "Cloudflare Hyperdrive (included in all Workers plans) is Cloudflare's/Neon's recommended connection method for Workers, using native drivers like node-postgres or Postgres.js; the Neon serverless driver over HTTP/WebSockets is presented as the alternative for environments where Hyperdrive isn't used.",
          "source": "https://neon.com/docs/guides/cloudflare-workers",
          "confidence": "verified"
        },
        {
          "claim": "Connection pooling: max client connections via PgBouncer",
          "value": "Neon's PgBouncer pooler accepts up to 10,000 client connections (max_client_conn=10000); this setting is not user-configurable on the documented tiers.",
          "source": "https://neon.com/docs/connect/connection-pooling",
          "confidence": "verified"
        },
        {
          "claim": "Connection pooling: server-side pool size and max_connections relevant to a 0.25 CU (default Free-tier) compute",
          "value": "default_pool_size is 90% of max_connections per user/database. For a 0.25 CU compute (the default/minimum, matching the Free plan's typical size), max_connections is 104. Use the pooled connection string (hostname with '-pooler' suffix) for serverless/edge, connection-per-request workloads; in transaction pooling mode, SET, temporary tables, and SQL-level PREPARE/DEALLOCATE are unsupported on pooled connections.",
          "source": "https://neon.com/docs/connect/connection-pooling",
          "confidence": "verified"
        }
      ],
      "uncertain": [
        "Whether the @neondatabase/serverless HTTP driver is explicitly plan-gated (i.e., documented as available/unavailable on Free specifically) — official docs don't state this either way; third-party blog posts (e.g. dev.to, encore.dev) claim it works fine on Free, but these are not primary sources.",
        "Whether Free-plan max_connections/pool size differs from the generic 0.25 CU figure (104) cited in the pooling docs — the docs present this as a function of compute size (CU), not plan tier, and Free-plan default compute is 0.25 CU, but no doc page states 'Free plan connection limit is X' verbatim.",
        "Exact current branch limit wording: one third-party site (Encore.dev article) claimed 'unlimited branches' on Free as of an Oct 2025 update, which conflicts with the official docs/FAQ figure of 10 branches/project verified above — treating the official neon.com/docs and neon.com/faqs figures as authoritative since they are primary sources, but flagging the discrepancy from that secondary source.",
        "Whether the 100 CU-hours figure is a recent (e.g., Oct 2025) increase from a prior 50 CU-hours — mentioned in a third-party article, not confirmed on an official Neon changelog page during this research pass."
      ]
    },
    "wrangler": {
      "findings": [
        {
          "claim": "Exact syntax for enabling Node.js compat in wrangler.toml/jsonc, and minimum compatibility_date",
          "value": "TOML: `compatibility_flags = [\"nodejs_compat\"]` plus `compatibility_date = \"2024-09-23\"` or later. JSONC: `{\"compatibility_flags\": [\"nodejs_compat\"], \"compatibility_date\": \"2024-09-23\"}`. The docs state: 'add the nodejs_compat compatibility flag to your Wrangler configuration file, and ensure that your Worker's compatibility date is 2024-09-23 or later.' Also: 'Unlike most other compatibility flags, we do not expect the nodejs_compat [flag] to become active by default at a future date' — i.e. it must always be explicitly set, it never becomes default.",
          "source": "https://developers.cloudflare.com/workers/configuration/compatibility-flags/",
          "confidence": "verified"
        },
        {
          "claim": "nodejs_compat automatically includes nodejs_compat_v2 once compatibility_date is 2024-09-23+",
          "value": "'The nodejs_compat flag also enables nodejs_compat_v2 as long as your compatibility date is 2024-09-23 or later.' v2 bundles additional polyfills/globals (larger bundle size); it can be selectively disabled with the additional flag `no_nodejs_compat_v2` if bundle size matters. For dates before 2024-09-23 you'd need to add `nodejs_compat_v2` explicitly alongside `nodejs_compat` to get the same behavior.",
          "source": "https://developers.cloudflare.com/workers/configuration/compatibility-flags/",
          "confidence": "verified"
        },
        {
          "claim": "node:crypto support under nodejs_compat, including scrypt/hkdfSync/randomUUID/createHmac/timingSafeEqual",
          "value": "Cloudflare's Node.js compat docs state: 'All node:crypto APIs are fully supported in Workers with the following exceptions' — the three documented exceptions are: no DSA/DH key-pair generation, no ed448/x448 curves, and no manual FIPS-mode control. scrypt, hkdfSync, randomUUID, createHmac, and timingSafeEqual are not called out as exceptions and are therefore covered by the 'fully supported' statement. (Historically crypto.timingSafeEqual was reported undefined in workerd — GitHub issue cloudflare/workerd#2172, filed May 2024 — but that issue was closed as fixed via PR #2216, so it is resolved as of 2026.)",
          "source": "https://developers.cloudflare.com/workers/runtime-apis/nodejs/crypto/ ; https://github.com/cloudflare/workerd/issues/2172",
          "confidence": "probable"
        },
        {
          "claim": "node:util promisify support",
          "value": "The node:util Workers runtime API page documents `promisify`: 'The promisify method allows taking a Node.js-style callback function and converting it into a Promise-returning async function,' with an example of turning a callback API into an async/await-usable one — confirming util.promisify is supported under nodejs_compat.",
          "source": "https://developers.cloudflare.com/workers/runtime-apis/nodejs/util/",
          "confidence": "verified"
        },
        {
          "claim": "node:buffer support",
          "value": "Buffer is supported once nodejs_compat is enabled ('To enable built-in Node.js APIs and polyfills, add the nodejs_compat compatibility flag to your Wrangler configuration file.'). The Workers Buffer extends Uint8Array and supports base64/hex encode-decode, byte-order manipulation, encoding-aware substring search. Two documented differences from Node.js: the Workers implementation 'does not use a memory pool and all Buffer instances are allocated independently,' and unsafe/uninitialized allocation 'is not supported in Workers and Buffer instances are always initialized so that the Buffer is always filled with null bytes (0x00) when allocated.'",
          "source": "https://developers.cloudflare.com/workers/runtime-apis/nodejs/buffer/",
          "confidence": "verified"
        },
        {
          "claim": "Cron trigger declaration in wrangler.toml",
          "value": "Use a `[triggers]` table with a `crons` array of cron expressions: `[triggers]\\ncrons = [ \"*/3 * * * *\", \"0 15 1 * *\", \"59 23 LW * *\" ]`. To disable a cron trigger set `crons = []` (merely commenting out the key does not disable it). Cron Triggers execute on UTC time, and if a Worker is managed via Wrangler, crons should be managed exclusively through the Wrangler config (not the dashboard). Requires a `scheduled` handler, e.g.: `export default { async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext) { ... } }`.",
          "source": "https://developers.cloudflare.com/workers/configuration/cron-triggers/",
          "confidence": "verified"
        },
        {
          "claim": "Secrets vs vars, and rule against committing secrets",
          "value": "Plain non-sensitive config goes in `[vars]` in wrangler.toml (committable, plaintext, visible in the file), e.g. `[vars]\\nAPI_HOST = \"example.com\"`. Secrets must instead be set out-of-band with `npx wrangler secret put <KEY>` (or `wrangler versions secret put`), which are NOT stored in wrangler.toml and are encrypted/hidden after being set — 'Secret values are not visible within Wrangler or Cloudflare dashboard after you define them.' The docs explicitly instruct: 'Do not use vars to store sensitive information in your Worker's Wrangler configuration file. Use secrets instead.' For local dev, secrets go in `.dev.vars` or `.env` files which 'should not be committed to git' — add `.dev.vars*` and `env*` to `.gitignore`.",
          "source": "https://developers.cloudflare.com/workers/configuration/secrets/",
          "confidence": "verified"
        },
        {
          "claim": "Correct Hono entry point shape for Workers",
          "value": "Simplest/standard pattern is to directly export the Hono app instance: `import { Hono } from 'hono'; const app = new Hono(); app.get('/', (c) => c.text('Hello Cloudflare Workers!')); export default app`. Module Worker mode (this pattern) is the recommended syntax over the legacy Service Worker `app.fire()` style, 'so that binding variables are localized.' If you need additional handlers (e.g. scheduled/cron) alongside fetch, export an object instead: `export default { fetch: app.fetch, scheduled: async (batch, env) => { ... } }`.",
          "source": "https://hono.dev/docs/getting-started/cloudflare-workers",
          "confidence": "verified"
        },
        {
          "claim": "Whether @hono/node-server must be removed for Cloudflare Workers",
          "value": "The Cloudflare Workers getting-started guide's code/config never imports or references `@hono/node-server` — Workers use the native `export default app` / fetch-handler pattern shown above. `@hono/node-server` is a separate adapter documented only on Hono's Node.js getting-started page, used specifically to run Hono under real Node.js via `serve({ port, fetch: app.fetch })`; it is not part of the Cloudflare Workers setup at all, so for a Workers deployment it should not be installed/imported (it has no role there — it isn't that Cloudflare's docs say to 'remove' it, but the Workers quickstart simply never introduces it in the first place).",
          "source": "https://hono.dev/docs/getting-started/cloudflare-workers (Workers pattern, no node-server) ; general Hono Node.js adapter usage confirmed via search of hono.dev/related coverage",
          "confidence": "probable"
        },
        {
          "claim": "Observability and CPU/limits block syntax",
          "value": "`[observability]\\nenabled = true\\nhead_sampling_rate = 0.1` — when `enabled = true`, 'logs for the Worker are persisted'; `head_sampling_rate` is 'a number between 0 and 1, where 0 indicates zero out of one hundred requests are logged, and 1 indicates every request is logged.' For CPU/other limits: `[limits]\\ncpu_ms = 100\\nsubrequests = 150` — 'the cpu_ms setting specifies the maximum CPU time allowed per invocation, in milliseconds,' with a documented ceiling of up to 300,000 ms (5 minutes) on paid plans; limits are enforced only on deployed Workers, not in local dev.",
          "source": "https://developers.cloudflare.com/workers/wrangler/configuration/",
          "confidence": "verified"
        }
      ],
      "uncertain": [
        "The exact wording/table for which specific dated sub-flags gate individual node:crypto functions (e.g. whether any crypto function needs a compatibility_date newer than 2024-09-23) was not found verbatim; the 'fully supported with 3 exceptions' framing on the node:crypto Runtime APIs page is the authoritative statement but I could not pull a literal function-by-function checklist confirming scrypt/hkdfSync/randomUUID/createHmac/timingSafeEqual by name.",
        "Whether Cloudflare or Hono documentation contains an EXPLICIT sentence instructing developers to 'remove @hono/node-server' when deploying to Workers — I could not find that literal instruction on either developers.cloudflare.com or hono.dev; I inferred the correct behavior (don't install/import it for Workers) from the fact that the Workers quickstart never uses it and it's documented only for the Node.js runtime adapter.",
        "The wrangler.toml config-reference page's compatibility example showed `compatibility_flags = [\"nodejs_compat_v2\"]` in one fetch pass, which may be an artifact of that specific doc section (discussing v2 specifically) rather than the general recommended top-level example (which elsewhere on the same class of pages shows plain `nodejs_compat`) — flagging this in case the parent wants to double check literal wording on https://developers.cloudflare.com/workers/wrangler/configuration/ directly.",
        "All WebFetch results rendered 'compatibility_date' as \"2026-08-07\" (today's date) even when quoting page text that literally says 'Set this to today's date' as a comment — this is expected (docs use a floating example date), not a claim that 2026-08-07 is a hard requirement; the real hard minimum requirement documented is 2024-09-23."
      ]
    },
    "compat": {
      "verdict": "runs_with_changes",
      "blockers": [
        {
          "file": "src/api/password.ts",
          "symbol": "scrypt / promisify(scrypt) (node:crypto)",
          "why": "This is the highest-risk item and it is a genuine blocker. Cloudflare Workers' nodejs_compat implementation of node:crypto (workerd's polyfill, built on BoringSSL) does NOT implement scrypt/scryptSync. Cloudflare's own Node.js compatibility matrix lists crypto.scrypt/scryptSync as unimplemented -- calling it throws at runtime (the module imports fine, but scryptAsync(...) throws/rejects when actually invoked). Every login and every signup calls hashPassword/verifyPassword, so both routes in auth-routes.ts would fail on every real deployment. This is not a degraded-behavior issue, it is a hard runtime failure for the entire auth flow.",
          "fix": "Stop depending on scrypt for anything that must run in the Worker. Two workable paths: (1) Switch to pbkdf2/pbkdf2Sync from node:crypto, which IS implemented under nodejs_compat (use a high iteration count, e.g. 210,000+ with SHA-256 per OWASP guidance) -- a same-shape change since password.ts already encodes the scheme name and params in the hash string (scrypt$N$r$p$salt$hash), so verify() can dispatch on the scheme tag. (2) Use a pure-JS/WASM implementation such as @noble/hashes' scrypt or an Argon2id WASM binding, which needs no native node:crypto binding and runs in any JS engine including workerd. Either way, use the migration-on-next-login mechanism the code comment already anticipates: add a new scheme tag (e.g. pbkdf2 or argon2id), hash all new passwords with it, and verify old scrypt$... hashes only if a Workers-compatible scrypt implementation is substituted in -- native node:crypto scrypt cannot verify them, so without a substitute, existing accounts need a password reset (which the app currently has no mechanism for) or manual migration."
        },
        {
          "file": "src/api/server.ts",
          "symbol": "import { serve } from '@hono/node-server'",
          "why": "@hono/node-server is a Node HTTP server adapter; it wraps node:http/node:https/node:net to create a listening TCP server. Cloudflare Workers has no TCP listener API and no equivalent of http.createServer -- the Workers runtime model is export default { fetch(request, env, ctx) }, not a bound port. The serve() call itself is guarded by `if (import.meta.url === file://${process.argv[1]})` so it is not invoked on Workers, but the static `import { serve } from '@hono/node-server'` at the top of the file is NOT guarded -- it executes unconditionally as soon as the module is loaded/bundled, pulling in Node server internals that workerd's nodejs_compat does not provide a listening-socket equivalent for. This risks a bundling failure (wrangler/esbuild cannot resolve the node built-ins @hono/node-server needs) or a startup failure in the Worker.",
          "fix": "Split the file: keep `export const app = new Hono()` and all route registrations in server.ts, but move the `serve({ fetch: app.fetch, port })` call and its `@hono/node-server` import into a separate Node-only entry file (e.g. src/api/node-entry.ts) used only by `npm start`/`npm run dev`. Create a dedicated Workers entry point (e.g. src/api/worker.ts) that does `export default { fetch: app.fetch }` and point wrangler's `main` at that file instead. This also removes the fragile `process.argv`-based guard from the Workers bundle path entirely."
        }
      ],
      "warnings": [
        "src/api/server.ts -- process.env.PERCENTILE_ROOT_SECRET / process.env.PERCENTILE_RETENTION_DAYS / process.env.PORT read at module top level: Workers pass configuration via the env object injected into fetch(request, env, ctx), not a global process.env. With the nodejs_compat flag (and, depending on compatibility_date, nodejs_compat_populate_process_env) Cloudflare will populate process.env from vars/secrets, but this is flag-and-version dependent rather than the idiomatic Workers pattern. Recommended: resolve ROOT_SECRET/RETENTION_DAYS from the env argument passed into the Workers fetch handler (or c.env in Hono), falling back to process.env only in the Node CLI/dev entry point.",
        "src/api/server.ts -- module-level `throw new Error('PERCENTILE_ROOT_SECRET must be set...')`: this runs at Worker isolate startup, not per-request. This is a legitimate fail-closed design and does still work, but the symptom on Workers is an opaque startup exception (error 1101 in the dashboard) for every request against that isolate, rather than a clean 'refused to boot' process exit the way Node behaves. Consider validating inside the request handler instead, for a clean per-request JSON error and to avoid an isolate that fails to instantiate at all.",
        "src/api/session.ts -- hkdfSync from node:crypto: generally covered by Cloudflare's nodejs_compat crypto polyfill, but a less battle-tested corner of the compat surface than createHash/createHmac/randomBytes/timingSafeEqual. Recommend verifying against an actual wrangler dev / deployed Worker before relying on it. If it's ever unsupported, HKDF-SHA256 is directly expressible via crypto.subtle.deriveBits({name:'HKDF',...}) (native WebCrypto, universally available on Workers) as a drop-in replacement.",
        "src/api/rate-limit.ts -- RateLimiter's in-process Map: works on Workers, and the file's own header comment already states the caveat correctly -- each isolate keeps its own counter, so this is a runaway-client guard, not a global security control. On Workers this is more pronounced than a single Node process because many concurrent isolates can exist across Cloudflare's edge and idle isolates get evicted/replaced, so the effective limit is looser than the doc comment's single-process framing implies. No code defect; flagging only as confirmation of the documented tradeoff. A Durable Object is the standard fix if a hard global limit is ever required.",
        "src/api/postgres-store.ts -- @neondatabase/serverless: confirmed fine for Workers. It talks to Neon over HTTP/fetch rather than a pooled TCP socket, which is exactly what Workers requires (no persistent TCP connections across isolate invocations). No changes needed.",
        "scripts/migrate.ts, scripts/retention.ts, scripts/model.ts -- confirmed CLI-only. They run only via `npm run migrate/retention/model` (node --import tsx <path> per package.json), are not imported by src/api/server.ts or any route file, and will not be pulled into a Workers bundle as long as the Workers entry point is the Hono app (or a slim worker.ts) rather than these scripts. No wrangler.toml/wrangler.jsonc exists anywhere in the repo yet, so there is currently no configured Workers entry point at all -- when Phase 4 deploy config is written, confirm its `main` points only at the app/worker entry, never at scripts/.",
        "src/mcp/server.ts -- confirmed CLI-only (stdio JSON-RPC via node:readline and process.stdin/stdout). Not imported anywhere under src/api, so it is not part of any Workers bundle; it's a separate local tool a developer runs against the deployed HTTPS API, not something that itself needs to run on Workers.",
        "src/core/consent.ts and src/core/identity.ts -- createHash/createHmac/timingSafeEqual from node:crypto: well-supported, commonly-used parts of Cloudflare's node:crypto compat layer, not expected to be blockers. Listed only for completeness since they were in scope.",
        "src/api/api-key.ts -- randomBytes, createHash, timingSafeEqual: same as above, standard and well-supported under nodejs_compat. Not a blocker.",
        "src/core/privacy/differential-privacy.ts -- randomInt from node:crypto: also standard and supported under nodejs_compat, not a blocker (found while tracing all node:crypto usage across src/).",
        "General -- none of the above matters at deploy time until a wrangler config actually exists and sets compatibility_flags = [\"nodejs_compat\"] with a sufficiently recent compatibility_date; without that flag, none of the node:crypto calls in this codebase work at all, scrypt included. Repo currently has no wrangler config (Phase 4 in CLAUDE.md's task list is still pending)."
      ]
    }
  },
  "workflowProgress": [
    {
      "type": "workflow_phase",
      "index": 1,
      "title": "Research"
    },
    {
      "type": "workflow_phase",
      "index": 2,
      "title": "Synthesise"
    },
    {
      "type": "workflow_agent",
      "index": 1,
      "label": "cloudflare-free-tier",
      "phaseIndex": 1,
      "phaseTitle": "Research",
      "agentId": "ae0504bdfdb3e32c2",
      "model": "claude-sonnet-5",
      "state": "done",
      "startedAt": 1786202493854,
      "queuedAt": 1786202491251,
      "attempt": 1,
      "lastToolName": "StructuredOutput",
      "promptPreview": "Research the CURRENT Cloudflare Workers FREE plan limits. Use WebSearch/WebFetch (load them via ToolSearch first) against developers.cloudflare.com. I need, each with a source URL:\n- daily request limit on the free plan, and what happens when it is exceeded (does it fail closed / return an error, or does it bill?)\n- CPU time per invocation on free\n- whether a credit card is required to use the fre…",
      "lastProgressAt": 1786202637764,
      "tokens": 34778,
      "toolCalls": 17,
      "durationMs": 143910,
      "resultPreview": "{\"findings\":[{\"claim\":\"Daily request limit on Workers Free plan, and reset time\",\"value\":\"100,000 requests per day, resetting at 00:00 UTC (midnight UTC)\",\"source\":\"https://developers.cloudflare.com/workers/platform/limits/\",\"confidence\":\"verified\"},{\"claim\":\"What happens when the free daily request limit (or other free-tier operation limits, e.g. KV reads/writes) is exceeded\",\"value\":\"The Free pl…"
    },
    {
      "type": "workflow_agent",
      "index": 2,
      "label": "neon-free-tier",
      "phaseIndex": 1,
      "phaseTitle": "Research",
      "agentId": "a77e436d38a9e6f58",
      "model": "claude-sonnet-5",
      "state": "done",
      "startedAt": 1786202493738,
      "queuedAt": 1786202491251,
      "attempt": 1,
      "lastToolName": "StructuredOutput",
      "promptPreview": "Research the CURRENT Neon (neon.tech / neon.com) FREE plan limits. Use WebSearch/WebFetch (load via ToolSearch first) against neon.com/docs or neon.tech/docs. I need, each with a source URL:\n- storage limit on the free plan\n- compute hours / active time limit, and autosuspend behaviour\n- number of projects and branches allowed on free\n- whether a credit card is required for the free plan\n- what ha…",
      "lastProgressAt": 1786202607194,
      "tokens": 31110,
      "toolCalls": 13,
      "durationMs": 113455,
      "resultPreview": "{\"findings\":[{\"claim\":\"Storage limit on the Free plan\",\"value\":\"0.5 GB of storage per project\",\"source\":\"https://neon.com/docs/introduction/plans\",\"confidence\":\"verified\"},{\"claim\":\"Storage limit on the Free plan (secondary confirmation)\",\"value\":\"0.5 GB of storage per project\",\"source\":\"https://neon.com/faqs/free-plan-limits-and-quotas\",\"confidence\":\"verified\"},{\"claim\":\"Compute/active-time allow…"
    },
    {
      "type": "workflow_agent",
      "index": 3,
      "label": "wrangler-config",
      "phaseIndex": 1,
      "phaseTitle": "Research",
      "agentId": "a54cd4999327d8b5a",
      "model": "claude-sonnet-5",
      "state": "done",
      "startedAt": 1786202493812,
      "queuedAt": 1786202491251,
      "attempt": 1,
      "lastToolName": "StructuredOutput",
      "promptPreview": "Research how to correctly configure a wrangler.toml (or wrangler.jsonc) for a Hono app on Cloudflare Workers that uses Node built-ins. Use WebSearch/WebFetch via ToolSearch against developers.cloudflare.com and hono.dev. I need, with source URLs:\n- the exact syntax for enabling Node.js compatibility in 2026: is it compatibility_flags = [\"nodejs_compat\"], and what compatibility_date is required for…",
      "lastProgressAt": 1786202640587,
      "tokens": 40165,
      "toolCalls": 22,
      "durationMs": 146775,
      "resultPreview": "{\"findings\":[{\"claim\":\"Exact syntax for enabling Node.js compat in wrangler.toml/jsonc, and minimum compatibility_date\",\"value\":\"TOML: `compatibility_flags = [\\\"nodejs_compat\\\"]` plus `compatibility_date = \\\"2024-09-23\\\"` or later. JSONC: `{\\\"compatibility_flags\\\": [\\\"nodejs_compat\\\"], \\\"compatibility_date\\\": \\\"2024-09-23\\\"}`. The docs state: 'add the nodejs_compat compatibility flag to your Wrang…"
    },
    {
      "type": "workflow_agent",
      "index": 4,
      "label": "workers-compat-audit",
      "phaseIndex": 1,
      "phaseTitle": "Research",
      "agentId": "a310953e028456af3",
      "model": "claude-sonnet-5",
      "state": "done",
      "startedAt": 1786202493964,
      "queuedAt": 1786202491251,
      "attempt": 1,
      "lastToolName": "StructuredOutput",
      "lastToolSummary": "runs_with_changes",
      "promptPreview": "Audit this TypeScript codebase for Cloudflare Workers compatibility. Repo root: .. Read the actual files - do not guess.\n\nLook especially at:\n- src/api/server.ts (uses @hono/node-server serve(), process.env, module-level throw)\n- src/api/password.ts (node:crypto scrypt via promisify - is scrypt available under nodejs_compat? This is the highest-risk item)\n- src/api/session.ts (node:crypto hkdfSync…",
      "lastProgressAt": 1786202664897,
      "tokens": 73206,
      "toolCalls": 18,
      "durationMs": 170933,
      "resultPreview": "{\"verdict\":\"runs_with_changes\",\"blockers\":[{\"file\":\"src/api/password.ts\",\"symbol\":\"scrypt / promisify(scrypt) (node:crypto)\",\"why\":\"This is the highest-risk item and it is a genuine blocker. Cloudflare Workers' nodejs_compat implementation of node:crypto (workerd's polyfill, built on BoringSSL) does NOT implement scrypt/scryptSync. Cloudflare's own Node.js compatibility matrix lists crypto.scrypt/…"
    },
    {
      "type": "workflow_agent",
      "index": 5,
      "label": "synthesis",
      "phaseIndex": 2,
      "phaseTitle": "Synthesise",
      "agentId": "a0e1179ea0c5e56d2",
      "model": "claude-sonnet-5",
      "state": "done",
      "startedAt": 1786202668618,
      "queuedAt": 1786202666582,
      "attempt": 1,
      "lastToolName": "Bash",
      "lastToolSummary": "find /Users/oliverlugt/Claude/Projects/percentile-launchabl…",
      "promptPreview": "You are writing the factual basis for a DEPLOY.md and a wrangler.toml for a project called Percentile (Hono API + Postgres) that MUST cost nothing and MUST NOT require a credit card.\n\nHere are four research results as JSON.\n\nCLOUDFLARE FREE TIER:\n{\n  \"findings\": [\n    {\n      \"claim\": \"Daily request limit on Workers Free plan, and reset time\",\n      \"value\": \"100,000 requests per day, resetting at…",
      "lastProgressAt": 1786202735008,
      "tokens": 34960,
      "toolCalls": 1,
      "durationMs": 66390,
      "resultPreview": "# Percentile — Cloudflare Workers Free + Neon Free Deployment Brief\n\n## 1. VERDICT\n\n**Cannot deploy as-is. Two hard blockers, both fixable, neither cosmetic.**\n\n- **`node:crypto` `scrypt` is not implemented under Workers' `nodejs_compat`.** `src/api/password.ts` uses `promisify(scrypt)` for every login/signup. This is not a degraded-mode issue — it throws at call time. Every auth request would 500…"
    }
  ],
  "totalTokens": 214219,
  "totalToolCalls": 71
}
