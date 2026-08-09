# Deploying Percentile

Cloudflare Workers for the app, Neon for the database, both on free plans that do not
require a credit card. Nothing here has been run — no account was created, no secret was
set, nothing was deployed. These are the steps for you to run.

Roughly 20 minutes end to end. Read [§9 Spend guard](#9-spend-guard--read-before-step-1)
before you start, because the only real protection against a bill is a decision you make in
step 1 and step 2.

---

## What you are deploying

```
  browser SDK ──► Cloudflare Worker (Hono) ──► Neon Postgres
                       │
                       └── cron 03:00 UTC ──► retention sweep
```

One Worker, one database. No Kafka, no ClickHouse, no object store — see
[docs/03-architecture.md](docs/03-architecture.md) for what that trade costs.

---

## 1. Cloudflare account

1. Sign up at <https://dash.cloudflare.com/sign-up>.
2. **Do not add a payment method.** Not now, not later. See §9.
3. Install wrangler and log in:

```bash
npm install -D wrangler     # already in devDependencies if you ran npm install
npx wrangler login
```

`wrangler login` opens a browser to authorise the CLI. It does not ask for payment details.

## 2. Neon database

1. Sign up at <https://console.neon.tech>. The free plan is documented as permanent and
   card-free. **Do not add a payment method.**
2. Create a project. Any region — put it near your users; the Worker runs everywhere.
3. Copy the connection string from the dashboard. **Take the pooled one** — the host
   contains `-pooler`:

```
postgresql://user:pass@ep-xxx-pooler.eu-central-1.aws.neon.tech/neondb?sslmode=require
```

   Pooled matters: a Worker opens a connection per request, and the direct endpoint will
   exhaust connections under any real traffic.

## 3. Run the migrations

From your machine, not from the Worker:

```bash
export DATABASE_URL="postgresql://...-pooler.../neondb?sslmode=require"
npm run migrate -- --list    # show what would be applied
npm run migrate              # apply it
```

Expected output:

```
applying 001_init.sql ...
applied 1 migration(s)
```

`npm run migrate` is safe to re-run — it records what it applied and skips it. It refuses to
run a migration whose contents changed after it was applied, rather than guessing.

## 4. Generate the root secret

```bash
openssl rand -hex 32
```

Keep it somewhere you will not lose it. **Rotating it re-pseudonymises every subject**:
historic events keep their old subject keys, so a person's past and future data stop joining
up, and every session cookie is invalidated. It is not a routine credential.

## 5. Set the secrets

Two secrets. Neither goes in `wrangler.toml` — that file is committed.

```bash
npx wrangler secret put PERCENTILE_ROOT_SECRET     # paste the value from step 4
npx wrangler secret put DATABASE_URL               # paste the pooled string from step 2
```

Each command prompts for the value on stdin, so it does not land in your shell history the
way an inline `--value` flag would.

Verify what is set (names only — values are not retrievable after this):

```bash
npx wrangler secret list
```

## 6. Deploy

```bash
npx wrangler deploy
```

Wrangler bundles from `main` in `wrangler.toml`, which is `src/worker.ts`. That file does
not import `@hono/node-server`, so the Node HTTP adapter never enters the bundle — the same
routes are served on Node from `src/api/node-entry.ts`.

You will get a URL like `https://percentile.<your-subdomain>.workers.dev`.

## 7. Verify

```bash
curl -s https://percentile.<your-subdomain>.workers.dev/health
```

Expected:

```json
{"ok":true,"store":"postgres","ledgerEntries":0}
```

Check all three fields:

| Field | Wrong value | What it means |
|---|---|---|
| `ok` | absent / 500 | `PERCENTILE_ROOT_SECRET` is missing or under 32 characters. The Worker refuses to boot rather than run with a weak pseudonymisation key. |
| `store` | `"memory"` | `DATABASE_URL` did not reach the Worker. **Every event will be lost on isolate recycle.** Re-run step 5. |
| `ledgerEntries` | error | The database is reachable but unmigrated. Re-run step 3. |

Then prove the whole path works — sign up, get a key, send an event, read it back:

```bash
BASE=https://percentile.<your-subdomain>.workers.dev

# Sign up. The API key is returned exactly once.
curl -s -X POST $BASE/auth/signup \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"a-long-enough-password"}'
# => {"workspaceId":"ws_...","apiKey":"pk_live_...","prefix":"pk_live_..."}

KEY=pk_live_...

curl -s -X POST $BASE/v1/events \
  -H "authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"events":[{"eventId":"e1","name":"signup_completed",
        "occurredAt":"2026-08-09T10:00:00Z","identifier":"visitor-1",
        "properties":{},"context":{"builder":"lovable"}}]}'
# => {"accepted":1,"rejected":0,"redactions":[]}

curl -s $BASE/v1/insights -H "authorization: Bearer $KEY"
# => {"workspaceId":"ws_...","metrics":{"signup_completed":1,...}}
```

If `accepted` is 0 and `rejected` is 1, that is consent working, not a bug: from an EU
connection `product_analytics` defaults to unknown and the event is refused until a consent
record exists. See [docs/10-legal-review.md](docs/10-legal-review.md) §B4.

## 8. Confirm retention is actually running

The cron is declared in `wrangler.toml` and handled by `scheduled` in `src/worker.ts`.
Postgres has no TTL, so **if this is not firing, nothing ever expires.**

```bash
npx wrangler triggers deploy     # ensure the cron trigger is registered
npx wrangler tail                # watch live; the sweep logs at 03:00 UTC
```

Force one immediately rather than waiting a day:

```bash
npx wrangler dev --test-scheduled
curl "http://localhost:8787/__scheduled?cron=0+3+*+*+*"
```

Expected log line: `retention: removed N event(s) older than 400 days`.

Put a reminder in your calendar to check this once a month. The failure is silent and in the
direction of keeping data too long, which is the version a regulator finds rather than the
version a user reports.

---

## 9. Spend guard — read before step 1

**Neither Cloudflare nor Neon offers a spend cap denominated in money.** There is no "stop at
$0" switch on either platform. What both do offer is that their free tiers *fail closed*: on
hitting a limit the service refuses work rather than billing for it.

**Therefore the spend guard is a decision, not a setting: never attach a payment method to
either account.** With no card on file there is no instrument to charge. Everything below is
secondary to that one fact.

### What happens at the limit

| Platform | Dimension | Free limit | At the limit |
|---|---|---|---|
| Cloudflare Workers | Requests | 100,000 / day, resets 00:00 UTC | Requests are refused with Cloudflare error 1027. No charge. |
| Cloudflare Workers | CPU per invocation | 10 ms | The invocation is terminated. |
| Cloudflare Workers | Script size | 3 MB gzipped | Deploy is rejected — at build time, not runtime. |
| Cloudflare Workers | Cron triggers | 5 per account | We use 1. |
| Neon | Storage | 0.5 GB per project | Writes are blocked until you free space or upgrade. Reads continue. |
| Neon | Compute | 100 CU-hours / project / month | Compute is suspended until the monthly reset. |
| Neon | Egress | 5 GB / project / month | Suspended as above. |
| Neon | Autosuspend | after 5 min idle | Scales to zero. Cannot be disabled on free — expect a cold start of a second or two on the first request after a quiet period. |

Every one of those is a refusal, not an invoice.

### What to actually do

1. **Sign up for both without a payment method.** This is the guard.
2. **Never click Upgrade / Add billing** on either dashboard for this project.
3. Set a Cloudflare **budget alert** anyway (Billing → Notifications). Understand what it is:
   an *email*. It does not pause the Worker and it does not block anything. It is a smoke
   detector for the case where a card got attached — not a cap. Do not treat it as one.
4. Watch the two numbers that actually bite first. At MVP volume neither is close, but
   **Neon's 0.5 GB storage** is the first ceiling you will meet, and the retention sweep in
   step 8 is what keeps you under it.

### Sizing, so the limits mean something

100,000 requests/day with batches of up to 500 events is roughly 50M events/day before
Cloudflare refuses anything — orders of magnitude beyond what the first hundred apps
produce. You will hit Neon's 0.5 GB storage long before either request ceiling. At a rough
1 KB per stored event that is ~500,000 events total, which is why retention matters more
than throughput here.

### If you outgrow it

Do not silently attach a card. Decide deliberately: Cloudflare's paid Workers plan and
Neon's paid tiers both start around \$5–19/month. Re-read [docs/02-business-model.md](docs/02-business-model.md)
first — the cost model there assumes ClickHouse-scale pricing that this deployment does not
use.

---

## 10. Local development

```bash
cp .env.example .env
# set PERCENTILE_ROOT_SECRET; leave DATABASE_URL unset to use the in-memory store
npm start
```

Against the real Worker runtime instead of Node:

```bash
npx wrangler dev
```

`wrangler dev` reads secrets from `.dev.vars` (gitignored), not from `.env`.

---

## What is NOT covered

Stated so it is not discovered later:

- **No custom domain.** You get `*.workers.dev`. Adding a domain needs a domain, which costs
  money — outside the zero-cost constraint.
- **No email.** No verification, no password reset. A forgotten password is currently an
  unrecoverable account.
- **No backups beyond Neon's own.** Free-plan history retention is limited; if the consent
  ledger matters to you as a legal record, arrange your own export.
- **Rate limits are per-isolate.** Each Worker isolate counts separately, so the effective
  global limit is higher than the configured one. It is a runaway-client guard, not a
  security control — see `src/api/rate-limit.ts`.
- **The free tier's fail-closed behaviour is a refusal to serve.** A busy day means users see
  errors. That is the correct trade at this stage, but it is a real one.

## Verified vs unverified

Every limit in §9 was checked against Cloudflare's and Neon's own documentation on
9 Aug 2026, with sources recorded in [docs/12-deploy-research.md](docs/12-deploy-research.md).

Two things there could not be confirmed from primary vendor docs and are marked as such:
whether `wrangler.toml` is formally non-deprecated, and `.ts` import-specifier handling by
wrangler's bundler (inferred from esbuild's documented behaviour rather than a Cloudflare
page). Neither blocks a deploy; both are worth re-checking if something behaves oddly.

Free-tier limits change. Re-read the vendor pages before relying on a number here.
