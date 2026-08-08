/**
 * Retention sweep. Deletes events older than `PERCENTILE_RETENTION_DAYS`.
 *
 * Run on a schedule — a Cloudflare cron trigger, or anything that can invoke a command.
 * See DEPLOY.md.
 *
 * This is a query rather than a Postgres feature because there is no TTL in Postgres: the
 * ClickHouse design in docs/03 got TTL for free from the engine, and one of the costs of
 * collapsing to a single database is that expiry becomes something we have to run.
 * Forgetting to schedule it does not lose data — it retains too much, which is the failure
 * direction that shows up in an audit rather than in a support ticket, so it is called out
 * explicitly in DEPLOY.md.
 *
 *   npm run retention           delete anything past the window
 *   npm run retention -- --dry  report what would go, delete nothing
 */

import { createStore } from '../src/api/store-factory.ts';

const RETENTION_DAYS = Number(process.env.PERCENTILE_RETENTION_DAYS ?? 400);

async function main(): Promise<void> {
  if (!Number.isFinite(RETENTION_DAYS) || RETENTION_DAYS <= 0) {
    console.error(`PERCENTILE_RETENTION_DAYS must be a positive number (got ${RETENTION_DAYS})`);
    process.exit(1);
  }

  const { store, kind } = createStore();
  if (kind === 'memory') {
    console.error(
      'Store is in-memory; a retention sweep against it would delete from a process that ' +
        'is about to exit. Set DATABASE_URL.',
    );
    process.exit(1);
  }

  if (process.argv.includes('--dry')) {
    console.log(`would delete events older than ${RETENTION_DAYS} days (dry run, nothing deleted)`);
    return;
  }

  const removed = await store.enforceRetention(RETENTION_DAYS);
  console.log(`retention: removed ${removed} event(s) older than ${RETENTION_DAYS} days`);
}

main().catch((error: unknown) => {
  console.error('retention sweep failed:', error instanceof Error ? error.message : error);
  process.exit(1);
});
