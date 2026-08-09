/**
 * Picks the storage driver.
 *
 * `PERCENTILE_STORE` selects explicitly; with it unset the choice follows `DATABASE_URL`,
 * so the test suite and a local run stay in memory (fast, offline, no setup) and a deployed
 * instance that has been given a database uses it. Defaulting to memory is safe in a way
 * that defaulting to Postgres would not be — a missing connection string should not silently
 * become a running server that loses every event.
 *
 * The one case worth being loud about is `PERCENTILE_STORE=postgres` with no `DATABASE_URL`:
 * that is an operator who believes they configured persistence and did not, so it throws
 * rather than quietly falling back to memory.
 */

import { MemoryStore, type Store } from './store.ts';
import { PostgresStore } from './postgres-store.ts';

export type StoreKind = 'memory' | 'postgres';

export function selectedStoreKind(env: NodeJS.ProcessEnv = process.env): StoreKind {
  const explicit = env.PERCENTILE_STORE?.trim().toLowerCase();
  if (explicit === 'postgres' || explicit === 'memory') return explicit;
  return env.DATABASE_URL ? 'postgres' : 'memory';
}

export function createStore(env: NodeJS.ProcessEnv = process.env): { store: Store; kind: StoreKind } {
  const kind = selectedStoreKind(env);
  if (kind === 'memory') return { store: new MemoryStore(), kind };

  const url = env.DATABASE_URL;
  if (!url) {
    throw new Error(
      'PERCENTILE_STORE=postgres but DATABASE_URL is not set. Refusing to start in memory: ' +
        'an operator who asked for persistence and silently got none is the worst outcome.',
    );
  }
  return { store: new PostgresStore(url), kind };
}
