/**
 * Migration runner.
 *
 * Deliberately not a framework. It reads `migrations/*.sql` in filename order, applies the
 * ones not yet recorded in `schema_migrations`, and records them. That is the whole feature
 * set, and it is the whole feature set this project needs — a migration framework earns its
 * keep when you have branching environments and rollback drills, neither of which exists yet.
 *
 * There is no `down`. Rolling a schema backwards in a system holding a legal record is the
 * kind of operation that should require a human writing a new forward migration and thinking
 * about the data, not a command that makes it easy.
 *
 *   npm run migrate            apply pending migrations
 *   npm run migrate -- --list  show status without applying anything
 *
 * DATABASE_URL must be set. It is never read from a file in the repo.
 */

import { readdir, readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { neon } from '@neondatabase/serverless';

const MIGRATIONS_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'migrations');

async function main(): Promise<void> {
  const url = process.env.DATABASE_URL;
  if (!url) {
    console.error(
      'DATABASE_URL is not set.\n' +
        'Get one from the Neon console (Connection string, "Pooled connection"), then:\n' +
        '  export DATABASE_URL="postgresql://..."',
    );
    process.exit(1);
  }

  const sql = neon(url);
  const listOnly = process.argv.includes('--list');

  // The bookkeeping table is created outside the migration set, because it is what records
  // whether a migration has run. It cannot be one of the things it records.
  await sql`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version     text PRIMARY KEY,
      checksum    text        NOT NULL,
      applied_at  timestamptz NOT NULL DEFAULT now()
    )
  `;

  const files = (await readdir(MIGRATIONS_DIR)).filter((f) => f.endsWith('.sql')).sort();
  const applied = new Map<string, string>(
    ((await sql`SELECT version, checksum FROM schema_migrations`) as Array<{
      version: string;
      checksum: string;
    }>).map((r) => [r.version, r.checksum]),
  );

  let pending = 0;
  for (const file of files) {
    const body = await readFile(path.join(MIGRATIONS_DIR, file), 'utf8');
    const checksum = createHash('sha256').update(body).digest('hex').slice(0, 16);
    const previous = applied.get(file);

    if (previous !== undefined) {
      // A changed file that has already run means someone edited history. Applying it again
      // would not reproduce the state it describes, so refuse rather than guess.
      if (previous !== checksum) {
        console.error(
          `${file}: already applied, but its contents have changed since ` +
            `(recorded ${previous}, now ${checksum}).\n` +
            'Write a new migration instead of editing an applied one.',
        );
        process.exit(1);
      }
      if (listOnly) console.log(`  applied  ${file}`);
      continue;
    }

    pending++;
    if (listOnly) {
      console.log(`  PENDING  ${file}`);
      continue;
    }

    console.log(`applying ${file} ...`);
    // Statements are sent as one script. Neon's HTTP driver runs a multi-statement query
    // in an implicit transaction, so a failure part-way leaves nothing half-applied.
    await sql.query(body);
    await sql`
      INSERT INTO schema_migrations (version, checksum) VALUES (${file}, ${checksum})
    `;
  }

  if (listOnly) {
    console.log(pending === 0 ? '\nup to date' : `\n${pending} pending`);
    return;
  }
  console.log(pending === 0 ? 'up to date — nothing to apply' : `applied ${pending} migration(s)`);
}

main().catch((error: unknown) => {
  console.error('migration failed:', error instanceof Error ? error.message : error);
  process.exit(1);
});
