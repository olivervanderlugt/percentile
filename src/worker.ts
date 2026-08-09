/**
 * Cloudflare Workers entry point.
 *
 * `wrangler.toml` points `main` here. Nothing else in the repo imports this file, and this
 * file never imports `@hono/node-server` — wrangler's bundler starts from `main`, so keeping
 * the Node adapter out of this import chain is what keeps it out of the deployed bundle.
 * The Node equivalent is `src/api/node-entry.ts`; both wrap the same `src/api/server.ts`.
 *
 * ## Why the app is loaded lazily
 *
 * `server.ts` reads `process.env` at module scope and throws if `PERCENTILE_ROOT_SECRET` is
 * missing or weak. On Workers, secrets arrive as properties of the `env` argument to the
 * handler, not as ambient process state — and while `nodejs_compat` does populate
 * `process.env` from bindings on recent compatibility dates, relying on that would make the
 * Worker's ability to boot depend on a runtime detail that has changed before.
 *
 * So `env` is copied into `process.env` on the first request, and only then is `server.ts`
 * imported. `??=` rather than `=`, so a genuinely ambient value is never clobbered.
 *
 * The module-level throw is preserved rather than worked around: a Worker running with a
 * weak pseudonymisation secret is worse than a Worker that does not run. A failed import
 * rejects every request, and the cached promise is cleared so a corrected secret takes
 * effect on redeploy without a stuck permanent failure.
 */

type Env = Record<string, unknown>;

interface FetchApp {
  fetch: (request: Request, ...rest: unknown[]) => Response | Promise<Response>;
}

let appPromise: Promise<FetchApp> | null = null;

function loadApp(env: Env): Promise<FetchApp> {
  if (appPromise) return appPromise;

  for (const [key, value] of Object.entries(env)) {
    if (typeof value === 'string') process.env[key] ??= value;
  }

  appPromise = import('./api/server.ts')
    .then((mod) => mod.app as unknown as FetchApp)
    .catch((error: unknown) => {
      // Do not cache the failure: a misconfigured secret should be fixable by setting it
      // and redeploying, not require hunting down why a healthy deployment still 500s.
      appPromise = null;
      throw error;
    });

  return appPromise;
}

export default {
  async fetch(request: Request, env: Env, ctx: unknown): Promise<Response> {
    const app = await loadApp(env);
    return app.fetch(request, env, ctx);
  },

  /**
   * Cron handler for the retention sweep — `[triggers] crons` in wrangler.toml.
   *
   * Postgres has no TTL, so nothing expires unless something runs this. On Node the same
   * work is `npm run retention`; here it is a scheduled invocation. If this stops firing,
   * the failure is silent and over-retaining, which surfaces in an audit rather than in a
   * support ticket — which is why DEPLOY.md tells the operator to verify it ran.
   */
  async scheduled(_event: unknown, env: Env, _ctx: unknown): Promise<void> {
    for (const [key, value] of Object.entries(env)) {
      if (typeof value === 'string') process.env[key] ??= value;
    }

    const { createStore } = await import('./api/store-factory.ts');
    const { store, kind } = createStore();
    if (kind === 'memory') {
      console.warn('retention sweep skipped: no DATABASE_URL, so there is nothing durable to sweep');
      return;
    }

    const days = Number(process.env.PERCENTILE_RETENTION_DAYS ?? 400);
    const removed = await store.enforceRetention(days);
    console.log(`retention: removed ${removed} event(s) older than ${days} days`);
  },
};
