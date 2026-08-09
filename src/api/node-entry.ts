/**
 * Node entry point — `npm start` and local development.
 *
 * Exists so that `@hono/node-server` is imported on the Node path only. `src/api/server.ts`
 * holds the routes and is shared with the Workers entry point, which cannot tolerate an
 * import of Node's TCP server internals even behind an unreachable branch.
 */

import { serve } from '@hono/node-server';

import { app } from './server.ts';

const port = Number(process.env.PORT ?? 8787);

serve({ fetch: app.fetch, port });
console.log(`percentile api listening on :${port}`);
