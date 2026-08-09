/**
 * The dashboard, as server-rendered HTML strings.
 *
 * Four pages — signup, login, metrics, settings — and one stylesheet. No client framework,
 * no bundler, no client JavaScript at all: every interaction is a form post to an endpoint
 * that already exists in `auth-routes.ts`. That is not minimalism for its own sake. A build
 * step is a thing that breaks between "it works locally" and "it works on the free tier",
 * and this dashboard's entire job is to be the place a developer goes to confirm their data
 * arrived. It has to work when everything else is half-configured.
 *
 * The cost of no client JS, stated plainly: no live refresh, no copy-to-clipboard button,
 * no client-side form validation beyond what HTML itself provides. The user reloads the page
 * and selects the snippet by hand. That is a worse experience than a SPA and it is bought
 * with a page that cannot fail to hydrate.
 *
 * ## Escaping
 *
 * Every value that reaches HTML goes through `escapeHtml`. The one that matters most is the
 * event name: it arrives from a customer's SDK call, is stored, and is rendered back on the
 * metrics page. `ingest()` constrains names to `[a-z0-9][a-z0-9_.:-]*`, which today makes an
 * injected `<script>` impossible — but that validator lives in another file, is a product
 * decision that could loosen, and applies to nothing else on these pages (emails, error
 * strings, key ids). Escaping at the render boundary is the invariant that does not depend
 * on anyone else's rules holding.
 *
 * ## CSRF
 *
 * There is no CSRF token. The session cookie is `SameSite=Lax`, which blocks the cross-site
 * POST that a forged form needs, and that is the whole defence — `src/api/session.ts` says
 * why Lax rather than Strict. The cost: a browser that ignores SameSite has no second line,
 * and the endpoints most worth forging are `regenerate` and `workspace/delete`. A token
 * needs somewhere to store it per session, which is the same session table the MVP
 * deliberately does not have.
 */

import type { ApiKeyRecord, DailyCount } from './store.ts';
import type { ScanReport } from './scanner.ts';

/**
 * The single escaping function. `&` must be replaced first or the replacements corrupt each
 * other — `<` becoming `&lt;` and then `&` becoming `&amp;` yields `&amp;lt;`.
 *
 * `'` is escaped as well as `"` because attribute values here are double-quoted today and a
 * single-quoted one added later would otherwise be an injection point with no visible
 * change to this function. Escaping both makes the output safe in either context.
 */
export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Fixed locale, so the same data renders identically whatever the server's locale is. */
function num(n: number): string {
  return n.toLocaleString('en-US');
}

/** ISO timestamp to `2026-08-08 14:03 UTC`. Returns the raw string if it will not parse. */
function stamp(iso: string): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  return `${new Date(t).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

/* ------------------------------------------------------------------ layout */

/**
 * `nav` defaults to **off**. A logged-out page that accidentally renders a "Log out" link is
 * a small thing that makes the product look broken to the one visitor who has never seen it
 * before, so the authenticated pages opt in rather than the public ones opting out.
 */
export function layout(opts: { title: string; nav?: boolean; children: string }): string {
  const nav = opts.nav
    ? `<nav class="nav" aria-label="Main">
      <a href="/metrics">Metrics</a>
      <a href="/settings">Settings</a>
      <form method="post" action="/auth/logout"><button type="submit" class="linkish">Log out</button></form>
    </nav>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(opts.title)}</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
  <a class="brand" href="/">Percentile</a>
  ${nav}
</header>
<main id="main">
${opts.children}
</main>
<footer class="foot">
  <p>Consent-first analytics. Days are bucketed in UTC.</p>
</footer>
</body>
</html>`;
}

/** A form-level error. `role="alert"` so a screen reader announces it after the reload. */
function errorBox(error: string | undefined): string {
  return error ? `<p class="error" role="alert">${escapeHtml(error)}</p>` : '';
}

/* ------------------------------------------------------- signup and login */

export function signupPage(opts: { error?: string } = {}): string {
  return layout({
    title: 'Create an account — Percentile',
    children: `<section class="card narrow">
  <h1>Create an account</h1>
  <p class="muted">One account, one workspace, one API key. No card, no team setup.</p>
  ${errorBox(opts.error)}
  <form method="post" action="/auth/signup">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" autocomplete="email" required>

    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="new-password" required
           minlength="12" aria-describedby="pw-hint">
    <p class="hint" id="pw-hint">At least 12 characters.</p>

    <button type="submit">Create account</button>
  </form>
  <p class="muted">
    There is no password reset yet, so store this one somewhere you will find it.
    Already have an account? <a href="/login">Log in</a>.
  </p>
</section>`,
  });
}

export function loginPage(opts: { error?: string } = {}): string {
  return layout({
    title: 'Log in — Percentile',
    children: `<section class="card narrow">
  <h1>Log in</h1>
  ${errorBox(opts.error)}
  <form method="post" action="/auth/login">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" autocomplete="email" required>

    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>

    <button type="submit">Log in</button>
  </form>
  <p class="muted">No account yet? <a href="/signup">Create one</a>.</p>
</section>`,
  });
}

/* ---------------------------------------------------------------- metrics */

interface WindowSummary {
  events: number;
  /** A floor, not a count. See `summarise`. */
  subjectFloor: number;
}

/**
 * Collapse a window of daily rows into headline numbers.
 *
 * Events sum exactly. **Distinct subjects do not.** `dailyCounts` groups by (day, event
 * name), so the same person appearing on two days, or firing two different events on one
 * day, is counted once per group. Adding those counts would inflate the number by an
 * unknown factor, and inflating a user count is exactly the lie a developer would catch
 * later and stop trusting the whole page over.
 *
 * So this reports the largest single group as a lower bound: the workspace certainly had at
 * least that many distinct subjects. Getting the true figure means a `COUNT(DISTINCT ...)`
 * over the raw events for the window, which is a new `Store` method — worth adding, and not
 * worth blocking this page on.
 */
function summarise(rows: DailyCount[]): WindowSummary {
  let events = 0;
  let subjectFloor = 0;
  for (const row of rows) {
    events += row.events;
    if (row.subjects > subjectFloor) subjectFloor = row.subjects;
  }
  return { events, subjectFloor };
}

interface NameTotal {
  name: string;
  events: number;
  recentEvents: number;
}

/** Per-event-name totals over the long window, annotated with the short window's count. */
function totalsByName(long: DailyCount[], short: DailyCount[]): NameTotal[] {
  const recent = new Map<string, number>();
  for (const row of short) recent.set(row.name, (recent.get(row.name) ?? 0) + row.events);

  const totals = new Map<string, number>();
  for (const row of long) totals.set(row.name, (totals.get(row.name) ?? 0) + row.events);

  return [...totals.entries()]
    .map(([name, events]) => ({ name, events, recentEvents: recent.get(name) ?? 0 }))
    .sort((a, b) => (b.events - a.events) || a.name.localeCompare(b.name));
}

interface DayTotal {
  day: string;
  events: number;
  subjectFloor: number;
}

function totalsByDay(rows: DailyCount[]): DayTotal[] {
  const byDay = new Map<string, DayTotal>();
  for (const row of rows) {
    const cell = byDay.get(row.day) ?? { day: row.day, events: 0, subjectFloor: 0 };
    cell.events += row.events;
    if (row.subjects > cell.subjectFloor) cell.subjectFloor = row.subjects;
    byDay.set(row.day, cell);
  }
  return [...byDay.values()].sort((a, b) => a.day.localeCompare(b.day));
}

/**
 * A bar is a div with an inline width. The floor of 2% is deliberate: one event next to ten
 * thousand rounds to zero pixels, and a zero-width bar reads as "nothing arrived" when the
 * honest answer is "a little arrived". The number beside it is the real value; the bar is
 * decorative and hidden from assistive tech so it is not announced twice.
 */
function bar(value: number, max: number): string {
  const pct = max > 0 ? (value / max) * 100 : 0;
  const width = value > 0 ? Math.max(pct, 2) : 0;
  return `<div class="bar" aria-hidden="true"><span style="width:${width.toFixed(1)}%"></span></div>`;
}

function statTile(label: string, value: string, note: string): string {
  return `<div class="stat">
  <span class="stat-label">${escapeHtml(label)}</span>
  <span class="stat-value">${escapeHtml(value)}</span>
  <span class="stat-note">${escapeHtml(note)}</span>
</div>`;
}

/**
 * The empty state. It exists because an empty chart tells a developer nothing, and the
 * three reasons a first event does not show up are all knowable in advance — so they are
 * listed in the order they actually bite, with the consent gate first because it is by far
 * the most common and the least obvious.
 */
function noEventsYet(): string {
  return `<section class="card">
  <h2>No events yet</h2>
  <p>Nothing has reached this workspace in the last 30 days. That is expected right after
     signup, and there are only three likely reasons:</p>
  <ol class="reasons">
    <li><strong>Consent has not been granted.</strong> The SDK stores nothing and sends
        nothing until <code>consent({ product_analytics: true })</code> resolves. Events
        raised before that are held in memory and discarded if consent never arrives. Server
        side, an event for a subject with no analytics permission is rejected with
        <code>no_analytics_consent</code>. This is the design, not a bug — but it does mean
        an app that never calls <code>consent()</code> produces a permanently empty
        dashboard.</li>
    <li><strong>It has not flushed yet.</strong> The SDK batches and sends every 5 seconds,
        so give it ten seconds and reload. This page does not refresh itself.</li>
    <li><strong>The key or endpoint is wrong.</strong> A bad key gets a 401 that the SDK
        swallows on purpose, because analytics must never break the host app. Nothing will
        appear in your browser console.</li>
  </ol>
  <p><a class="button" href="/settings">Get the install snippet and your key</a></p>
</section>`;
}

export function metricsPage(opts: {
  workspaceId: string;
  last7: DailyCount[];
  last30: DailyCount[];
}): string {
  const week = summarise(opts.last7);
  const month = summarise(opts.last30);

  const body = opts.last30.length === 0 ? noEventsYet() : metricsBody(opts.last7, opts.last30, week, month);

  return layout({
    title: 'Metrics — Percentile',
    nav: true,
    children: `<h1>Metrics</h1>
<p class="muted">Workspace <code>${escapeHtml(opts.workspaceId)}</code></p>
${body}`,
  });
}

function metricsBody(
  last7: DailyCount[],
  last30: DailyCount[],
  week: WindowSummary,
  month: WindowSummary,
): string {
  const names = totalsByName(last30, last7);
  const days = totalsByDay(last7);

  const maxName = names[0]?.events ?? 0;
  const maxDay = days.reduce((hi, d) => (d.events > hi ? d.events : hi), 0);
  const topStep = names[0]?.events ?? 0;

  const nameRows = names
    .map(
      (n) => `<tr>
  <th scope="row"><code>${escapeHtml(n.name)}</code></th>
  <td class="barcell">${bar(n.events, maxName)}</td>
  <td class="numeric">${escapeHtml(num(n.events))}</td>
  <td class="numeric muted">${escapeHtml(num(n.recentEvents))}</td>
</tr>`,
    )
    .join('\n');

  const dayRows = days
    .map(
      (d) => `<tr>
  <th scope="row"><code>${escapeHtml(d.day)}</code></th>
  <td class="barcell">${bar(d.events, maxDay)}</td>
  <td class="numeric">${escapeHtml(num(d.events))}</td>
</tr>`,
    )
    .join('\n');

  // Capped at eight rows: past that the list stops being readable as a sequence, which is
  // the only thing this section is for.
  const orderRows = names
    .slice(0, 8)
    .map((n, i) => {
      const share = topStep > 0 ? (n.events / topStep) * 100 : 0;
      return `<tr>
  <td class="numeric muted">${i + 1}</td>
  <th scope="row"><code>${escapeHtml(n.name)}</code></th>
  <td class="barcell">${bar(n.events, topStep)}</td>
  <td class="numeric">${escapeHtml(num(n.events))}</td>
  <td class="numeric muted">${escapeHtml(share.toFixed(0))}%</td>
</tr>`;
    })
    .join('\n');

  return `<section class="stats">
  ${statTile('Events, 7 days', num(week.events), 'exact')}
  ${statTile('Subjects, 7 days', `≥ ${num(week.subjectFloor)}`, 'lower bound — see note')}
  ${statTile('Events, 30 days', num(month.events), 'exact')}
  ${statTile('Subjects, 30 days', `≥ ${num(month.subjectFloor)}`, 'lower bound — see note')}
</section>
<p class="note">
  Subject counts are stored per day and per event name, so the same person on two days
  counts twice in the raw rows. Adding them up would overstate your audience, so the figure
  shown is the largest single day-and-event group: you certainly had at least that many
  distinct people, and probably more. Event counts are exact.
</p>

<section class="card">
  <h2>Last 7 days</h2>
  <div class="scroll">
    <table>
      <caption class="sr-only">Events per day over the last 7 days</caption>
      <thead><tr><th scope="col">Day (UTC)</th><th scope="col">Volume</th><th scope="col" class="numeric">Events</th></tr></thead>
      <tbody>
${dayRows || '<tr><td colspan="3" class="muted">No events in the last 7 days. The 30-day figures above are still live.</td></tr>'}
      </tbody>
    </table>
  </div>
</section>

<section class="card">
  <h2>Events by name</h2>
  <div class="scroll">
    <table>
      <caption class="sr-only">Event counts by name over the last 30 days, with the last 7 days alongside</caption>
      <thead><tr><th scope="col">Event</th><th scope="col">30 days</th><th scope="col" class="numeric">30d</th><th scope="col" class="numeric">7d</th></tr></thead>
      <tbody>
${nameRows}
      </tbody>
    </table>
  </div>
</section>

<section class="card">
  <h2>Events in volume order</h2>
  <p class="note">
    <strong>This is not a funnel.</strong> No funnel has been configured for this workspace
    and nothing in the data says which event follows which, so this is the events we have
    seen, sorted by how often we saw them, over 30 days. The percentage is each event's
    volume as a share of the most frequent one — it is a ratio of two counts, not a
    conversion rate, and a drop between two rows may mean nothing at all.
  </p>
  <div class="scroll">
    <table>
      <caption class="sr-only">Events ordered by volume over the last 30 days</caption>
      <thead><tr><th scope="col" class="numeric">#</th><th scope="col">Event</th><th scope="col">Share of top event</th><th scope="col" class="numeric">Events</th><th scope="col" class="numeric">Share</th></tr></thead>
      <tbody>
${orderRows}
      </tbody>
    </table>
  </div>
</section>`;
}

/* --------------------------------------------------------------- settings */

/** The MCP client configs, which agree on shape and disagree on where the file lives. */
interface McpTarget {
  tool: string;
  path: string;
  note: string;
}

const MCP_TARGETS: McpTarget[] = [
  {
    tool: 'Claude Code',
    path: '.mcp.json  (project root — checked in, shared with the repo)',
    note: 'For a machine-local server instead, use ~/.claude.json, or run: claude mcp add percentile -- node --import tsx /ABSOLUTE/PATH/TO/percentile/src/mcp/server.ts',
  },
  {
    tool: 'Cursor',
    path: '.cursor/mcp.json  (per project)  or  ~/.cursor/mcp.json  (all projects)',
    note: 'Same JSON shape as Claude Code. Cursor reloads MCP servers from Settings → MCP; a changed file is not always picked up on its own.',
  },
  {
    tool: 'Windsurf',
    path: '~/.codeium/windsurf/mcp_config.json  (global only)',
    note: 'Windsurf has no per-project MCP file, so this server is configured once for every workspace. It does not expand ${env:...} placeholders — the value has to be the literal key.',
  },
];

function mcpJson(endpoint: string, apiKey: string): string {
  return JSON.stringify(
    {
      mcpServers: {
        percentile: {
          command: 'node',
          args: ['--import', 'tsx', '/ABSOLUTE/PATH/TO/percentile/src/mcp/server.ts'],
          env: { PERCENTILE_API_KEY: apiKey, PERCENTILE_ENDPOINT: endpoint },
        },
      },
    },
    null,
    2,
  );
}

function codeBlock(label: string, code: string): string {
  return `<figure class="snippet">
  <figcaption>${escapeHtml(label)}</figcaption>
  <pre><code>${escapeHtml(code)}</code></pre>
</figure>`;
}

const KEY_PLACEHOLDER = 'pk_live_REPLACE_WITH_YOUR_KEY';

function installSnippet(endpoint: string, apiKey: string): string {
  return `// The SDK is one dependency-free file. Copy src/sdk/browser.ts out of the
// percentile repo into your app — there is no npm package and no CDN build,
// because both cost money to publish and host.
import { init } from './percentile.ts';

const pct = init('${apiKey}', { endpoint: '${endpoint}' });

// Load-bearing. Until this resolves granted the SDK writes nothing to the
// device and issues no request, so skipping it leaves your dashboard empty
// forever. Call it from your consent banner, not on page load.
await pct.consent({ product_analytics: true });

pct.track('signed_up', { plan: 'free' });`;
}

function curlSnippet(endpoint: string, apiKey: string): string {
  return `# Two calls, in this order. The first records consent for the subject;
# without it the second is rejected with "no_analytics_consent".
curl -sS -X POST ${endpoint}/v1/consent \\
  -H 'authorization: Bearer ${apiKey}' \\
  -H 'content-type: application/json' \\
  -d '{"identifier":"smoke-test-1","purposes":{"product_analytics":true},"jurisdiction":"US","noticeVersion":"v1"}'

curl -sS -X POST ${endpoint}/v1/events \\
  -H 'authorization: Bearer ${apiKey}' \\
  -H 'content-type: application/json' \\
  -d '{"events":[{"eventId":"'"$(uuidgen)"'","name":"smoke_test","occurredAt":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","identifier":"smoke-test-1","properties":{},"context":{"jurisdiction":"US"}}]}'`;
}

export function settingsPage(opts: {
  workspaceId: string;
  email: string;
  keys: ApiKeyRecord[];
  newKey?: string;
  endpoint: string;
}): string {
  const key = opts.newKey ?? KEY_PLACEHOLDER;

  const newKeyBanner = opts.newKey
    ? `<section class="card reveal">
  <h2>Your new API key</h2>
  <p class="warn"><strong>This is the only time you will see this key.</strong> Only its
     SHA-256 digest is stored, so it cannot be shown again, recovered, or emailed to you.
     Copy it now — if you lose it, regenerating below is the only way forward, and that
     revokes the old one.</p>
  <pre class="keyout"><code>${escapeHtml(opts.newKey)}</code></pre>
</section>`
    : '';

  const active = opts.keys.filter((k) => !k.revokedAt);
  const sorted = [...opts.keys].sort((a, b) => {
    if (Boolean(a.revokedAt) !== Boolean(b.revokedAt)) return a.revokedAt ? 1 : -1;
    return b.createdAt.localeCompare(a.createdAt);
  });

  const keyRows = sorted
    .map(
      (k) => `<tr>
  <th scope="row"><code>${escapeHtml(k.prefix)}…</code></th>
  <td>${escapeHtml(stamp(k.createdAt))}</td>
  <td>${k.revokedAt ? `<span class="tag off">revoked ${escapeHtml(stamp(k.revokedAt))}</span>` : '<span class="tag on">active</span>'}</td>
  <td>${
    k.revokedAt
      ? ''
      : `<form method="post" action="/api/keys/${encodeURIComponent(k.keyId)}/revoke">
      <button type="submit" class="danger-outline">Revoke</button>
    </form>`
  }</td>
</tr>`,
    )
    .join('\n');

  const mcpBlocks = MCP_TARGETS.map(
    (t) => `<div class="mcp">
  <h3>${escapeHtml(t.tool)}</h3>
  <p class="path"><code>${escapeHtml(t.path)}</code></p>
  ${codeBlock(`${t.tool} — paste this`, mcpJson(opts.endpoint, key))}
  <p class="hint">${escapeHtml(t.note)}</p>
</div>`,
  ).join('\n');

  return layout({
    title: 'Settings — Percentile',
    nav: true,
    children: `<h1>Settings</h1>
<p class="muted">${escapeHtml(opts.email)} · workspace <code>${escapeHtml(opts.workspaceId)}</code></p>

${newKeyBanner}

<section class="card">
  <h2>Install</h2>
  ${opts.newKey ? '' : `<p class="hint">Your key is not shown below — it is not recoverable. Replace <code>${escapeHtml(KEY_PLACEHOLDER)}</code> with the key you saved, or regenerate to get a new one.</p>`}
  ${codeBlock('In your app', installSnippet(opts.endpoint, key))}
  ${codeBlock('Or prove the pipe works from a terminal', curlSnippet(opts.endpoint, key))}
  <p class="hint">Events show up on <a href="/metrics">Metrics</a> within about ten seconds.
     Days are bucketed in UTC, so an event just before midnight UTC lands on the day
     before your local one.</p>
</section>

<section class="card">
  <h2>Connect your coding agent</h2>
  <p>The MCP server exposes <code>get_metrics</code> (event counts and distinct users) and
     <code>check_pii_leaks</code> (personal data your generated code has been caught sending)
     to whichever agent writes your app. It speaks stdio, so each client starts it as a
     subprocess. The three below want the same JSON in three different files.</p>
  <p class="hint">Replace <code>/ABSOLUTE/PATH/TO/percentile</code> with your checkout. The
     path must be absolute: none of these clients guarantees a working directory, which is
     also why <code>tsx</code> may fail to resolve — if the server will not start, swap the
     bare <code>tsx</code> for
     <code>/ABSOLUTE/PATH/TO/percentile/node_modules/tsx/dist/loader.mjs</code>.</p>
  ${mcpBlocks}
</section>

<section class="card">
  <h2>API keys</h2>
  <div class="scroll">
    <table>
      <caption class="sr-only">API keys for this workspace</caption>
      <thead><tr><th scope="col">Key</th><th scope="col">Created</th><th scope="col">Status</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>
${keyRows || '<tr><td colspan="4" class="muted">No keys. Regenerate to mint one.</td></tr>'}
      </tbody>
    </table>
  </div>
  <p class="hint">Only the first characters of a key are kept, enough to recognise one in a
     log without it being usable. ${active.length === 1 ? 'One key is active.' : `${escapeHtml(num(active.length))} keys are active.`}</p>
  <form method="post" action="/api/keys/regenerate">
    <button type="submit">Regenerate key</button>
  </form>
  <p class="hint">Regenerating revokes <em>every</em> existing key and mints one new one.
     Any app still sending with an old key starts getting 401s immediately, and the SDK
     swallows those silently — so deploy the new key before you regenerate, not after.</p>
</section>

<section class="card danger">
  <h2>Delete everything</h2>
  <p>Deletes every event, key and profile this workspace holds, and logs you out. There is
     no undo and no backup to restore from.</p>
  <details>
    <summary>I want to delete this workspace</summary>
    <form method="post" action="/api/workspace/delete">
      <label for="confirm">Type <strong>DELETE</strong> to confirm</label>
      <input id="confirm" name="confirm" type="text" required pattern="DELETE"
             autocomplete="off" aria-describedby="confirm-hint">
      <p class="hint" id="confirm-hint">Exactly <code>DELETE</code>, in capitals.</p>
      <button type="submit" class="danger-solid">Delete this workspace permanently</button>
    </form>
  </details>
  <p class="hint">The disclosure and the typed word are enforced by the browser's own form
     validation, so they work with JavaScript off — but they are a guard against a mis-click,
     not an authorisation control. <code>POST /api/workspace/delete</code> checks the session
     and ignores the <code>confirm</code> field, so a direct request still deletes. Making
     the confirmation binding is a change in <code>auth-routes.ts</code>.</p>
</section>`,
  });
}

/* ------------------------------------------------------------- stylesheet */

/**
 * One stylesheet, served at `/styles.css`. Plain CSS: a framework would be a build step or a
 * CDN link, and both are excluded.
 *
 * Colours are declared once per theme rather than per element so `prefers-color-scheme` is a
 * seven-line override instead of a parallel set of rules. There is no theme toggle — that
 * needs either client JS or a stored preference, and the OS setting is already the answer
 * for almost everyone.
 */
export const STYLESHEET = `:root {
  color-scheme: light dark;
  --bg: #fbfbfa; --panel: #ffffff; --ink: #16161a; --muted: #55585f;
  --line: #e0e0dc; --accent: #2748b8; --accent-ink: #ffffff;
  --bar: #2748b8; --track: #ececea;
  --danger: #98240f; --danger-ink: #ffffff;
  --warn-bg: #fff4d6; --warn-line: #d9ac33;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14151a; --panel: #1c1e25; --ink: #e9e9ec; --muted: #a3a7b2;
    --line: #30333c; --accent: #94b0ff; --accent-ink: #10131a;
    --bar: #6f8ff0; --track: #2a2d36;
    --danger: #ff9d86; --danger-ink: #2a0d06;
    --warn-bg: #372e12; --warn-line: #8a7226;
  }
}

* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--ink);
  font: 16px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
main { max-width: 60rem; margin: 0 auto; padding: 1.5rem 1rem 3rem; }
h1 { font-size: 1.6rem; margin: .2rem 0 .4rem; }
h2 { font-size: 1.15rem; margin: 0 0 .6rem; }
h3 { font-size: 1rem; margin: 1.2rem 0 .3rem; }
a { color: var(--accent); }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .875em; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 2px; }

.top {
  display: flex; flex-wrap: wrap; gap: .75rem 1.25rem; align-items: center;
  padding: .75rem 1rem; border-bottom: 1px solid var(--line); background: var(--panel);
}
.brand { font-weight: 650; text-decoration: none; color: var(--ink); }
.nav { display: flex; flex-wrap: wrap; gap: 1rem; align-items: center; margin-left: auto; }
.foot { max-width: 60rem; margin: 0 auto; padding: 0 1rem 2rem; color: var(--muted); font-size: .85rem; }

.card {
  background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  padding: 1.1rem 1.15rem; margin: 1.1rem 0;
}
.card.narrow { max-width: 26rem; margin: 2.5rem auto; }
.card.danger { border-color: var(--danger); }
.card.reveal { border-color: var(--warn-line); background: var(--warn-bg); }
.muted, .hint, .note { color: var(--muted); }
.hint, .note { font-size: .875rem; }
.note { max-width: 52rem; }
.error {
  background: var(--warn-bg); border: 1px solid var(--warn-line);
  border-radius: 8px; padding: .6rem .75rem; margin: 0 0 .9rem;
}
.warn { border-left: 3px solid var(--warn-line); padding-left: .7rem; }
.reasons li { margin-bottom: .6rem; }

label { display: block; font-weight: 600; margin: .9rem 0 .3rem; font-size: .9rem; }
input[type="email"], input[type="password"], input[type="text"] {
  width: 100%; padding: .5rem .6rem; font: inherit; color: var(--ink);
  background: var(--bg); border: 1px solid var(--line); border-radius: 7px;
}
button {
  font: inherit; font-weight: 600; cursor: pointer; margin-top: .8rem;
  padding: .5rem .9rem; border-radius: 7px;
  background: var(--accent); color: var(--accent-ink); border: 1px solid transparent;
}
.button { display: inline-block; text-decoration: none; padding: .5rem .9rem; border-radius: 7px;
  background: var(--accent); color: var(--accent-ink); font-weight: 600; }
button.linkish { background: none; border: none; color: var(--accent); padding: 0; margin: 0;
  text-decoration: underline; font-weight: 400; }
button.danger-outline { background: none; color: var(--danger); border-color: var(--danger);
  margin: 0; padding: .25rem .6rem; font-size: .85rem; }
button.danger-solid { background: var(--danger); color: var(--danger-ink); }
summary { cursor: pointer; font-weight: 600; margin-top: .5rem; }

.stats { display: grid; gap: .75rem; grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr)); margin-top: 1rem; }
.stat { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: .8rem .9rem; }
.stat-label, .stat-note { display: block; font-size: .78rem; color: var(--muted); }
.stat-value { display: block; font-size: 1.7rem; font-weight: 650; line-height: 1.2; }

.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
caption { text-align: left; }
th, td { text-align: left; padding: .4rem .5rem; border-bottom: 1px solid var(--line); vertical-align: middle; }
th[scope="col"] { font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
td.numeric, th.numeric { text-align: right; font-variant-numeric: tabular-nums; }
td.barcell { width: 45%; min-width: 8rem; }
.bar { background: var(--track); border-radius: 3px; height: .7rem; }
.bar > span { display: block; height: 100%; background: var(--bar); border-radius: 3px; }

.snippet { margin: .9rem 0; }
.snippet figcaption { font-size: .78rem; color: var(--muted); margin-bottom: .25rem; }
pre {
  margin: 0; padding: .75rem .85rem; overflow-x: auto; border-radius: 8px;
  background: var(--track); border: 1px solid var(--line);
}
pre.keyout { font-size: 1rem; font-weight: 600; user-select: all; background: var(--panel); }
.path { margin: .2rem 0; font-size: .85rem; }
.tag { font-size: .75rem; padding: .1rem .45rem; border-radius: 999px; border: 1px solid var(--line); }
.tag.on { border-color: var(--accent); color: var(--accent); }
.tag.off { color: var(--muted); }

.sr-only {
  position: absolute; width: 1px; height: 1px; overflow: hidden;
  clip: rect(0 0 0 0); clip-path: inset(50%); white-space: nowrap;
}
/* Off-screen rather than display:none, because a hidden element cannot take focus and a
   skip link that cannot be focused is not a skip link. */
.skip { position: absolute; left: -100vw; top: 0; z-index: 2; padding: .5rem .8rem;
  background: var(--panel); border: 1px solid var(--accent); }
.skip:focus { left: .5rem; top: .5rem; }
`;

/* ----------------------------------------------------- public PII scanner */

/**
 * The public scanner page. No account, no key, and no nav — `layout`'s `nav` defaults off,
 * which is what keeps a logged-out stranger from being shown a logged-in chrome.
 *
 * The honesty requirement is the design constraint here, not a footnote. A scan from
 * outside sees static HTML and inline script and nothing else, and a report that does not
 * say so reads as "your app is clean" when it means "we found nothing where we could look".
 * So `blindSpots` is rendered with the same weight as the findings, and a zero-finding
 * result leads with what was not checked rather than with a reassuring tick.
 */
export function scanPage(opts: {
  url?: string;
  report?: ScanReport;
  error?: string;
  cached?: boolean;
}): string {
  const value = escapeHtml(opts.url ?? '');

  const form = `<form method="post" action="/scan" class="scanform">
    <label for="url">Page URL</label>
    <input id="url" name="url" type="url" value="${value}" required
           placeholder="https://your-app.example.com" aria-describedby="scan-hint">
    <p class="hint" id="scan-hint">
      Public pages only, over http or https, on the default port. Nothing about this scan is
      stored beyond a five-minute cache.
    </p>
    <button type="submit">Scan this page</button>
  </form>`;

  return layout({
    title: 'Free PII leak scan — Percentile',
    children: `<section class="card">
  <h1>Is your app leaking personal data?</h1>
  <p class="muted">
    Paste a URL. We fetch the page and check whether analytics calls in it are putting
    emails, phone numbers or other personal data into event properties. No account, no
    signup, no key.
  </p>
  ${errorBox(opts.error)}
  ${form}
</section>
${opts.report ? scanReport(opts.report, opts.cached ?? false) : ''}`,
  });
}

function scanReport(report: ScanReport, cached: boolean): string {
  if (!report.ok) {
    return `<section class="card">
  <h2>Could not scan that page</h2>
  <p class="error" role="alert">${escapeHtml(report.error ?? 'The page could not be fetched.')}</p>
  <p class="muted">Nothing was stored. Check the URL is reachable from the public internet.</p>
</section>`;
  }

  const findings = report.findings.length
    ? `<table>
  <caption>What we found</caption>
  <thead><tr><th scope="col">Rule</th><th scope="col">Where</th><th scope="col">Excerpt</th><th scope="col">Severity</th></tr></thead>
  <tbody>
    ${report.findings
      .map(
        (f) => `<tr>
      <td><code>${escapeHtml(f.kind)}</code></td>
      <td>${escapeHtml(f.where)}</td>
      <td><code>${escapeHtml(f.sample)}</code></td>
      <td>${escapeHtml(f.severity)}</td>
    </tr>`,
      )
      .join('\n    ')}
  </tbody>
</table>
<p class="muted">
  Excerpts are redacted before they reach this page — we do not repeat the leaked value back
  to you, because that would make this report a second copy of the leak.
</p>`
    : `<p><strong>No personal data found in the analytics calls we could see.</strong></p>
<p class="muted">
  That is not the same as "your app does not leak". Read what this scan cannot see, below —
  it is most of the surface.
</p>`;

  const list = (items: string[]): string =>
    items.length
      ? `<ul>${items.map((i) => `<li>${escapeHtml(i)}</li>`).join('')}</ul>`
      : '<p class="muted">Nothing recorded.</p>';

  return `<section class="card">
  <h2>Report${cached ? ' <span class="muted">(cached)</span>' : ''}</h2>
  <p class="muted">
    <code>${escapeHtml(report.url)}</code> — fetched ${escapeHtml(report.fetchedAt)}
  </p>
  ${findings}
</section>
<section class="card">
  <h2>What we checked</h2>
  ${list(report.checked)}
</section>
<section class="card">
  <h2>What this scan cannot see</h2>
  <p class="muted">
    A scan from outside your app is a narrow view. These are structural limits, not caveats
    we expect to remove.
  </p>
  ${list(report.blindSpots)}
  <p>
    The same check runs on every event you send us, where none of these blind spots apply —
    that is what <code>check_pii_leaks</code> reads. <a href="/signup">Create an account</a>
    to get it on your real traffic.
  </p>
</section>`;
}
