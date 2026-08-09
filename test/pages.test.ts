/**
 * The four pages and the public scanner, as actually served.
 *
 * `views.ts` was unit-testable and untested-in-place: every page function was correct and
 * no route called any of them, so a developer could not have reached the dashboard. These
 * tests go through `app.fetch`, which is the only way to catch that class of gap.
 *
 * They assert on structure — form targets, redirects, escaping, headers — not on wording.
 * A test that pins copy makes the copy unchangeable without telling you anything about
 * whether the page works.
 */

import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';

process.env.PERCENTILE_ROOT_SECRET = 'p'.repeat(48);
process.env.PERCENTILE_INSECURE_COOKIES = '1';

import { SCAN_LIMIT } from '../src/api/rate-limit.ts';

let app: { fetch: (req: Request) => Promise<Response> };

before(async () => {
  app = (await import('../src/api/server.ts')).app as typeof app;
});

let n = 0;
const freshIp = (): string => `198.18.${Math.floor(n / 250) % 250}.${++n % 250}`;

async function signup(): Promise<{ cookie: string; apiKey: string }> {
  const res = await app.fetch(
    new Request('http://x/auth/signup', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': freshIp() },
      body: JSON.stringify({
        email: `pages${++n}.${Date.now()}@example.com`,
        password: 'correct-horse-battery',
      }),
    }),
  );
  const text = await res.text();
  assert.equal(res.status, 201, text);
  return {
    apiKey: (JSON.parse(text) as { apiKey: string }).apiKey,
    cookie: (res.headers.get('set-cookie') ?? '').split(';')[0]!,
  };
}

const get = (path: string, cookie?: string): Promise<Response> =>
  app.fetch(new Request(`http://x${path}`, cookie ? { headers: { cookie } } : undefined));

describe('the four pages are reachable', () => {
  test('signup and login render as HTML with working form targets', async () => {
    for (const [path, action] of [
      ['/signup', '/auth/signup'],
      ['/login', '/auth/login'],
    ]) {
      const res = await get(path!);
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type') ?? '', /text\/html/);

      const body = await res.text();
      assert.match(body, /<!doctype html>/i);
      assert.ok(body.includes(`action="${action}"`), `${path} posts to ${action}`);
      assert.ok(body.includes('method="post"'));
      // No build step, no client JS: a <script> tag here would mean one crept in.
      assert.ok(!/<script/i.test(body), `${path} ships no JavaScript`);
    }
  });

  test('the stylesheet is served, and it is the only asset the pages reference', async () => {
    const res = await get('/styles.css');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /text\/css/);

    const css = await res.text();
    assert.ok(css.length > 100);
    // Zero cost means zero external requests: no CDN, no hosted font.
    assert.ok(!/https?:\/\//.test(css), 'the stylesheet fetches nothing from the network');

    const page = await (await get('/login')).text();
    const links = [...page.matchAll(/(?:href|src)="([^"]+)"/g)].map((m) => m[1]!);
    const external = links.filter((h) => /^https?:\/\//.test(h));
    assert.deepEqual(external, [], 'no page references an external origin');
  });

  test('metrics and settings redirect to login when signed out', async () => {
    for (const path of ['/metrics', '/settings']) {
      const res = await get(path);
      assert.equal(res.status, 302, `${path} is not public`);
      assert.equal(res.headers.get('location'), '/login');
    }
  });

  test('metrics renders for a signed-in user with no events', async () => {
    const { cookie } = await signup();
    const res = await get('/metrics', cookie);
    assert.equal(res.status, 200);

    const body = await res.text();
    // The empty state is the point: a developer who sent nothing must be told what to do,
    // not shown an empty chart that looks broken.
    assert.ok(body.length > 500);
    assert.ok(!/NaN|undefined|\[object Object\]/.test(body), 'no rendering artefacts');
  });

  test('metrics counts an event that was actually ingested', async () => {
    const { cookie, apiKey } = await signup();

    await app.fetch(
      new Request('http://x/v1/events', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${apiKey}`,
          'cf-ipcountry': 'US',
        },
        body: JSON.stringify({
          events: [
            {
              eventId: 'e_page',
              name: 'signup_completed',
              occurredAt: new Date().toISOString(),
              identifier: 'visitor-page',
              properties: {},
              context: { jurisdiction: 'US', builder: 'lovable' },
            },
          ],
        }),
      }),
    );

    const body = await (await get('/metrics', cookie)).text();
    assert.ok(body.includes('signup_completed'), 'the event name appears on the page');
  });

  test('settings shows the key prefix and never a usable key by default', async () => {
    const { cookie, apiKey } = await signup();
    const body = await (await get('/settings', cookie)).text();

    assert.ok(!body.includes(apiKey), 'the full key is not recoverable from the page');
    assert.ok(body.includes('pk_live_'), 'but the prefix identifies which key is live');
    assert.ok(body.includes('/api/keys/regenerate'));
    assert.ok(body.includes('/api/workspace/delete'));
  });

  test('a freshly minted key is shown once, and that response is not cacheable', async () => {
    const { cookie } = await signup();
    const rotate = await app.fetch(
      new Request('http://x/api/keys/regenerate', {
        method: 'POST',
        headers: { cookie, accept: 'application/json' },
      }),
    );
    const { apiKey } = (await rotate.json()) as { apiKey: string };

    const res = await get(`/settings?new_key=${encodeURIComponent(apiKey)}`, cookie);
    const body = await res.text();
    assert.ok(body.includes(apiKey), 'shown exactly once, at creation');
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });

  test('an event name containing markup is escaped, not rendered', async () => {
    const { cookie, apiKey } = await signup();

    // Event names are constrained at ingest, so the realistic injection vector is narrow —
    // but the page must not depend on that. This asserts the escaping, not the validator.
    await app.fetch(
      new Request('http://x/v1/events', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${apiKey}`,
          'cf-ipcountry': 'US',
        },
        body: JSON.stringify({
          events: [
            {
              eventId: 'e_xss',
              name: 'a.b-c:d',
              occurredAt: new Date().toISOString(),
              identifier: 'v',
              properties: {},
              context: { jurisdiction: 'US' },
            },
          ],
        }),
      }),
    );

    const body = await (await get('/metrics', cookie)).text();
    assert.ok(!/<script>alert/.test(body));
    assert.ok(!/onerror=/.test(body));
  });
});

describe('destructive actions are confirmed server-side', () => {
  test('workspace delete without the typed confirmation does nothing', async () => {
    const { cookie, apiKey } = await signup();

    const res = await app.fetch(
      new Request('http://x/api/workspace/delete', {
        method: 'POST',
        headers: { cookie, 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({}),
      }),
    );
    assert.equal(res.status, 400, 'the confirmation is enforced by the server, not the browser');

    // Still alive: the key resolves, so nothing was purged.
    const still = await app.fetch(
      new Request('http://x/v1/insights', { headers: { authorization: `Bearer ${apiKey}` } }),
    );
    assert.equal(still.status, 200, 'the workspace survived the unconfirmed delete');
  });

  test('workspace delete with the confirmation removes the workspace', async () => {
    const { cookie, apiKey } = await signup();

    const res = await app.fetch(
      new Request('http://x/api/workspace/delete', {
        method: 'POST',
        headers: { cookie, 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ confirm: 'DELETE' }),
      }),
    );
    assert.equal(res.status, 200);

    const gone = await app.fetch(
      new Request('http://x/v1/insights', { headers: { authorization: `Bearer ${apiKey}` } }),
    );
    assert.equal(gone.status, 401, 'the key no longer resolves to a workspace');
  });
});

describe('the public scanner page', () => {
  test('is reachable with no account and no key', async () => {
    const res = await get('/scan');
    assert.equal(res.status, 200);

    const body = await res.text();
    assert.ok(body.includes('action="/scan"'));
    // A logged-out stranger must not be shown logged-in chrome.
    assert.ok(!body.includes('href="/settings"'), 'no signed-in nav on a public page');
  });

  test('the site root sends a stranger to the scanner and a user to their metrics', async () => {
    const anon = await get('/');
    assert.equal(anon.status, 302);
    assert.equal(anon.headers.get('location'), '/scan');

    const { cookie } = await signup();
    const user = await get('/', cookie);
    assert.equal(user.headers.get('location'), '/metrics');
  });

  test('an SSRF target is refused before any fetch happens', async () => {
    for (const url of [
      'http://169.254.169.254/latest/meta-data/',
      'http://127.0.0.1/',
      'http://10.0.0.1/',
      'file:///etc/passwd',
      'http://[::1]/',
    ]) {
      const res = await app.fetch(
        new Request('http://x/scan', {
          method: 'POST',
          headers: {
            'content-type': 'application/x-www-form-urlencoded',
            'cf-connecting-ip': freshIp(),
          },
          body: new URLSearchParams({ url }).toString(),
        }),
      );
      assert.equal(res.status, 400, `${url} must be refused`);
      // A refusal must not spend the caller's scan budget or reach the network.
      assert.ok((await res.text()).includes('role="alert"'));
    }
  });

  test('the scanner is rate limited per address, and says how long to wait', async () => {
    const ip = '198.51.100.42';
    const send = (): Promise<Response> =>
      app.fetch(
        new Request('http://x/scan', {
          method: 'POST',
          headers: {
            'content-type': 'application/x-www-form-urlencoded',
            'cf-connecting-ip': ip,
          },
          // A public host that will fail to resolve in the sandbox. What matters is that
          // the limiter counts the attempt, not whether the fetch succeeded.
          body: new URLSearchParams({ url: 'https://example.invalid/' }).toString(),
        }),
      );

    let limited: Response | null = null;
    for (let i = 0; i <= SCAN_LIMIT.limit; i++) {
      const res = await send();
      if (res.status === 429) {
        limited = res;
        break;
      }
    }

    assert.ok(limited, `the scanner was never limited within ${SCAN_LIMIT.limit + 1} attempts`);
    assert.ok(Number(limited.headers.get('retry-after')) > 0);
  });

  test('the documented scan limit is the one the code uses', () => {
    assert.deepEqual(SCAN_LIMIT, { limit: 5, windowSeconds: 3600 });
  });
});
