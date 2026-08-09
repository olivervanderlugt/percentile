/**
 * Signup, login, API keys and rate limiting.
 *
 * The property that matters end to end is the one in the brief: a stranger can sign up, get
 * a key, send an event with it, and see it counted, with nobody doing anything by hand.
 * `the whole self-serve path` below is that, start to finish, and it is the test to read
 * first — the rest pin down the individual pieces it depends on.
 */

import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';

process.env.PERCENTILE_ROOT_SECRET = 'a'.repeat(48);
// The test client speaks plain http, and a Secure cookie would be dropped rather than sent
// back — which would look like "login silently does nothing".
process.env.PERCENTILE_INSECURE_COOKIES = '1';

import { hashPassword, passwordProblem, verifyPassword } from '../src/api/password.ts';
import { issueSession, readSession, SESSION_COOKIE } from '../src/api/session.ts';
import { AUTH_LIMIT, INGEST_LIMIT, RateLimiter } from '../src/api/rate-limit.ts';
import { hashApiKey, mintApiKey, KEY_PREFIX } from '../src/api/api-key.ts';

let app: { fetch: (req: Request) => Promise<Response> };

before(async () => {
  app = (await import('../src/api/server.ts')).app as typeof app;
});

let counter = 0;
const freshEmail = (): string => `user${++counter}.${Date.now()}@example.com`;

/**
 * A distinct client IP per request. The auth limiter buckets by IP, and without this every
 * test in the file shares one bucket and the tenth signup gets a 429 — which is the limiter
 * working, not a bug, but it makes the other tests unreadable.
 */
let ipCounter = 0;
const freshIp = (): string => `203.0.113.${++ipCounter % 254}`;

const json = (body: unknown, ip = freshIp()): RequestInit => ({
  method: 'POST',
  headers: { 'content-type': 'application/json', 'cf-connecting-ip': ip },
  body: JSON.stringify(body),
});

async function signup(email = freshEmail(), password = 'correct-horse-battery'): Promise<{
  apiKey: string;
  workspaceId: string;
  cookie: string;
  email: string;
  password: string;
}> {
  const res = await app.fetch(new Request('http://x/auth/signup', json({ email, password })));
  const text = await res.text();
  assert.equal(res.status, 201, text);
  const body = JSON.parse(text) as { apiKey: string; workspaceId: string };
  const cookie = res.headers.get('set-cookie') ?? '';
  return { ...body, cookie: cookie.split(';')[0]!, email, password };
}

describe('signup and login', () => {
  test('the whole self-serve path: sign up, get a key, send an event, see it counted', async () => {
    const { apiKey, workspaceId } = await signup();

    assert.ok(apiKey.startsWith(KEY_PREFIX), 'the key is recognisable on sight');
    assert.ok(apiKey.length > 40, 'and is high-entropy rather than a short token');

    const ingest = await app.fetch(
      new Request('http://x/v1/events', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${apiKey}`,
          // A US connection, so the default posture permits product_analytics without an
          // explicit grant and this test is about auth rather than consent.
          'cf-ipcountry': 'US',
        },
        body: JSON.stringify({
          events: [
            {
              eventId: 'e_selfserve',
              name: 'signup_completed',
              occurredAt: new Date().toISOString(),
              identifier: 'visitor-1',
              properties: {},
              context: { jurisdiction: 'US', builder: 'lovable' },
            },
          ],
        }),
      }),
    );
    assert.equal(ingest.status, 200);
    assert.equal(((await ingest.json()) as { accepted: number }).accepted, 1);

    const insights = await app.fetch(
      new Request('http://x/v1/insights', { headers: { authorization: `Bearer ${apiKey}` } }),
    );
    const body = (await insights.json()) as {
      workspaceId: string;
      metrics: Record<string, number>;
    };
    assert.equal(body.workspaceId, workspaceId);
    assert.equal(body.metrics.signup_completed, 1, 'the event the stranger sent is counted');
  });

  test('a leaked property surfaces on /v1/insights/redactions against the real server', async () => {
    // The `check_pii_leaks` MCP tool reads this path. It was calling an endpoint that did
    // not exist, so it 404'd against a real server and passed only against a stub — which
    // is exactly the failure a stubbed test cannot catch. This one uses the real app.
    const { apiKey } = await signup();

    const send = await app.fetch(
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
              eventId: 'e_leak',
              name: 'signup_completed',
              occurredAt: new Date().toISOString(),
              identifier: 'visitor-leak',
              properties: { user_email: 'alice@example.com', plan: 'pro' },
              context: { jurisdiction: 'US', builder: 'lovable' },
            },
          ],
        }),
      }),
    );
    assert.equal(send.status, 200);

    const res = await app.fetch(
      new Request('http://x/v1/insights/redactions', {
        headers: { authorization: `Bearer ${apiKey}` },
      }),
    );
    assert.equal(res.status, 200);

    const body = (await res.json()) as {
      leaks: Array<{ property: string; rule: string; occurrences: number }>;
      note: string;
    };
    const leak = body.leaks.find((l) => l.property === 'user_email');
    assert.ok(leak, 'the property that carried an email is reported');
    assert.equal(leak.occurrences, 1);
    assert.ok(!JSON.stringify(body).includes('alice@example.com'), 'the VALUE never comes back');
    assert.ok(!body.leaks.some((l) => l.property === 'plan'), 'a clean property is not reported');
  });

  test('redactions requires a key', async () => {
    const res = await app.fetch(new Request('http://x/v1/insights/redactions'));
    assert.equal(res.status, 401);
  });

  test('rejects a bad email and a short password', async () => {
    const bad = await app.fetch(
      new Request('http://x/auth/signup', json({ email: 'nope', password: 'correct-horse-battery' })),
    );
    assert.equal(bad.status, 400);

    const short = await app.fetch(
      new Request('http://x/auth/signup', json({ email: freshEmail(), password: 'short' })),
    );
    assert.equal(short.status, 400);
    assert.match(((await short.json()) as { error: string }).error, /12 characters/);
  });

  test('refuses a duplicate email, case-insensitively', async () => {
    const email = freshEmail();
    await signup(email);
    const again = await app.fetch(
      new Request('http://x/auth/signup', json({ email: email.toUpperCase(), password: 'correct-horse-battery' })),
    );
    assert.equal(again.status, 409, 'case is not what makes an account distinct');
  });

  test('login issues a session cookie; a wrong password does not', async () => {
    const { email, password } = await signup();

    const ok = await app.fetch(new Request('http://x/auth/login', json({ email, password })));
    assert.equal(ok.status, 200);
    assert.match(ok.headers.get('set-cookie') ?? '', new RegExp(`^${SESSION_COOKIE}=`));
    assert.match(ok.headers.get('set-cookie') ?? '', /HttpOnly/);

    const wrong = await app.fetch(
      new Request('http://x/auth/login', json({ email, password: 'wrong-password-here' })),
    );
    assert.equal(wrong.status, 401);
    assert.equal(wrong.headers.get('set-cookie'), null);
  });

  test('an unknown email and a wrong password are indistinguishable', async () => {
    const a = await app.fetch(
      new Request('http://x/auth/login', json({ email: freshEmail(), password: 'correct-horse-battery' })),
    );
    const { email } = await signup();
    const b = await app.fetch(
      new Request('http://x/auth/login', json({ email, password: 'correct-horse-battery-x' })),
    );

    assert.equal(a.status, b.status);
    assert.deepEqual(await a.json(), await b.json(), 'the response cannot be used to enumerate accounts');
  });
});

describe('api keys', () => {
  test('a key authenticates ingest, and an unknown key does not', async () => {
    const { apiKey } = await signup();

    const good = await app.fetch(
      new Request('http://x/v1/insights', { headers: { authorization: `Bearer ${apiKey}` } }),
    );
    assert.equal(good.status, 200);

    for (const bad of [`${KEY_PREFIX}notarealkey`, '', 'Bearer', 'garbage']) {
      const res = await app.fetch(
        new Request('http://x/v1/insights', { headers: { authorization: `Bearer ${bad}` } }),
      );
      assert.equal(res.status, 401, `"${bad}" must not authenticate`);
    }
  });

  test('a revoked key stops working immediately', async () => {
    const { apiKey, cookie } = await signup();

    const list = await app.fetch(
      new Request('http://x/api/keys/regenerate', {
        method: 'POST',
        headers: { cookie, accept: 'application/json' },
      }),
    );
    assert.equal(list.status, 200);
    const rotated = (await list.json()) as { apiKey: string };

    // Regeneration revokes the previous key, which is the whole point of it.
    const old = await app.fetch(
      new Request('http://x/v1/insights', { headers: { authorization: `Bearer ${apiKey}` } }),
    );
    assert.equal(old.status, 401, 'the rotated-out key is dead');

    const fresh = await app.fetch(
      new Request('http://x/v1/insights', { headers: { authorization: `Bearer ${rotated.apiKey}` } }),
    );
    assert.equal(fresh.status, 200, 'the new key works');
    assert.notEqual(rotated.apiKey, apiKey);
  });

  test('key management requires a session', async () => {
    const res = await app.fetch(
      new Request('http://x/api/keys/regenerate', {
        method: 'POST',
        headers: { accept: 'application/json' },
      }),
    );
    assert.equal(res.status, 401);
  });

  test('the key is stored hashed, never in the clear', () => {
    const minted = mintApiKey();
    assert.equal(minted.keyHash, hashApiKey(minted.key));
    assert.notEqual(minted.keyHash, minted.key);
    assert.equal(minted.keyHash.length, 64, 'sha-256 hex');
    assert.ok(minted.prefix.length < minted.key.length, 'the prefix is not the key');
    assert.ok(minted.key.startsWith(minted.prefix), 'but it does identify it');
  });
});

describe('passwords', () => {
  test('a hash verifies against its own password and nothing else', async () => {
    const encoded = await hashPassword('correct-horse-battery');
    assert.equal(await verifyPassword('correct-horse-battery', encoded), true);
    assert.equal(await verifyPassword('correct-horse-batteru', encoded), false);
    assert.match(encoded, /^scrypt\$32768\$8\$1\$/, 'cost parameters travel with the hash');
  });

  test('two hashes of the same password differ', async () => {
    const a = await hashPassword('correct-horse-battery');
    const b = await hashPassword('correct-horse-battery');
    assert.notEqual(a, b, 'salted, so a rainbow table buys nothing');
  });

  test('a malformed hash is a failed login, not a crash', async () => {
    for (const junk of ['', 'nonsense', 'scrypt$$$$', 'argon2$x$y$z$w$v', 'scrypt$32768$8$1$!!$!!']) {
      assert.equal(await verifyPassword('correct-horse-battery', junk), false);
    }
  });

  test('the length floor is enforced', () => {
    assert.ok(passwordProblem('short'));
    assert.equal(passwordProblem('correct-horse-battery'), null);
  });
});

describe('sessions', () => {
  const secret = 'b'.repeat(48);

  test('a cookie round-trips and names its user', () => {
    const cookie = issueSession(secret, 'usr_123');
    assert.equal(readSession(secret, cookie), 'usr_123');
  });

  test('a tampered or foreign-signed cookie is rejected', () => {
    const cookie = issueSession(secret, 'usr_123');
    const [user, expiry, sig] = cookie.split('.');

    assert.equal(readSession(secret, `usr_evil.${expiry}.${sig}`), null, 'swapped subject');
    assert.equal(readSession(secret, `${user}.${expiry}.deadbeef`), null, 'forged signature');
    assert.equal(readSession('c'.repeat(48), cookie), null, 'signed with another key');
    assert.equal(readSession(secret, 'nonsense'), null);
    assert.equal(readSession(secret, undefined), null);
  });

  test('an expired cookie is rejected', () => {
    const cookie = issueSession(secret, 'usr_123', Date.now());
    const eightDaysOn = Date.now() + 8 * 24 * 60 * 60 * 1000;
    assert.equal(readSession(secret, cookie, eightDaysOn), null);
  });
});

describe('rate limiting', () => {
  test('allows up to the limit, then refuses with a retry hint', () => {
    const limiter = new RateLimiter();
    const rule = { limit: 3, windowSeconds: 60 };

    for (let i = 0; i < 3; i++) {
      assert.equal(limiter.check('k', rule).allowed, true, `request ${i + 1} is within the limit`);
    }
    const blocked = limiter.check('k', rule);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.remaining, 0);
    assert.ok(blocked.retryAfter > 0, 'the caller is told when to come back');
  });

  test('the window rolls over', () => {
    const limiter = new RateLimiter();
    const rule = { limit: 1, windowSeconds: 60 };
    const t0 = 1_000_000;

    assert.equal(limiter.check('k', rule, t0).allowed, true);
    assert.equal(limiter.check('k', rule, t0 + 1000).allowed, false);
    assert.equal(limiter.check('k', rule, t0 + 61_000).allowed, true, 'a new window is a clean slate');
  });

  test('buckets are independent', () => {
    const limiter = new RateLimiter();
    const rule = { limit: 1, windowSeconds: 60 };
    assert.equal(limiter.check('a', rule).allowed, true);
    assert.equal(limiter.check('b', rule).allowed, true, 'one key exhausting its budget does not affect another');
    assert.equal(limiter.check('a', rule).allowed, false);
  });

  test('ingest refuses over the limit and says how long to wait', async () => {
    const { apiKey } = await signup();
    const send = (): Promise<Response> =>
      app.fetch(
        new Request('http://x/v1/events', {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${apiKey}` },
          body: JSON.stringify({ events: [] }),
        }),
      );

    let limited: Response | null = null;
    // One past the limit. The bucket is per-key and this key is fresh.
    for (let i = 0; i <= INGEST_LIMIT.limit; i++) {
      const res = await send();
      if (res.status === 429) {
        limited = res;
        break;
      }
    }

    assert.ok(limited, `ingest was never limited within ${INGEST_LIMIT.limit + 1} requests`);
    assert.ok(Number(limited.headers.get('retry-after')) > 0, 'Retry-After tells the SDK when to resume');
  });

  test('a burst of logins from one address is refused', async () => {
    // Credential stuffing arrives from one address at a time. Every other test in this file
    // uses a fresh IP precisely so that this one can hold the address fixed.
    const ip = '198.51.100.7';
    let limited: Response | null = null;

    for (let i = 0; i <= AUTH_LIMIT.limit; i++) {
      const res = await app.fetch(
        new Request(
          'http://x/auth/login',
          json({ email: 'nobody@example.com', password: 'guess-guess-guess' }, ip),
        ),
      );
      if (res.status === 429) {
        limited = res;
        break;
      }
    }

    assert.ok(limited, `login was never limited within ${AUTH_LIMIT.limit + 1} attempts`);
    assert.ok(Number(limited.headers.get('retry-after')) > 0);
  });

  test('the documented limits are the ones the code uses', () => {
    // The numbers are written down in rate-limit.ts and in DEPLOY.md; this fails if one
    // moves without the other being reconsidered.
    assert.deepEqual(INGEST_LIMIT, { limit: 600, windowSeconds: 60 });
    assert.deepEqual(AUTH_LIMIT, { limit: 10, windowSeconds: 900 });
  });
});
