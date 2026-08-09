/**
 * Signup, login, and API key management.
 *
 * The smallest thing that lets a stranger self-serve: one user owns one workspace and holds
 * one active API key. No teams, no roles, no invitations, no SSO, no email verification, no
 * password reset. Each of those is a real product decision and none of them is needed to
 * find out whether anyone wants this.
 *
 * The two omissions worth naming, because they look like oversights:
 *
 *  - **No email verification.** Nothing is sent to the address, so an unverified address
 *    costs an attacker nothing and protects nobody. It becomes necessary the moment email
 *    is used for password reset or billing.
 *  - **No password reset.** Which means a forgotten password is an unrecoverable account
 *    today. That is acceptable only while every user is an early one who can be helped by
 *    hand, and it is the first thing to build after this ships.
 *
 * Handlers content-negotiate: a JSON request gets JSON, a form post gets a redirect. That
 * is what lets the Phase 5 HTML pages post directly to the same endpoints instead of
 * carrying a duplicate set of form handlers.
 */

import type { Hono } from 'hono';
import { randomUUID } from 'node:crypto';

import { hashApiKey, mintApiKey } from './api-key.ts';
import { hashPassword, passwordProblem, verifyPassword } from './password.ts';
import {
  clearedSessionCookie,
  issueSession,
  readSession,
  SESSION_COOKIE,
  sessionCookie,
} from './session.ts';
import { AUTH_LIMIT, clientIp, type RateLimiter } from './rate-limit.ts';
import type { Store, UserRecord } from './store.ts';

export interface AuthDeps {
  store: Store;
  rootSecret: string;
  limiter: RateLimiter;
  /** False only for local plain-http development; a Secure cookie is dropped over http. */
  secureCookies: boolean;
}

/** Resolve the logged-in user from the session cookie, or null. */
export async function currentUser(
  c: { req: { header: (name: string) => string | undefined } },
  deps: AuthDeps,
): Promise<UserRecord | null> {
  const cookie = parseCookies(c.req.header('cookie'))[SESSION_COOKIE];
  const userId = readSession(deps.rootSecret, cookie);
  return userId ? deps.store.userById(userId) : null;
}

export function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of header?.split(';') ?? []) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    out[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
  }
  return out;
}

/** Accept both `application/json` and form posts, so one handler serves the API and the UI. */
async function readBody(c: {
  req: { header: (n: string) => string | undefined; json: () => Promise<unknown>; parseBody: () => Promise<unknown> };
}): Promise<Record<string, string>> {
  const type = c.req.header('content-type') ?? '';
  const raw = type.includes('application/json')
    ? await c.req.json().catch(() => ({}))
    : await c.req.parseBody().catch(() => ({}));
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries((raw ?? {}) as Record<string, unknown>)) {
    if (typeof v === 'string') out[k] = v;
  }
  return out;
}

function wantsJson(c: { req: { header: (n: string) => string | undefined } }): boolean {
  const type = c.req.header('content-type') ?? '';
  const accept = c.req.header('accept') ?? '';
  return type.includes('application/json') || accept.includes('application/json');
}

const EMAIL_PATTERN = /^[^@\s]+@[^@\s.]+\.[^@\s]+$/;

export function registerAuthRoutes(app: Hono, deps: AuthDeps): void {
  const { store, rootSecret, limiter, secureCookies } = deps;

  app.post('/auth/signup', async (c) => {
    const gate = limiter.check(`auth:${clientIp(c.req.raw.headers)}`, AUTH_LIMIT);
    if (!gate.allowed) return fail(c, 429, 'Too many attempts. Try again shortly.', gate.retryAfter);

    const body = await readBody(c);
    const email = (body.email ?? '').trim().toLowerCase();
    const password = body.password ?? '';

    if (!EMAIL_PATTERN.test(email)) return fail(c, 400, 'Enter a valid email address.');
    const problem = passwordProblem(password);
    if (problem) return fail(c, 400, problem);

    if (await store.userByEmail(email)) {
      // Deliberately explicit. Signup is one of the few places where hiding whether an
      // account exists costs more than it buys: the user cannot proceed without knowing,
      // and the same fact is discoverable by trying to sign up anyway.
      return fail(c, 409, 'An account with that email already exists. Log in instead.');
    }

    const workspaceId = `ws_${randomUUID().replace(/-/g, '').slice(0, 20)}`;
    const userId = `usr_${randomUUID().replace(/-/g, '').slice(0, 20)}`;

    await store.upsertProfile({
      workspaceId,
      builder: 'unknown',
      vertical: 'unknown',
      sizeBucket: '1-100',
      // Co-op enrolment stays off. Product 2 is cut; nothing in signup may opt anyone in.
      coopEnrolled: false,
    });
    await store.createUser({
      userId,
      email,
      passwordHash: await hashPassword(password),
      workspaceId,
      createdAt: new Date().toISOString(),
    });

    const minted = mintApiKey();
    await store.insertApiKey({
      keyId: `key_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
      workspaceId,
      keyHash: minted.keyHash,
      prefix: minted.prefix,
      createdAt: new Date().toISOString(),
      revokedAt: null,
    });

    c.header('set-cookie', sessionCookie(issueSession(rootSecret, userId), { secure: secureCookies }));

    if (wantsJson(c)) {
      // The only time the key is ever returned. It is not recoverable afterwards.
      return c.json({ workspaceId, apiKey: minted.key, prefix: minted.prefix }, 201);
    }
    // The key is passed once through the redirect so the settings page can show it.
    return c.redirect(`/settings?new_key=${encodeURIComponent(minted.key)}`, 303);
  });

  app.post('/auth/login', async (c) => {
    const gate = limiter.check(`auth:${clientIp(c.req.raw.headers)}`, AUTH_LIMIT);
    if (!gate.allowed) return fail(c, 429, 'Too many attempts. Try again shortly.', gate.retryAfter);

    const body = await readBody(c);
    const email = (body.email ?? '').trim().toLowerCase();
    const user = await store.userByEmail(email);

    // Same message and roughly the same work either way — a "no such user" that returns
    // faster than a "wrong password" is an account enumeration oracle.
    const ok = user
      ? await verifyPassword(body.password ?? '', user.passwordHash)
      : await verifyPassword(body.password ?? '', DUMMY_HASH);

    if (!user || !ok) return fail(c, 401, 'Email or password is incorrect.');

    c.header('set-cookie', sessionCookie(issueSession(rootSecret, user.userId), { secure: secureCookies }));
    return wantsJson(c)
      ? c.json({ ok: true, workspaceId: user.workspaceId })
      : c.redirect('/metrics', 303);
  });

  app.post('/auth/logout', (c) => {
    c.header('set-cookie', clearedSessionCookie({ secure: secureCookies }));
    return wantsJson(c) ? c.json({ ok: true }) : c.redirect('/login', 303);
  });

  /** Rotate: mint a new key and revoke every existing one, so exactly one stays live. */
  app.post('/api/keys/regenerate', async (c) => {
    const user = await currentUser(c, deps);
    if (!user) return fail(c, 401, 'Not signed in.');

    for (const existing of await store.apiKeysForWorkspace(user.workspaceId)) {
      if (!existing.revokedAt) await store.revokeApiKey(user.workspaceId, existing.keyId);
    }

    const minted = mintApiKey();
    await store.insertApiKey({
      keyId: `key_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
      workspaceId: user.workspaceId,
      keyHash: minted.keyHash,
      prefix: minted.prefix,
      createdAt: new Date().toISOString(),
      revokedAt: null,
    });

    return wantsJson(c)
      ? c.json({ apiKey: minted.key, prefix: minted.prefix })
      : c.redirect(`/settings?new_key=${encodeURIComponent(minted.key)}`, 303);
  });

  app.post('/api/keys/:keyId/revoke', async (c) => {
    const user = await currentUser(c, deps);
    if (!user) return fail(c, 401, 'Not signed in.');

    // Scoped to the caller's own workspace, so a guessed key id from another account
    // cannot be revoked.
    const revoked = await store.revokeApiKey(user.workspaceId, c.req.param('keyId'));
    if (!revoked) return fail(c, 404, 'No such active key.');
    return wantsJson(c) ? c.json({ ok: true }) : c.redirect('/settings', 303);
  });

  /** Delete everything this workspace holds. Irreversible and says so in the UI. */
  app.post('/api/workspace/delete', async (c) => {
    const user = await currentUser(c, deps);
    if (!user) return fail(c, 401, 'Not signed in.');

    // The settings page asks the user to type DELETE. That was a browser-side constraint
    // only, which makes it a mis-click guard and not much else — a form posted from
    // anywhere, or with validation bypassed, still wiped the workspace. Enforcing it here
    // is what makes the confirmation mean something.
    const body = await readBody(c);
    if (body.confirm !== 'DELETE') {
      return fail(c, 400, 'Type DELETE to confirm. Nothing was deleted.');
    }

    const removed = await store.purgeWorkspace(user.workspaceId);
    c.header('set-cookie', clearedSessionCookie({ secure: secureCookies }));
    return wantsJson(c) ? c.json({ ok: true, eventsDeleted: removed }) : c.redirect('/', 303);
  });
}

/**
 * A hash to verify against when the account does not exist, so a login attempt costs the
 * same scrypt work either way. The password it encodes is unguessable and unused.
 */
const DUMMY_HASH =
  'scrypt$32768$8$1$AAAAAAAAAAAAAAAAAAAAAA==$' +
  'ZGVsaWJlcmF0ZWx5LW5ldmVyLW1hdGNoZXMtYW55LXJlYWwtcGFzc3dvcmQtdmFsdWUtaGVyZS0wMDAwMDAwMDA=';

function fail(
  c: {
    json: (body: unknown, status?: number) => Response;
    header: (name: string, value: string) => void;
  },
  status: number,
  message: string,
  retryAfter?: number,
): Response {
  if (retryAfter !== undefined) c.header('retry-after', String(retryAfter));
  return c.json({ error: message }, status);
}
