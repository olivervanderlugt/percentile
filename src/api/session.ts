/**
 * Sessions — signed, httpOnly cookies. No server-side session table.
 *
 * The cookie carries `userId.expiresAt` plus an HMAC over both. Nothing secret is in it and
 * nothing in it is trusted without the signature checking out. This is stateless on purpose:
 * a session table would be a second thing to migrate, expire and clean up, and the MVP has
 * no requirement it would satisfy.
 *
 * The cost of stateless sessions, stated because it is a real one: **logout cannot revoke a
 * cookie that has already been issued.** `/logout` clears it from the browser, and a stolen
 * cookie stays valid until it expires. The bounded exposure is the 7-day lifetime. If
 * server-side revocation is ever needed — a "sign out everywhere" button, or a breach
 * response — that needs a session table, and it is the reason to build one.
 *
 * The signing key is derived from `PERCENTILE_ROOT_SECRET` via HKDF with a distinct info
 * string, so there is one secret to manage rather than two, and the session key is still
 * cryptographically separate from the pseudonymisation key. Deriving rather than reusing
 * matters: signing cookies with the same key that produces subject pseudonyms would let a
 * cookie-forging oracle bear on the pseudonymisation.
 */

import { createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';

export const SESSION_COOKIE = 'pct_session';

/** Seven days. Long enough not to be annoying, short enough to bound a stolen cookie. */
export const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;

function signingKey(rootSecret: string): Buffer {
  return Buffer.from(
    hkdfSync('sha256', Buffer.from(rootSecret, 'utf8'), Buffer.alloc(0), 'percentile/session/v1', 32),
  );
}

function sign(rootSecret: string, payload: string): string {
  return createHmac('sha256', signingKey(rootSecret)).update(payload).digest('base64url');
}

export function issueSession(rootSecret: string, userId: string, now = Date.now()): string {
  const expiresAt = Math.floor(now / 1000) + SESSION_TTL_SECONDS;
  const payload = `${encodeURIComponent(userId)}.${expiresAt}`;
  return `${payload}.${sign(rootSecret, payload)}`;
}

/** Returns the userId, or null for anything that is not a currently-valid signed cookie. */
export function readSession(rootSecret: string, cookie: string | undefined, now = Date.now()): string | null {
  if (!cookie) return null;
  const parts = cookie.split('.');
  if (parts.length !== 3) return null;
  const [rawUser, rawExpiry, signature] = parts as [string, string, string];

  const payload = `${rawUser}.${rawExpiry}`;
  const expected = sign(rootSecret, payload);

  // Constant-time, and length-checked first because timingSafeEqual throws on a mismatch.
  const a = Buffer.from(signature, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;

  const expiresAt = Number(rawExpiry);
  if (!Number.isFinite(expiresAt) || expiresAt * 1000 <= now) return null;

  return decodeURIComponent(rawUser);
}

/**
 * `SameSite=Lax` rather than `Strict`: it still blocks the cross-site POST that CSRF needs,
 * while letting someone who follows a link to their dashboard arrive logged in. `Secure` is
 * omitted only when explicitly running without TLS locally, because a Secure cookie is
 * silently dropped on plain http and the failure looks like "login does nothing".
 */
export function sessionCookie(value: string, opts: { secure?: boolean } = {}): string {
  const secure = opts.secure ?? true;
  return [
    `${SESSION_COOKIE}=${value}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${SESSION_TTL_SECONDS}`,
    ...(secure ? ['Secure'] : []),
  ].join('; ');
}

export function clearedSessionCookie(opts: { secure?: boolean } = {}): string {
  const secure = opts.secure ?? true;
  return [
    `${SESSION_COOKIE}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=0',
    ...(secure ? ['Secure'] : []),
  ].join('; ');
}
