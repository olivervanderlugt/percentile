/**
 * API key minting and hashing.
 *
 * A key is 32 bytes of CSPRNG output, base64url-encoded, behind a `pk_live_` prefix. It is
 * shown once, at creation, and never stored — only its SHA-256 digest is.
 *
 * SHA-256 rather than a password KDF is the right call *here* and the wrong call for
 * passwords. A KDF's slowness buys resistance to offline guessing of a low-entropy secret.
 * These keys carry 256 bits of entropy, so there is nothing to guess: an attacker with the
 * digest table gains nothing by grinding it, and a per-request Argon2 verification would
 * put ~100ms on the hot ingest path for no security gain. Passwords, which humans choose,
 * go through scrypt — see `password.ts`.
 */

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const KEY_BYTES = 32;
export const KEY_PREFIX = 'pk_live_';

export interface MintedKey {
  /** The full key. Shown to the user once and then unrecoverable. */
  key: string;
  keyHash: string;
  /** First 8 characters of the random part, for display: `pk_live_a1b2c3d4…`. */
  prefix: string;
}

export function mintApiKey(): MintedKey {
  const secret = randomBytes(KEY_BYTES).toString('base64url');
  const key = `${KEY_PREFIX}${secret}`;
  return { key, keyHash: hashApiKey(key), prefix: `${KEY_PREFIX}${secret.slice(0, 8)}` };
}

export function hashApiKey(key: string): string {
  return createHash('sha256').update(key, 'utf8').digest('hex');
}

/**
 * Constant-time digest comparison, for callers that compare two hashes directly rather
 * than looking one up by index.
 */
export function keyHashEquals(a: string, b: string): boolean {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
}
