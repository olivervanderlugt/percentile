/**
 * Password hashing — scrypt, from `node:crypto`.
 *
 * scrypt rather than Argon2id only because Argon2 is not in the Node standard library and
 * the constraint here is no new dependencies. scrypt is memory-hard, is what RFC 7914
 * specifies, and at these parameters is a defensible choice; if a native Argon2id binding
 * is ever acceptable, `verify()` already carries an algorithm tag so hashes can be migrated
 * in place on next login rather than by a mass reset.
 *
 * Parameters: N=2^15, r=8, p=1 — roughly 32 MB and ~100ms per hash on current hardware.
 * That is the knob that matters: it is chosen to be slow enough to make offline guessing of
 * a human-chosen password expensive, and fast enough that a login is not a visible pause.
 *
 * Encoded form: `scrypt$N$r$p$<salt-b64>$<hash-b64>`. The parameters travel with the hash so
 * that raising them later does not invalidate existing passwords.
 */

import { randomBytes, scrypt, timingSafeEqual, type ScryptOptions } from 'node:crypto';

/**
 * Hand-rolled rather than `promisify(scrypt)`, which resolves to the overload without an
 * options argument and so drops the cost parameters silently — the failure mode being a
 * password hashed at Node's defaults while the code claims N=32768.
 */
function scryptAsync(
  password: string,
  salt: Buffer,
  keylen: number,
  options: ScryptOptions,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, keylen, options, (err, derived) => {
      if (err) reject(err);
      else resolve(derived);
    });
  });
}

const N = 32_768;
const R = 8;
const P = 1;
const SALT_BYTES = 16;
const KEY_BYTES = 64;

/**
 * scrypt needs `maxmem` above roughly 128 * N * r bytes, and Node's default (32 MB) is
 * exactly at the boundary for these parameters. Stating it explicitly avoids an error that
 * would otherwise appear only once someone raised N.
 */
const MAXMEM = 192 * 1024 * 1024;

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const derived = await scryptAsync(password.normalize('NFKC'), salt, KEY_BYTES, {
    N,
    r: R,
    p: P,
    maxmem: MAXMEM,
  });
  return ['scrypt', N, R, P, salt.toString('base64'), derived.toString('base64')].join('$');
}

/**
 * Verify a password against an encoded hash. Never throws on malformed input — a corrupt or
 * unrecognised hash is a failed login, not a 500 that tells an attacker they found an edge.
 */
export async function verifyPassword(password: string, encoded: string): Promise<boolean> {
  try {
    const [scheme, n, r, p, saltB64, hashB64] = encoded.split('$');
    if (scheme !== 'scrypt' || !n || !r || !p || !saltB64 || !hashB64) return false;

    const expected = Buffer.from(hashB64, 'base64');
    // A hash whose digest decodes to nothing would otherwise verify against ANY password:
    // scrypt would be asked for a zero-length key and `timingSafeEqual` on two empty
    // buffers is true. Reject anything shorter than a real digest.
    if (expected.length < 32) return false;

    const derived = await scryptAsync(
      password.normalize('NFKC'),
      Buffer.from(saltB64, 'base64'),
      expected.length,
      { N: Number(n), r: Number(r), p: Number(p), maxmem: MAXMEM },
    );

    return derived.length === expected.length && timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

/** Minimum viable password policy. Length is the only rule that reliably helps. */
export function passwordProblem(password: string): string | null {
  if (password.length < 12) return 'Password must be at least 12 characters.';
  if (password.length > 256) return 'Password must be at most 256 characters.';
  return null;
}
