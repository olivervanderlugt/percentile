/**
 * Jurisdiction resolution — B4 in docs/10-legal-review.md, F-12 in docs/11-privacy-audit.md.
 *
 * The jurisdiction decides the default consent posture, and the postures are not
 * equivalent: under `EU` and `UK`, `product_analytics` resolves to `'unknown'` and the
 * event is refused outright, while under `US` and `US-CA` both `product_analytics` and
 * `benchmark_contribution` default to `'granted'` with no consent record in existence at
 * all. Whoever picks the jurisdiction therefore picks whether a subject is swept into
 * cross-workspace aggregates.
 *
 * That decision used to be made by the browser's clock. `detectJurisdiction()` in the SDK
 * reads `Intl.DateTimeFormat().resolvedOptions().timeZone`, and ingest trusted the string
 * verbatim, so setting a machine to `America/New_York` bought the US posture. A German
 * user on a US VPN got it by accident; an attacker got it by asking.
 *
 * So the client hint is now advisory and the server resolves the jurisdiction from the
 * request IP. Where the two disagree, the **stricter** posture applies — in both
 * directions. A client may volunteer a stricter jurisdiction than its IP suggests (a
 * European on holiday, a US-CA resident whose country-level IP only says `US`) and keep
 * it; it may not talk its way into a laxer one.
 */

/** Jurisdictions the consent ledger has an explicit posture for. */
export const KNOWN_JURISDICTIONS = ['EU', 'UK', 'US-CA', 'US'] as const;

export type Jurisdiction = (typeof KNOWN_JURISDICTIONS)[number] | 'unknown';

/**
 * Strictness rank, read directly off `DEFAULT_POSTURE` in consent.ts. Higher is stricter.
 *
 *   3  EU / UK / unknown — product_analytics 'unknown', everything else denied. The
 *      fallback posture is byte-identical to the EU one, which is why an unplaceable IP
 *      ranks alongside it rather than below it: failing closed is the documented invariant.
 *   2  US-CA — same grants as US, but it is the posture with CCPA obligations attached,
 *      so it must never be reachable to downgrade to plain US.
 *   1  US — the most permissive posture in the table.
 *
 * A Map rather than an object literal so a `__proto__`-shaped jurisdiction string cannot
 * resolve to something truthy off Object.prototype.
 */
const STRICTNESS = new Map<string, number>([
  ['unknown', 3],
  ['EU', 3],
  ['UK', 3],
  ['US-CA', 2],
  ['US', 1],
]);

/** Anything not in the table is treated as maximally strict. */
export function strictnessOf(jurisdiction: string): number {
  return STRICTNESS.get(jurisdiction) ?? 3;
}

/** Normalise an arbitrary caller-supplied string to a jurisdiction we have a posture for. */
export function normaliseJurisdiction(value: string | undefined | null): Jurisdiction {
  if (!value) return 'unknown';
  const trimmed = value.trim();
  return (KNOWN_JURISDICTIONS as readonly string[]).includes(trimmed)
    ? (trimmed as Jurisdiction)
    : 'unknown';
}

/**
 * EU/EEA member states. The GDPR posture follows the EEA rather than the EU alone, so
 * Iceland, Liechtenstein and Norway are in.
 */
const EEA = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE',
  'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE',
  'IS', 'LI', 'NO',
]);

/**
 * Map a country code to a consent posture.
 *
 * Country-level geography cannot distinguish California from the rest of the US, so a US
 * IP resolves to `US`. That is deliberately the *weaker* of the two US postures: a
 * `US-CA` client hint therefore survives the stricter-of-both rule and is not downgraded
 * by its own IP.
 *
 * Everything outside the EEA, the UK and the US resolves to `unknown` — the strictest
 * posture — because we have no considered position on it and the invariant is fail-closed.
 */
export function countryToJurisdiction(country: string | null | undefined): Jurisdiction {
  if (!country) return 'unknown';
  const code = country.trim().toUpperCase();
  if (EEA.has(code)) return 'EU';
  if (code === 'GB' || code === 'UK') return 'UK';
  if (code === 'US') return 'US';
  return 'unknown';
}

export interface JurisdictionResolution {
  /** The posture actually applied: the stricter of the two, where both exist. */
  jurisdiction: Jurisdiction;
  /** What the client asked for, normalised. */
  clientHint: Jurisdiction;
  /** What the IP says, or null when no geo database is wired at all. */
  serverDetermined: Jurisdiction | null;
  source: 'client_hint_only' | 'agreed' | 'server_stricter' | 'client_stricter';
}

export interface ResolveJurisdictionInput {
  /** `raw.context.jurisdiction` — attacker-controlled, treated as a hint. */
  clientHint: string | undefined;
  /** Country resolved from the request IP, or null when the IP could not be placed. */
  serverCountry: string | null;
  /**
   * False when no geo lookup is configured. There is then no server determination to
   * compare against and the hint stands alone — see the residual recorded against F-12 in
   * docs/11-privacy-audit.md. Deployments must wire a lookup for this fix to bind.
   */
  geoAvailable: boolean;
}

export function resolveJurisdiction(input: ResolveJurisdictionInput): JurisdictionResolution {
  const clientHint = normaliseJurisdiction(input.clientHint);

  if (!input.geoAvailable) {
    return { jurisdiction: clientHint, clientHint, serverDetermined: null, source: 'client_hint_only' };
  }

  // A wired geo database that cannot place the IP — or an event that arrived without one —
  // is a failure to verify, not a licence to believe the client. It resolves to 'unknown',
  // which is the strictest rank, so the hint cannot loosen it.
  const serverDetermined = countryToJurisdiction(input.serverCountry);

  const clientRank = strictnessOf(clientHint);
  const serverRank = strictnessOf(serverDetermined);

  if (clientRank > serverRank) {
    return { jurisdiction: clientHint, clientHint, serverDetermined, source: 'client_stricter' };
  }
  // Ties go to the server: it is the signal the subject does not control. Where the ranks
  // are equal the postures are identical anyway (EU / UK / unknown all coincide).
  return {
    jurisdiction: serverDetermined,
    clientHint,
    serverDetermined,
    source: clientHint === serverDetermined ? 'agreed' : 'server_stricter',
  };
}
