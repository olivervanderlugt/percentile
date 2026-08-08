/**
 * Ingest pipeline: RawEvent -> CleanEvent.
 *
 * Order is load-bearing. Redaction happens before pseudonymisation and before anything is
 * written, so a raw identifier or a leaked token is never persisted even transiently. If
 * the pipeline throws, we drop the event; we never fall back to storing the raw form.
 */

import type { ConsentResolver } from './consent.ts';
import { deriveConsentAnchor, deriveSubjectKey, type IdentityConfig } from './identity.ts';
import { resolveJurisdiction } from './jurisdiction.ts';
import { ipToCountry, redactProperties } from './redaction.ts';
import type { BuilderTag, CleanEvent, ConsentPurpose, RawEvent } from './types.ts';

const KNOWN_BUILDERS: readonly BuilderTag[] = [
  'lovable',
  'bolt',
  'v0',
  'replit',
  'base44',
  'claude_code',
  'cursor',
  'other',
  'unknown',
];

export interface IngestDeps {
  identity: IdentityConfig;
  /**
   * Anything that can answer "which purposes may this subject's data be used for".
   * `ConsentLedger` in the in-memory build; a `SubjectConsentSnapshot` loaded from
   * Postgres in the durable one. Ingest never needs the chain itself.
   */
  ledger: ConsentResolver;
  /**
   * A country already resolved by the edge platform — Cloudflare's `CF-IPCountry`, or an
   * equivalent header. Presence of this object is what makes a server determination exist;
   * `country: null` means the platform had a geo signal and could not place this request,
   * which resolves to `unknown` and therefore to the strictest posture.
   *
   * Preferred over `geoLookup` because it needs no IP database, costs nothing, and means
   * the raw IP never has to be handled to decide jurisdiction.
   */
  geo?: { country: string | null };
  /**
   * IP-database lookup, for deployments not behind an edge that reports country.
   *
   * Injected so ingest stays pure and testable without a geo database. Either this or
   * `geo` is what makes the jurisdiction determination server-side (B4). With neither,
   * there is no server determination and `raw.context.jurisdiction` stands alone — the
   * pre-fix behaviour — so a deployment that wires neither keeps the hole open. Recorded
   * as the residual against F-12 in docs/11-privacy-audit.md.
   */
  geoLookup?: (ip: string) => string | null;
}

export type IngestOutcome =
  | { accepted: true; event: CleanEvent; findings: Array<{ key: string; rule: string }> }
  | { accepted: false; reason: string };

const MAX_EVENT_NAME_LENGTH = 64;
const EVENT_NAME_PATTERN = /^[a-z0-9][a-z0-9_.:-]{0,63}$/i;

export function ingest(raw: RawEvent, deps: IngestDeps): IngestOutcome {
  if (!raw.workspaceId) return { accepted: false, reason: 'missing_workspace' };
  if (!raw.eventId) return { accepted: false, reason: 'missing_event_id' };
  if (!raw.name || raw.name.length > MAX_EVENT_NAME_LENGTH || !EVENT_NAME_PATTERN.test(raw.name)) {
    return { accepted: false, reason: 'invalid_event_name' };
  }
  if (Number.isNaN(Date.parse(raw.occurredAt))) {
    return { accepted: false, reason: 'invalid_timestamp' };
  }
  if (!raw.identifier) return { accepted: false, reason: 'missing_identifier' };

  const { properties, findings } = redactProperties(raw.properties ?? {});

  const subjectKey = deriveSubjectKey(
    deps.identity,
    raw.workspaceId,
    raw.identifier,
    raw.occurredAt,
  );

  // Consent is looked up under the stable anchor, NOT the rotating subjectKey. Keying
  // consent on a value that rotates every 30 days expires withdrawals silently — see
  // deriveConsentAnchor. The event itself is still stored under the rotating key.
  const consentAnchor = deriveConsentAnchor(deps.identity, raw.workspaceId, raw.identifier);

  // Jurisdiction is resolved server-side from the request IP and the client hint is
  // advisory (B4 / F-12). The hint is a browser timezone: anyone can set a clock to
  // America/New_York and buy the US posture, where product_analytics and
  // benchmark_contribution both default to 'granted' with no consent record at all.
  // Where the two disagree the stricter posture wins, in both directions — a client may
  // volunteer a stricter jurisdiction than its IP suggests and keep it.
  // An edge-reported country wins over an IP lookup: it is what the platform actually saw
  // the connection come from, and it does not require handling the raw IP at all.
  const geoAvailable = Boolean(deps.geo) || Boolean(deps.geoLookup);
  const country = deps.geo
    ? deps.geo.country
    : deps.geoLookup
      ? ipToCountry(raw.context?.ip, deps.geoLookup)
      : null;
  const { jurisdiction } = resolveJurisdiction({
    clientHint: raw.context?.jurisdiction,
    serverCountry: country,
    geoAvailable,
  });

  const permittedPurposes: ConsentPurpose[] = deps.ledger.permittedPurposes(
    raw.workspaceId,
    consentAnchor,
    jurisdiction,
  );

  // No product-analytics permission means we cannot even show this to the developer.
  // Fail closed: the event is counted in a consentless tally elsewhere, not stored here.
  if (!permittedPurposes.includes('product_analytics')) {
    return { accepted: false, reason: 'no_analytics_consent' };
  }

  const builder = KNOWN_BUILDERS.includes(raw.context?.builder as BuilderTag)
    ? (raw.context!.builder as BuilderTag)
    : 'unknown';

  return {
    accepted: true,
    findings,
    event: {
      workspaceId: raw.workspaceId,
      eventId: raw.eventId,
      name: raw.name.toLowerCase(),
      occurredAt: new Date(raw.occurredAt).toISOString(),
      subjectKey,
      properties,
      jurisdiction,
      country,
      builder,
      permittedPurposes,
    },
  };
}
