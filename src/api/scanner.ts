/**
 * Public PII scanner — the anonymous, no-signup version.
 *
 * Someone pastes a URL, we fetch the page and report whether their app hands personal data
 * to an analytics call. It is the acquisition wedge (docs/06), and it is also the one
 * endpoint where an anonymous stranger gets to choose a URL that *our* server then fetches.
 * That makes SSRF, not PII matching, the part of this file most likely to end the company,
 * which is why the guards come first and the parsing comes second.
 *
 * ## Two things this file deliberately does not do
 *
 * **It does not define PII patterns.** `src/core/redaction.ts` is the single source of
 * truth, and it is reached here through `redactProperties` rather than by exporting its
 * regexes. A second copy would drift, and the drift would be silent in the worst direction:
 * the scanner telling someone they are clean while ingest is redacting their events, or
 * vice versa. The cost of going through `redactProperties` is that we can only ask it about
 * things shaped like a property bag, and that it truncates at `MAX_STRING_LENGTH` — hence
 * the chunking in `piiRulesIn`.
 *
 * **It does not fetch external scripts.** A `<script src>` on the submitted page is a URL
 * chosen by whoever submitted the page, so following it is a second SSRF surface with the
 * same guards to get right, in exchange for mostly-minified code whose property names have
 * been mangled. We list the script URLs and say plainly, in `blindSpots`, that we did not
 * open them. A scan that quietly skipped them would be worse than one that admits it.
 *
 * ## Honesty is the feature
 *
 * `blindSpots` is not a disclaimer bolted to the bottom of the report — it is half the
 * product. A green result from an unauthenticated single-page fetch means very little, and
 * a tool that implies otherwise teaches people they are safe when they are not. Every
 * successful scan carries the list of what the scan structurally could not see.
 */

import { redactProperties } from '../core/redaction.ts';

export interface ScanFinding {
  /** The rule that fired, named exactly as `redaction.ts` names it — `email`, `blocked_key`. */
  kind: string;
  /** Where in the page we saw it, specific enough for the developer to go and look. */
  where: string;
  /** Redacted excerpt. Never the raw value — see `sampleOf`. */
  sample: string;
  severity: 'high' | 'medium' | 'low';
}

export interface ScanReport {
  url: string;
  fetchedAt: string;
  ok: boolean;
  findings: ScanFinding[];
  /** What we actually inspected, in the report's own words. */
  checked: string[];
  /** What this scan structurally cannot see. Never empty on a successful scan. */
  blindSpots: string[];
  error?: string;
}

export interface ScanDeps {
  /** Injected so tests never touch the network. Production passes nothing. */
  fetchImpl?: typeof fetch;
  /**
   * Resolve a hostname to IP literals for the pre-connect check. Returns `null` when the
   * runtime has no resolver at all (Workers), which is a different thing from NXDOMAIN and
   * is reported differently.
   */
  resolveHost?: (hostname: string) => Promise<string[] | null>;
  timeoutMs?: number;
  maxBytes?: number;
  now?: () => Date;
}

/**
 * 2 MiB of HTML. Generated apps ship large inline bundles, so this is not tight; the point
 * is that an anonymous caller cannot aim us at a 10GB file and pay for it with our egress.
 * Past the cap we scan what we have and say so, rather than failing the scan — a truncated
 * answer is more useful than none, provided the truncation is stated.
 */
export const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

/** Whole-scan budget, redirects and body read included. A hung origin must not hold a worker. */
export const SCAN_TIMEOUT_MS = 6_000;

/** Redirects followed. Every hop is re-validated; a chain longer than this is not a real site. */
export const MAX_REDIRECTS = 3;

/** Per-call argument text we will parse. Bounds the work a hostile minified blob can cause. */
const MAX_CALL_ARG_CHARS = 4_000;

/** Findings past this are dropped. A page with 200 leaks does not need a 201st to make the point. */
const MAX_FINDINGS = 200;

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * Rules `redactProperties` reports that are not PII — they describe what it did to the
 * shape of the bag, not what it found in it. Reporting `truncated` as a leak would be noise.
 */
const NON_PII_RULES = new Set(['truncated', 'array_collapsed', 'unsupported_type']);

/**
 * Severity by rule.
 *
 * `card`, `phone` and `ipv4` are demoted because their patterns are broad in ways that
 * matter here: a 13-digit `Date.now()` literal satisfies the card pattern, an order id can
 * satisfy the phone pattern, and `'1.2.3.4'` in a version string is indistinguishable from
 * an address. They stay in the report because the false-negative cost is worse, but they
 * must not sit next to a real email at the same weight or people stop reading the report.
 */
const SEVERITY: Record<string, ScanFinding['severity']> = {
  blocked_key: 'high',
  email: 'high',
  jwt: 'high',
  api_key: 'high',
  github_token: 'high',
  slack_token: 'high',
  aws_key: 'high',
  iban: 'high',
  card: 'medium',
  phone: 'medium',
  ipv4: 'low',
};

function severityOf(rule: string): ScanFinding['severity'] {
  return SEVERITY[rule] ?? 'medium';
}

// ---------------------------------------------------------------------------------------
// SSRF guards
// ---------------------------------------------------------------------------------------

/**
 * Dotted-quad only, and that is sufficient *because we parse with `URL` first*. The WHATWG
 * parser canonicalises every legacy IPv4 spelling before we see it: `http://2130706433`,
 * `http://0x7f.0.0.1` and `http://127.1` all arrive here as `127.0.0.1`. Hand-rolled string
 * checks against the raw input are how this class of bypass gets in; do not add one.
 */
function parseIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    octets.push(n);
  }
  return [octets[0] as number, octets[1] as number, octets[2] as number, octets[3] as number];
}

function blockedIpv4Reason(octets: [number, number, number, number]): string | null {
  const [a, b] = octets;
  if (a === 0) return 'unspecified/this-network address (0.0.0.0/8)';
  if (a === 10) return 'private network (10.0.0.0/8)';
  if (a === 127) return 'loopback (127.0.0.0/8)';
  // The one that actually leaks credentials. On EC2, GCE, Azure and DigitalOcean the
  // instance metadata service answers on 169.254.169.254 with no authentication, and on
  // IMDSv1 a plain GET returns the instance's role credentials. An SSRF that reaches it
  // does not leak a page — it leaks the keys to the account the scanner runs in. Every
  // other range on this list is a privacy or internal-network problem; this one is a
  // breach, and it is the reason redirects are re-validated rather than followed.
  if (a === 169 && b === 254) return 'link-local / cloud metadata (169.254.0.0/16)';
  if (a === 172 && b !== undefined && b >= 16 && b <= 31) return 'private network (172.16.0.0/12)';
  if (a === 192 && b === 168) return 'private network (192.168.0.0/16)';
  if (a === 100 && b !== undefined && b >= 64 && b <= 127) return 'carrier-grade NAT (100.64.0.0/10)';
  if (a === 192 && b === 0 && octets[2] === 0) return 'IETF protocol assignments (192.0.0.0/24)';
  if (a === 198 && (b === 18 || b === 19)) return 'benchmarking range (198.18.0.0/15)';
  if (a !== undefined && a >= 224) return 'multicast/reserved/broadcast (224.0.0.0/4 and above)';
  return null;
}

/** Expand an IPv6 literal to eight 16-bit groups. Returns null for anything unparseable. */
function parseIpv6(host: string): number[] | null {
  let text = host;
  let tail: [number, number, number, number] | null = null;

  // `::ffff:169.254.169.254` — the embedded-IPv4 spelling. Node's URL normalises it to hex
  // (`::ffff:a9fe:a9fe`), but a resolver can hand us the dotted form, so both must work.
  const embedded = /:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (embedded) {
    const quad = parseIpv4(embedded[1] as string);
    if (!quad) return null;
    tail = quad;
    text = text.slice(0, embedded.index + 1);
  }

  const halves = text.split('::');
  if (halves.length > 2) return null;

  const toGroups = (s: string): number[] | null => {
    if (s === '') return [];
    const out: number[] = [];
    for (const g of s.split(':')) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };

  const head = toGroups((halves[0] as string).replace(/:$/, ''));
  const rest = halves.length === 2 ? toGroups((halves[1] as string).replace(/^:/, '')) : null;
  if (!head || (halves.length === 2 && !rest)) return null;

  const tailGroups = tail
    ? [((tail[0] << 8) | tail[1]) & 0xffff, ((tail[2] << 8) | tail[3]) & 0xffff]
    : [];
  const right = [...(rest ?? []), ...tailGroups];

  if (halves.length === 1) {
    const all = [...head, ...tailGroups];
    return all.length === 8 ? all : null;
  }
  const fill = 8 - head.length - right.length;
  if (fill < 0) return null;
  return [...head, ...Array<number>(fill).fill(0), ...right];
}

function blockedIpv6Reason(groups: number[]): string | null {
  const g = (i: number): number => groups[i] ?? 0;

  // `::` and `::1` before the unwrapping below: they also live under the ::/96 prefix, and
  // reporting `::1` as "0.0.0.1" would be a correct block with a reason nobody can act on.
  if (groups.every((x) => x === 0)) return 'unspecified address (::)';
  if (groups.slice(0, 7).every((x) => x === 0) && g(7) === 1) return 'loopback (::1)';

  // IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96) and NAT64 (64:ff9b::/96) all carry
  // a v4 address in the low 32 bits. Checking only the v6 prefix here is exactly how
  // `::ffff:169.254.169.254` gets through a blocklist, so they are unwrapped and re-checked.
  const isMapped = g(0) === 0 && g(1) === 0 && g(2) === 0 && g(3) === 0 && g(4) === 0 && g(5) === 0xffff;
  const isCompat = groups.slice(0, 6).every((x) => x === 0) && (g(6) !== 0 || g(7) !== 0);
  const isNat64 = g(0) === 0x0064 && g(1) === 0xff9b && groups.slice(2, 6).every((x) => x === 0);
  if (isMapped || isCompat || isNat64) {
    const quad: [number, number, number, number] = [g(6) >> 8, g(6) & 0xff, g(7) >> 8, g(7) & 0xff];
    const reason = blockedIpv4Reason(quad);
    if (reason) return `IPv4-in-IPv6 → ${reason}`;
    if (isCompat) return 'IPv4-compatible IPv6 address';
    return null;
  }

  if ((g(0) & 0xfe00) === 0xfc00) return 'unique local address (fc00::/7)';
  if ((g(0) & 0xffc0) === 0xfe80) return 'link-local (fe80::/10)';
  if ((g(0) & 0xff00) === 0xff00) return 'multicast (ff00::/8)';
  return null;
}

/** Null when the literal is public, or when `host` is not an IP literal at all. */
export function blockedIpReason(host: string): string | null {
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  const v4 = parseIpv4(bare);
  if (v4) return blockedIpv4Reason(v4);
  if (bare.includes(':')) {
    const v6 = parseIpv6(bare);
    // An unparseable thing containing a colon is not something we are willing to connect to.
    if (!v6) return 'unparseable IPv6 literal';
    return blockedIpv6Reason(v6);
  }
  return null;
}

/**
 * Suffixes that only ever resolve inside somebody's network. These are name-based rather
 * than address-based, so they catch the case where the resolver is the thing that knows the
 * private address and we would otherwise only find out by connecting.
 */
const BLOCKED_SUFFIXES = ['.internal', '.local', '.localdomain', '.home.arpa', '.lan', '.localhost'];

function blockedHostnameReason(hostname: string): string | null {
  // Trailing dot is a fully-qualified root marker: `localhost.` and `localhost` are the same
  // host to a resolver and must be the same host to this check.
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (host === '') return 'empty hostname';
  if (host === 'localhost') return 'localhost';
  for (const suffix of BLOCKED_SUFFIXES) {
    if (host.endsWith(suffix)) return `internal-only name (${suffix})`;
  }
  return blockedIpReason(host);
}

/**
 * Parse and vet a target before anything touches the network.
 *
 * Ports are restricted to the scheme default. That does cost us something real: an app
 * genuinely served on `:3000` cannot be scanned, and someone will hit that. It is worth it
 * because an unrestricted port turns this endpoint into an internal port scanner — the
 * difference between a connection refused and a hang is enough to map a network, and none
 * of the IP guards above help once the target is a public host fronting a private service.
 */
export function validateScanTarget(raw: string): { ok: true; url: URL } | { ok: false; reason: string } {
  const trimmed = raw.trim();
  if (trimmed === '') return { ok: false, reason: 'Enter a URL to scan.' };

  let url: URL;
  try {
    // Bare `example.com` is what people actually paste; assume https rather than rejecting.
    url = new URL(/^[a-z][a-z0-9+.-]*:/i.test(trimmed) ? trimmed : `https://${trimmed}`);
  } catch {
    return { ok: false, reason: 'That does not parse as a URL.' };
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, reason: `Only http and https can be scanned, not ${url.protocol.replace(':', '')}.` };
  }
  // Credentials in the URL exist here only to be replayed at whatever we connect to, and
  // some proxies parse `a@b` differently from the WHATWG parser. Refuse rather than strip.
  if (url.username !== '' || url.password !== '') {
    return { ok: false, reason: 'URLs with embedded credentials are not scanned.' };
  }
  if (url.port !== '') {
    return { ok: false, reason: 'Only the default port (80/443) can be scanned.' };
  }

  const blocked = blockedHostnameReason(url.hostname);
  if (blocked) return { ok: false, reason: `Refusing to scan a private or internal address: ${blocked}.` };

  return { ok: true, url };
}

/**
 * Check the addresses a hostname resolves to, not just how it is spelled.
 *
 * Without this, `evil.example.com A 169.254.169.254` walks straight through every check
 * above, because nothing in the *name* is private. With it, the stated cost is that this is
 * TOCTOU: we resolve, we approve, and then `fetch` resolves again on its own and may get a
 * different answer from a record with a one-second TTL. Closing that properly means pinning
 * the socket to the address we validated (an undici `connect` hook), which does not exist on
 * Workers. So this narrows the window rather than closing it, and that is worth saying out
 * loud rather than filing under "SSRF: handled".
 */
async function assertResolvesPublic(
  url: URL,
  resolveHost: ScanDeps['resolveHost'],
): Promise<{ ok: true; verified: boolean } | { ok: false; reason: string }> {
  if (!resolveHost) return { ok: true, verified: false };
  let addresses: string[] | null;
  try {
    addresses = await resolveHost(url.hostname);
  } catch {
    // NXDOMAIN and friends. `fetch` is about to fail on its own with a clearer message.
    return { ok: true, verified: false };
  }
  if (addresses === null) return { ok: true, verified: false };
  for (const address of addresses) {
    const reason = blockedIpReason(address);
    if (reason) {
      return { ok: false, reason: `${url.hostname} resolves to a private address: ${reason}` };
    }
  }
  return { ok: true, verified: true };
}

async function defaultResolveHost(hostname: string): Promise<string[] | null> {
  let dns: typeof import('node:dns');
  try {
    dns = await import('node:dns');
  } catch {
    // No resolver in this runtime (Workers). Reported as unverified, not as safe.
    return null;
  }
  const records = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return records.map((r) => r.address);
}

// ---------------------------------------------------------------------------------------
// Fetching
// ---------------------------------------------------------------------------------------

interface FetchOutcome {
  html: string;
  finalUrl: URL;
  status: number;
  contentType: string;
  bytes: number;
  truncated: boolean;
  redirects: number;
  dnsVerified: boolean;
}

class ScanError extends Error {}

/**
 * Read at most `maxBytes` and then hang up.
 *
 * `Content-Length` is checked first so an honest large file costs us one round trip, and the
 * stream is capped regardless because a hostile server can simply lie about the length or
 * omit it and stream forever.
 */
async function readCapped(res: Response, maxBytes: number): Promise<{ text: string; bytes: number; truncated: boolean }> {
  const declared = Number(res.headers.get('content-length') ?? '');
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => {});
    throw new ScanError(`Page is ${declared} bytes; the scanner reads at most ${maxBytes}.`);
  }

  const body = res.body;
  if (!body) {
    const text = await res.text();
    return { text: text.slice(0, maxBytes), bytes: text.length, truncated: text.length > maxBytes };
  }

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    chunks.push(value);
    total += value.byteLength;
    if (total >= maxBytes) {
      truncated = true;
      await reader.cancel().catch(() => {});
      break;
    }
  }

  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return {
    text: new TextDecoder('utf-8', { fatal: false }).decode(joined.subarray(0, maxBytes)),
    bytes: total,
    truncated,
  };
}

async function fetchPage(start: URL, deps: Required<Pick<ScanDeps, 'timeoutMs' | 'maxBytes'>> & ScanDeps): Promise<FetchOutcome> {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const controller = new AbortController();
  // One deadline for the whole scan, not one per hop: three hops each just under a per-hop
  // timeout is the same held worker as one slow response.
  const timer = setTimeout(() => controller.abort(), deps.timeoutMs);

  try {
    let current = start;
    let redirects = 0;
    let dnsVerified = false;

    for (;;) {
      const resolved = await assertResolvesPublic(current, deps.resolveHost);
      if (!resolved.ok) throw new ScanError(resolved.reason);
      dnsVerified = resolved.verified;

      const res = await fetchImpl(current.href, {
        method: 'GET',
        // Manual, because the whole point is that hop 2 gets the same guards as hop 1. A
        // redirect from a public page to 169.254.169.254 is the standard way this endpoint
        // gets turned into a credential thief, and `redirect: 'follow'` would take it.
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          accept: 'text/html,application/xhtml+xml',
          'user-agent': 'PercentileScanner/0.1 (+https://percentile.dev/scan)',
        },
      });

      if (REDIRECT_STATUSES.has(res.status)) {
        const location = res.headers.get('location');
        await res.body?.cancel().catch(() => {});
        if (!location) throw new ScanError(`Got a ${res.status} with no Location header.`);
        if (redirects >= MAX_REDIRECTS) throw new ScanError(`More than ${MAX_REDIRECTS} redirects.`);

        let next: URL;
        try {
          next = new URL(location, current);
        } catch {
          throw new ScanError('Redirect target does not parse as a URL.');
        }
        const check = validateScanTarget(next.href);
        if (!check.ok) throw new ScanError(`Redirect to a blocked target — ${check.reason}`);
        current = check.url;
        redirects++;
        continue;
      }

      if (res.status < 200 || res.status >= 300) {
        await res.body?.cancel().catch(() => {});
        throw new ScanError(`The page responded ${res.status}.`);
      }

      const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
      // A missing content-type is common on static hosts and is treated as HTML. A declared
      // non-text type is refused: scanning a 2 MiB slice of a video for regex hits produces
      // confident nonsense.
      if (contentType !== '' && !/^(text\/|application\/(xhtml|json|javascript|x-javascript))/.test(contentType)) {
        await res.body?.cancel().catch(() => {});
        throw new ScanError(`That URL returned ${contentType.split(';')[0]}, not a web page.`);
      }

      const { text, bytes, truncated } = await readCapped(res, deps.maxBytes);
      return {
        html: text,
        finalUrl: current,
        status: res.status,
        contentType: contentType.split(';')[0] ?? '',
        bytes,
        truncated,
        redirects,
        dnsVerified,
      };
    }
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------------------
// Source extraction
// ---------------------------------------------------------------------------------------

interface ScriptBlock {
  label: string;
  source: string;
  /** JSON state blobs are scanned as data, not parsed for call sites. */
  isData: boolean;
}

/**
 * Pull `<script>` bodies out of the HTML with a regex, which is wrong for HTML in general
 * and right here: the HTML tokenizer really does end a script element at the first
 * `</script` in the raw text, string literal or not, so a browser sees the same cut we do.
 */
const SCRIPT_RE = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
const ATTR_RE = /([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s">]+))/g;
const INLINE_HANDLER_RE = /\son([a-z]{3,12})\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;

function attributesOf(tag: string): Record<string, string> {
  const out: Record<string, string> = {};
  ATTR_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = ATTR_RE.exec(tag)) !== null) {
    out[(m[1] as string).toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? '';
  }
  return out;
}

function extractScripts(html: string): { inline: ScriptBlock[]; externalSrcs: string[] } {
  const inline: ScriptBlock[] = [];
  const externalSrcs: string[] = [];
  SCRIPT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let index = 0;
  while ((m = SCRIPT_RE.exec(html)) !== null) {
    const attrs = attributesOf(m[1] ?? '');
    const body = m[2] ?? '';
    const src = attrs.src;
    if (src) {
      externalSrcs.push(src);
      continue;
    }
    if (body.trim() === '') continue;
    index++;
    const type = (attrs.type ?? '').toLowerCase();
    // Server-rendered state — `__NEXT_DATA__`, `application/json` islands — is where a
    // framework quietly serialises the logged-in user's row into the HTML. It contains no
    // call sites, but it is one of the highest-yield things on the page.
    const isData = type.includes('json') || (attrs.id ?? '').includes('DATA');
    inline.push({
      label: isData
        ? `embedded JSON state${attrs.id ? ` (#${attrs.id})` : ''}`
        : `inline script #${index}`,
      source: body,
      isData,
    });
  }
  return { inline, externalSrcs };
}

function extractInlineHandlers(html: string): ScriptBlock[] {
  const out: ScriptBlock[] = [];
  INLINE_HANDLER_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = INLINE_HANDLER_RE.exec(html)) !== null) {
    const code = m[2] ?? m[3] ?? '';
    if (code.trim() === '') continue;
    out.push({ label: `inline on${(m[1] as string).toLowerCase()} handler`, source: code, isData: false });
  }
  return out;
}

/**
 * Call sites we recognise. `percentile` first because it is ours, and the rest because a
 * scan that only reports leaks into *our* SDK is a sales pitch rather than a tool — someone
 * on Mixpanel deserves the finding too.
 */
const CALL_RE =
  /(?<![\w$.])((?:window\.)?(?:percentile|pct|analytics|posthog|mixpanel|amplitude|segment|rudderanalytics|heap|dataLayer|gtag|plausible|fathom|va|umami)(?:\.[\w$]+){0,3})\s*\(/g;

/** Quote and comment aware, so a `)` inside a string cannot end the argument list early. */
function extractBalanced(source: string, openIndex: number): string | null {
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' };
  const stack: string[] = [];
  let quote: string | null = null;
  for (let i = openIndex; i < source.length && i - openIndex < MAX_CALL_ARG_CHARS; i++) {
    const ch = source[i] as string;
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '/' && source[i + 1] === '/') {
      const nl = source.indexOf('\n', i);
      if (nl === -1) return null;
      i = nl;
      continue;
    }
    if (ch === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i);
      if (end === -1) return null;
      i = end + 1;
      continue;
    }
    if (pairs[ch]) {
      stack.push(pairs[ch] as string);
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      if (stack.pop() !== ch) return null;
      if (stack.length === 0) return source.slice(openIndex, i + 1);
    }
  }
  return null;
}

/** Top-level `key: value` pairs of an object literal, plus `{ email }` shorthand. */
function objectEntries(objectText: string): Array<{ key: string; value: string }> {
  const inner = objectText.slice(1, -1);
  const entries: Array<{ key: string; value: string }> = [];
  let depth = 0;
  let quote: string | null = null;
  let start = 0;
  const pieces: string[] = [];
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i] as string;
    if (quote) {
      if (ch === '\\') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) {
      pieces.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  pieces.push(inner.slice(start));

  for (const piece of pieces) {
    const text = piece.trim();
    if (text === '' || text.startsWith('...')) continue;
    let colon = -1;
    let d = 0;
    let q: string | null = null;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i] as string;
      if (q) {
        if (ch === '\\') i++;
        else if (ch === q) q = null;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') q = ch;
      else if (ch === '(' || ch === '[' || ch === '{') d++;
      else if (ch === ')' || ch === ']' || ch === '}') d--;
      else if (ch === ':' && d === 0) {
        colon = i;
        break;
      }
    }
    // Shorthand: `{ email }` is `email: email`, and the key is the part that matters.
    if (colon === -1) {
      if (/^[\w$]+$/.test(text)) entries.push({ key: text, value: text });
      continue;
    }
    const rawKey = text.slice(0, colon).trim();
    const value = text.slice(colon + 1).trim();
    // `[fieldName]: v` — the name does not exist in the source. Covered by blindSpots.
    if (rawKey.startsWith('[')) continue;
    const key = rawKey.replace(/^['"`]|['"`]$/g, '');
    if (key === '' || /\s/.test(key)) continue;
    entries.push({ key, value });
  }
  return entries;
}

// ---------------------------------------------------------------------------------------
// PII detection — every rule below comes from redaction.ts, none from here
// ---------------------------------------------------------------------------------------

function unquote(text: string): string {
  const t = text.trim();
  return /^(['"`])[\s\S]*\1$/.test(t) ? t.slice(1, -1) : t;
}

function clip(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max)}…`;
}

/**
 * The report is published to whoever ran the scan and, if they share it, to anyone they show
 * it to. Echoing the leaked address back in the sample would make our own output a second
 * copy of the leak, so samples go through the same redactor as ingest: the developer sees
 * `user_email: "[redacted:email]"`, which is enough to find the line.
 */
function sampleOf(text: string): string {
  const { properties } = redactProperties({ sample: clip(text.replace(/\s+/g, ' ').trim(), 160) });
  const value = properties.sample;
  return typeof value === 'string' ? value : '[unavailable]';
}

/**
 * Ask `redactProperties` which of its rules fire on a piece of free text.
 *
 * It truncates strings at `MAX_STRING_LENGTH` and reports the truncation as a finding, so a
 * whole script body handed to it in one go would be scanned for 256 characters and declared
 * clean. Hence the sliding window, overlapped so a match straddling a boundary is still
 * seen. The overlap also bounds regex backtracking on minified blobs — the card pattern is
 * a repeated group and a megabyte-long digit run in one string is not something to hand it.
 */
function piiRulesIn(text: string): Set<string> {
  const rules = new Set<string>();
  const window = 240;
  const step = 180;
  for (let i = 0; i < text.length; i += step) {
    const { findings } = redactProperties({ scan: text.slice(i, i + window) });
    for (const f of findings) {
      if (!NON_PII_RULES.has(f.rule)) rules.add(f.rule);
    }
    if (i + window >= text.length) break;
  }
  return rules;
}

/** True when `redactProperties` would drop this property name outright at ingest. */
function isBlockedKeyName(key: string): boolean {
  // `Object.fromEntries` defines rather than assigns, so a key of `__proto__` becomes an own
  // property instead of reaching the prototype. A computed object literal would not.
  const { findings } = redactProperties(Object.fromEntries([[key, 'probe']]));
  return findings.some((f) => f.rule === 'blocked_key');
}

class FindingSet {
  readonly #seen = new Set<string>();
  readonly #findings: ScanFinding[] = [];

  add(kind: string, where: string, sample: string): void {
    if (this.#findings.length >= MAX_FINDINGS) return;
    const dedupe = `${kind}|${where}`;
    if (this.#seen.has(dedupe)) return;
    this.#seen.add(dedupe);
    this.#findings.push({ kind, where, sample, severity: severityOf(kind) });
  }

  /** Highest severity first: the report's first screen decides whether anyone reads the rest. */
  sorted(): ScanFinding[] {
    const order = { high: 0, medium: 1, low: 2 };
    return [...this.#findings].sort((a, b) => order[a.severity] - order[b.severity]);
  }
}

function inspectProperty(where: string, key: string, value: string, out: FindingSet): void {
  if (isBlockedKeyName(key)) {
    out.add(
      'blocked_key',
      `${where} → property "${key}"`,
      `${key}: ${sampleOf(unquote(value))}`,
    );
  }

  // The key *name* itself, e.g. `{'jane@acme.com': 1}`. Ingest only blocklists key names, it
  // never value-scans them (VULN-12 in test/adversarial.test.ts), so this shape reaches the
  // database intact — which makes it worth more here, not less.
  for (const rule of piiRulesIn(key)) {
    out.add(rule, `${where} → property name "${clip(key, 40)}"`, sampleOf(key));
  }

  const literal = unquote(value);
  // Only literals are worth value-scanning: `user.email` is an expression, and its runtime
  // value is one of the things this scan cannot see.
  if (literal === value.trim() && !/^['"`]/.test(value.trim())) return;
  for (const rule of piiRulesIn(literal)) {
    out.add(rule, `${where} → property "${key}"`, `${key}: ${sampleOf(literal)}`);
  }
}

function scanScript(block: ScriptBlock, out: FindingSet): { callSites: string[] } {
  const callSites: string[] = [];

  if (block.isData) {
    // A state blob has no call sites; the whole body is the payload.
    for (const rule of piiRulesIn(block.source)) {
      out.add(rule, `${block.label}`, sampleOf(block.source));
    }
    return { callSites };
  }

  CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CALL_RE.exec(block.source)) !== null) {
    const callee = m[1] as string;
    const open = m.index + m[0].length - 1;
    const args = extractBalanced(block.source, open);
    if (!args) continue;
    callSites.push(`${callee}()`);
    const where = `${block.label} → ${callee}()`;

    // Every top-level object literal in the argument list. `track('signup', {…})` puts the
    // property bag second; `identify({…})` puts it first; both are just literals to us.
    let depth = 0;
    let quote: string | null = null;
    for (let i = 0; i < args.length; i++) {
      const ch = args[i] as string;
      if (quote) {
        if (ch === '\\') i++;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') quote = ch;
      else if (ch === '(' || ch === '[') depth++;
      else if (ch === ')' || ch === ']') depth--;
      else if (ch === '{') {
        const obj = extractBalanced(args, i);
        if (!obj) break;
        for (const entry of objectEntries(obj)) inspectProperty(where, entry.key, entry.value, out);
        i += obj.length - 1;
      }
    }
  }

  return { callSites };
}

// ---------------------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------------------

/**
 * What a single unauthenticated GET structurally cannot see.
 *
 * Written as specifics rather than "results may be incomplete", because the whole value of
 * the list is that a developer reads it and recognises their own case in it. Two of these
 * — auth and server-side events — are where most real leaks live, so a clean report is
 * evidence about the marketing page and very little else.
 */
function blindSpotsFor(context: { truncated: boolean; externalCount: number; dnsVerified: boolean }): string[] {
  const spots = [
    'Anything behind a login. This scan is unauthenticated, and the screens where real user data actually moves are exactly the ones it cannot reach.',
    'Events fired from your server. A `track()` in your backend never appears in the HTML, and server-side calls are where full user records are most often attached.',
    'Property values built at runtime. We read source, not behaviour: `properties[fieldName] = value` has no name to read, and `{ email: user.email }` tells us the key but never what it resolves to.',
    'Events that only fire after an interaction we did not perform — a form submit, a checkout, a modal three clicks deep — unless the handler happens to be inline on this page.',
    'Third-party tags injected at runtime by a tag manager, which arrive after the HTML we fetched.',
    'Anything on a page we did not visit. This is one URL, not a crawl.',
  ];
  if (context.externalCount > 0) {
    spots.push(
      `Your ${context.externalCount} external script file${context.externalCount === 1 ? '' : 's'}. We list them but do not download them: bundled code usually has its property names mangled, and fetching URLs found on a submitted page is a risk we are not taking for a low-yield read.`,
    );
  }
  if (context.truncated) {
    spots.push(`Everything past the first ${MAX_RESPONSE_BYTES} bytes — the page was larger and we stopped reading there.`);
  }
  if (!context.dnsVerified) {
    spots.push('This run could not independently verify the host resolves to a public address, so the target was accepted on its name alone.');
  }
  return spots;
}

/**
 * Fetch one URL and report what it leaks into analytics properties.
 *
 * Never throws: every failure is a `ScanReport` with `ok: false` and a reason a stranger can
 * read, because the caller is a public form and an unhandled rejection there is a 500 with
 * no explanation.
 */
export async function scanUrl(url: string, deps: ScanDeps = {}): Promise<ScanReport> {
  const now = deps.now ?? (() => new Date());
  const fetchedAt = now().toISOString();

  const target = validateScanTarget(url);
  if (!target.ok) {
    // Note the ordering: validation happens before anything is fetched, so a blocked target
    // costs exactly zero outbound requests.
    return { url: url.trim(), fetchedAt, ok: false, findings: [], checked: [], blindSpots: [], error: target.reason };
  }

  const settled: ScanDeps & Required<Pick<ScanDeps, 'timeoutMs' | 'maxBytes'>> = {
    ...deps,
    timeoutMs: deps.timeoutMs ?? SCAN_TIMEOUT_MS,
    maxBytes: deps.maxBytes ?? MAX_RESPONSE_BYTES,
    resolveHost: deps.resolveHost ?? defaultResolveHost,
  };

  let page: FetchOutcome;
  try {
    page = await fetchPage(target.url, settled);
  } catch (err) {
    const aborted = err instanceof Error && (err.name === 'AbortError' || err.name === 'TimeoutError');
    const message = aborted
      ? `The page did not respond within ${settled.timeoutMs}ms, so the scan timed out.`
      : err instanceof ScanError
        ? err.message
        : `Could not fetch that URL: ${err instanceof Error ? err.message : String(err)}`;
    return { url: target.url.href, fetchedAt, ok: false, findings: [], checked: [], blindSpots: [], error: message };
  }

  const { inline, externalSrcs } = extractScripts(page.html);
  const handlers = extractInlineHandlers(page.html);
  const findings = new FindingSet();
  const callSites = new Set<string>();

  for (const block of [...inline, ...handlers]) {
    for (const site of scanScript(block, findings).callSites) callSites.add(site);
  }

  const dataBlocks = inline.filter((b) => b.isData).length;
  const checked = [
    `GET ${page.finalUrl.href} → ${page.status} ${page.contentType || 'no content-type'}, ${page.bytes} bytes${page.truncated ? ' (truncated)' : ''}${page.redirects > 0 ? `, after ${page.redirects} redirect(s)` : ''}`,
    `${inline.length - dataBlocks} inline <script> block(s)`,
    `${dataBlocks} embedded JSON state block(s)`,
    `${handlers.length} inline event-handler attribute(s)`,
    callSites.size > 0
      ? `${callSites.size} analytics call site(s): ${[...callSites].sort().join(', ')}`
      : 'no analytics call sites recognised in the page source',
    `${externalSrcs.length} external <script src> tag(s), listed but not fetched`,
  ];

  return {
    url: page.finalUrl.href,
    fetchedAt,
    ok: true,
    findings: findings.sorted(),
    checked,
    blindSpots: blindSpotsFor({
      truncated: page.truncated,
      externalCount: externalSrcs.length,
      dnsVerified: page.dnsVerified,
    }),
  };
}
