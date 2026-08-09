/**
 * Scanner tests.
 *
 * Every test injects `fetchImpl` and `resolveHost`. Nothing here is allowed to touch the
 * network — a suite that reaches out is a suite that fails in CI for reasons unrelated to
 * the code, and a scanner test that accidentally scans a real site is a scanner test that
 * sends someone else's server traffic.
 *
 * The SSRF cases are the load-bearing ones. Several assert not just that the scan fails but
 * that `fetchImpl` was never called with the blocked address: "returns an error" and "did
 * not make the request" are different properties, and only the second one is the defence.
 */

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import {
  scanUrl,
  validateScanTarget,
  MAX_REDIRECTS,
  type ScanDeps,
} from '../src/api/scanner.ts';

/** A public address, so the DNS pre-check passes and the interesting failures are the others. */
const PUBLIC_DNS: ScanDeps['resolveHost'] = async () => ['93.184.216.34'];

function fakeFetch(handler: (url: string) => Response | Promise<Response>): {
  impl: typeof fetch;
  calls: string[];
} {
  const calls: string[] = [];
  const impl: typeof fetch = async (input, _init) => {
    const href =
      typeof input === 'string' ? input : input instanceof URL ? input.href : (input as Request).url;
    calls.push(href);
    return handler(href);
  };
  return { impl, calls };
}

function html(body: string, init: ResponseInit = {}): Response {
  return new Response(body, {
    status: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    ...init,
  });
}

function page(body: string): ReturnType<typeof fakeFetch> {
  return fakeFetch(() => html(body));
}

describe('validateScanTarget — SSRF', () => {
  const blocked: Array<[string, RegExp]> = [
    ['ftp://example.com/x', /only http and https/i],
    ['file:///etc/passwd', /only http and https/i],
    ['javascript:alert(1)', /only http and https/i],
    ['data:text/html,<script>', /only http and https/i],
    ['http://localhost/', /localhost/i],
    ['http://LOCALHOST./', /localhost/i],
    ['http://api.localhost/', /internal-only|localhost/i],
    ['http://127.0.0.1/', /loopback/i],
    ['http://127.255.255.254/', /loopback/i],
    // Legacy IPv4 spellings. These must be caught by the canonicalisation `URL` does before
    // our check ever runs — if this test breaks, someone has started parsing the raw string.
    ['http://2130706433/', /loopback/i],
    ['http://0x7f.0.0.1/', /loopback/i],
    ['http://0177.0.0.1/', /loopback/i],
    ['http://127.1/', /loopback/i],
    ['http://0.0.0.0/', /unspecified|this-network/i],
    ['http://0.1.2.3/', /unspecified|this-network/i],
    ['http://10.0.0.5/', /10\.0\.0\.0\/8/],
    ['http://10.255.255.255/', /10\.0\.0\.0\/8/],
    ['http://172.16.0.1/', /172\.16\.0\.0\/12/],
    ['http://172.31.255.255/', /172\.16\.0\.0\/12/],
    ['http://192.168.1.1/', /192\.168\.0\.0\/16/],
    ['http://169.254.169.254/', /link-local|metadata/i],
    ['http://169.254.0.1/', /link-local|metadata/i],
    ['http://100.64.0.1/', /carrier-grade/i],
    ['http://[::1]/', /loopback/i],
    ['http://[::]/', /unspecified/i],
    ['http://[fc00::1]/', /unique local/i],
    ['http://[fd12:3456::1]/', /unique local/i],
    ['http://[fe80::1]/', /link-local/i],
    // IPv4-in-IPv6. Node normalises this to `[::ffff:a9fe:a9fe]`, so the guard has to unwrap
    // the low 32 bits rather than pattern-match the text.
    ['http://[::ffff:169.254.169.254]/', /metadata|link-local/i],
    ['http://[::ffff:127.0.0.1]/', /loopback/i],
    ['http://[::ffff:10.0.0.1]/', /10\.0\.0\.0\/8/],
    ['http://svc.internal/', /internal-only/i],
    ['http://printer.local/', /internal-only/i],
    ['http://db.home.arpa/', /internal-only/i],
    ['http://example.com:22/', /default port/i],
    ['http://example.com:8080/', /default port/i],
    ['http://user:pw@example.com/', /credentials/i],
    ['', /enter a url/i],
  ];

  for (const [url, reason] of blocked) {
    test(`blocks ${url || '(empty)'}`, () => {
      const result = validateScanTarget(url);
      assert.equal(result.ok, false, `${url} must not be scannable`);
      assert.match(result.ok ? '' : result.reason, reason);
    });
  }

  const allowed = [
    'https://example.com/',
    'http://example.com/pricing?a=1',
    'example.com',
    'https://my-app.lovable.app/',
    'https://8.8.8.8/',
    // Boundaries: the private blocks are /12 and /16, not whole /8s. Over-blocking here would
    // silently refuse real customer hosts, which looks like the scanner being broken.
    'https://172.15.255.255/',
    'https://172.32.0.1/',
    'https://11.0.0.1/',
    'https://169.253.0.1/',
    'https://192.169.0.1/',
    'https://[2606:4700::1111]/',
  ];

  for (const url of allowed) {
    test(`allows ${url}`, () => {
      const result = validateScanTarget(url);
      assert.equal(result.ok, true, `${url} should be scannable: ${result.ok ? '' : result.reason}`);
    });
  }

  test('bare hostnames are assumed https rather than rejected', () => {
    const result = validateScanTarget('  example.com/app  ');
    assert.equal(result.ok, true);
    assert.equal(result.ok && result.url.href, 'https://example.com/app');
  });
});

describe('scanUrl — SSRF at fetch time', () => {
  test('a blocked target costs zero outbound requests', async () => {
    const { impl, calls } = page('<html></html>');
    const report = await scanUrl('http://169.254.169.254/latest/meta-data/', {
      fetchImpl: impl,
      resolveHost: PUBLIC_DNS,
    });
    assert.equal(report.ok, false);
    assert.match(report.error ?? '', /private or internal/i);
    assert.deepEqual(calls, [], 'nothing may be fetched for a blocked target');
  });

  test('a redirect to cloud metadata is not followed', async () => {
    const { impl, calls } = fakeFetch((url) =>
      url.startsWith('https://example.com')
        ? new Response('', { status: 302, headers: { location: 'http://169.254.169.254/latest/meta-data/' } })
        : html('<html>secrets</html>'),
    );

    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });

    assert.equal(report.ok, false);
    assert.match(report.error ?? '', /redirect to a blocked target/i);
    assert.equal(calls.length, 1, 'only the original URL may be fetched');
    assert.ok(
      !calls.some((c) => c.includes('169.254.169.254')),
      'the metadata service must never be requested',
    );
  });

  test('a redirect to localhost is not followed', async () => {
    const { impl, calls } = fakeFetch((url) =>
      url.startsWith('https://example.com')
        ? new Response('', { status: 301, headers: { location: 'http://127.0.0.1/admin' } })
        : html('<html>internal</html>'),
    );
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.equal(report.ok, false);
    assert.match(report.error ?? '', /redirect to a blocked target/i);
    assert.equal(calls.length, 1);
  });

  test('redirects are capped', async () => {
    let n = 0;
    const { impl, calls } = fakeFetch(() => {
      n++;
      return new Response('', { status: 302, headers: { location: `https://example.com/hop${n}` } });
    });
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.equal(report.ok, false);
    assert.match(report.error ?? '', /redirects/i);
    assert.equal(calls.length, MAX_REDIRECTS + 1);
  });

  test('a public-looking name that resolves to metadata is refused before connecting', async () => {
    const { impl, calls } = page('<html></html>');
    const report = await scanUrl('https://rebind.example.com/', {
      fetchImpl: impl,
      resolveHost: async () => ['169.254.169.254'],
    });
    assert.equal(report.ok, false);
    assert.match(report.error ?? '', /resolves to a private address/i);
    assert.deepEqual(calls, []);
  });

  test('a runtime without a resolver still scans, and says the check did not run', async () => {
    const { impl } = page('<html><body>hi</body></html>');
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: async () => null });
    assert.equal(report.ok, true);
    assert.ok(
      report.blindSpots.some((s) => /verify the host resolves/i.test(s)),
      'an unverified host must be stated, not assumed safe',
    );
  });
});

describe('scanUrl — resource caps', () => {
  test('an endless body is truncated rather than downloaded', async () => {
    const chunk = new TextEncoder().encode('<script>var x=1;</script>'.repeat(16));
    const { impl } = fakeFetch(
      () =>
        new Response(
          new ReadableStream<Uint8Array>({
            pull(controller) {
              controller.enqueue(chunk);
            },
          }),
          { headers: { 'content-type': 'text/html' } },
        ),
    );

    const report = await scanUrl('https://example.com/', {
      fetchImpl: impl,
      resolveHost: PUBLIC_DNS,
      maxBytes: 8_192,
    });

    assert.equal(report.ok, true);
    assert.ok(report.checked.some((c) => /truncated/.test(c)), 'the report must admit the truncation');
    assert.ok(report.blindSpots.some((s) => /past the first/.test(s)));
  });

  test('a declared oversize body is refused without reading it', async () => {
    const { impl } = fakeFetch(
      () => new Response('x', { headers: { 'content-type': 'text/html', 'content-length': '999999999' } }),
    );
    const report = await scanUrl('https://example.com/', {
      fetchImpl: impl,
      resolveHost: PUBLIC_DNS,
      maxBytes: 8_192,
    });
    assert.equal(report.ok, false);
    assert.match(report.error ?? '', /reads at most/i);
  });

  test('a hanging origin is aborted and reported as a timeout', async () => {
    const impl: typeof fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const err = new Error('aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });

    const started = Date.now();
    const report = await scanUrl('https://example.com/', {
      fetchImpl: impl,
      resolveHost: PUBLIC_DNS,
      timeoutMs: 25,
    });

    assert.equal(report.ok, false);
    assert.match(report.error ?? '', /timed out/i);
    assert.ok(Date.now() - started < 2_000, 'the abort must fire rather than the test timing out');
  });

  test('a non-page content type is refused', async () => {
    const { impl } = fakeFetch(() => new Response('%PDF-1.7', { headers: { 'content-type': 'application/pdf' } }));
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.equal(report.ok, false);
    assert.match(report.error ?? '', /not a web page/i);
  });

  test('a non-2xx response is reported, not scanned', async () => {
    const { impl } = fakeFetch(() => html('<html>nope</html>', { status: 404 }));
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.equal(report.ok, false);
    assert.match(report.error ?? '', /responded 404/);
  });
});

const CLEAN_PAGE = `<!doctype html>
<html><body>
  <p>Questions? Email support@acme.com or call +1 555 0100.</p>
  <script src="/assets/app-4f21ab.js"></script>
  <script>
    percentile.init('pk_live_demo');
    percentile.track('page_view', { path: '/pricing', plan: 'pro', seats: 4 });
  </script>
</body></html>`;

describe('scanUrl — a clean page', () => {
  test('produces no findings', async () => {
    const { impl } = page(CLEAN_PAGE);
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });

    assert.equal(report.ok, true);
    assert.deepEqual(
      report.findings,
      [],
      // Prose is deliberately out of scope: a support address in a footer is intentional, and
      // flagging it teaches people to ignore the report.
      `a support address in body text and a phone number in prose must not be findings: ${JSON.stringify(report.findings)}`,
    );
  });

  test('says what it inspected', async () => {
    const { impl } = page(CLEAN_PAGE);
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.ok(report.checked.some((c) => /1 inline <script> block/.test(c)));
    assert.ok(report.checked.some((c) => /percentile\.track\(\)/.test(c)));
    assert.ok(report.checked.some((c) => /1 external <script src>.*not fetched/.test(c)));
  });

  test('blindSpots is never empty on a successful scan', async () => {
    const { impl } = page(CLEAN_PAGE);
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });

    assert.ok(report.blindSpots.length > 0, 'a clean result without its caveats is a false assurance');
    assert.ok(report.blindSpots.some((s) => /login/i.test(s)), 'must state that auth-gated pages are unseen');
    assert.ok(report.blindSpots.some((s) => /server/i.test(s)), 'must state that server-side events are unseen');
    assert.ok(report.blindSpots.some((s) => /runtime/i.test(s)), 'must state that runtime values are unseen');
    assert.ok(
      report.blindSpots.some((s) => /external script/i.test(s)),
      'must state that the bundle was not downloaded',
    );
  });
});

describe('scanUrl — leaks', () => {
  test('an email literal in an event property is a high-severity finding', async () => {
    const { impl } = page(`<html><script>
      percentile.track('signup_completed', { plan: 'pro', user_email: 'jane.doe@acme.com' });
    </script></html>`);

    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });

    assert.equal(report.ok, true);
    const email = report.findings.find((f) => f.kind === 'email');
    assert.ok(email, `expected an email finding, got ${JSON.stringify(report.findings)}`);
    assert.equal(email.severity, 'high');
    assert.match(email.where, /user_email/);
    assert.match(email.where, /percentile\.track/);
    // The report is shareable output. Repeating the address in it would make our own scan a
    // second copy of the leak.
    assert.ok(!email.sample.includes('jane.doe@acme.com'), 'the sample must be redacted');
    assert.match(email.sample, /\[redacted:email\]/);
  });

  test('a PII-shaped property name is flagged even when the value is dynamic', async () => {
    const { impl } = page(`<html><script>
      analytics.track('checkout', { total: cart.total, phone_number: user.phone });
    </script></html>`);

    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    const blocked = report.findings.find((f) => f.kind === 'blocked_key');
    assert.ok(blocked, `expected a blocked_key finding, got ${JSON.stringify(report.findings)}`);
    assert.equal(blocked.severity, 'high');
    assert.match(blocked.where, /phone_number/);
  });

  test('shorthand properties are read as the key they stand for', async () => {
    const { impl } = page(`<html><script>
      mixpanel.track('login', { email, workspace });
    </script></html>`);
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.ok(report.findings.some((f) => f.kind === 'blocked_key' && /"email"/.test(f.where)));
  });

  test('an inline click handler is scanned', async () => {
    const { impl } = page(
      `<html><button onclick="percentile.track('cta', { email: 'ada@example.com' })">Go</button></html>`,
    );
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.ok(report.findings.some((f) => f.kind === 'email'));
    assert.ok(report.findings.some((f) => /onclick/.test(f.where)));
  });

  test('server-rendered JSON state is scanned as data', async () => {
    const { impl } = page(
      `<html><script id="__NEXT_DATA__" type="application/json">{"props":{"user":{"mail":"jane@acme.com"}}}</script></html>`,
    );
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    const finding = report.findings.find((f) => f.kind === 'email');
    assert.ok(finding, `expected an email finding, got ${JSON.stringify(report.findings)}`);
    assert.match(finding.where, /JSON state/);
  });

  test('a hardcoded provider key in page source is found', async () => {
    const { impl } = page(`<html><script>
      const client = createClient({ url: '/api', serviceKey: 'sk-abcdefghijklmnopqrstuvwx' });
      analytics.identify({ token: 'sk-abcdefghijklmnopqrstuvwx' });
    </script></html>`);
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.ok(
      report.findings.some((f) => f.kind === 'api_key' || f.kind === 'blocked_key'),
      `expected a key finding, got ${JSON.stringify(report.findings)}`,
    );
  });

  test('PII hiding beyond the redactor’s 256-character string limit is still seen', async () => {
    const filler = 'x'.repeat(900);
    const { impl } = page(`<html><script>
      posthog.capture('note', { body: '${filler} jane.doe@acme.com ${filler}' });
    </script></html>`);
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.ok(
      report.findings.some((f) => f.kind === 'email'),
      'a long property value must be windowed, not truncated to its first 256 chars',
    );
  });

  test('findings are ordered with the worst first', async () => {
    const { impl } = page(`<html><script>
      percentile.track('t', { server: '10.0.0.4', user_email: 'jane@acme.com' });
    </script></html>`);
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.ok(report.findings.length >= 2);
    assert.equal(report.findings[0]?.severity, 'high');
  });

  test('the truncation rule is never reported as if it were PII', async () => {
    const { impl } = page(`<html><script>
      percentile.track('t', { note: '${'y'.repeat(600)}' });
    </script></html>`);
    const report = await scanUrl('https://example.com/', { fetchImpl: impl, resolveHost: PUBLIC_DNS });
    assert.deepEqual(report.findings, []);
  });
});
