/**
 * MCP server — end-to-end over a real child process and real pipes.
 *
 * This suite spawns `src/mcp/server.ts` and talks JSON-RPC to its stdin exactly as Claude
 * Code would. Importing the module and calling `handle()` directly would be faster and
 * would prove less: the failures that actually strand a client are in the transport —
 * a stray `console.log` on stdout corrupting the frame stream, a crash on boot, a response
 * emitted for a notification. None of those are visible to an in-process test.
 *
 * The API is stubbed with a local `node:http` server rather than mocked, so `callApi`'s
 * real `fetch` path runs. Two things follow from that, both deliberate:
 *
 * - No test may depend on the public internet. `PERCENTILE_ENDPOINT` points at loopback,
 *   and a benchmark test asserts the tool makes no request at all.
 * - Every wait is bounded and the child is killed in `after` even when a test throws. A
 *   hung child holds the test runner's stdio open and the whole suite stops with no output,
 *   which is a far worse failure than a red assertion.
 */

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

/** Every wait in this file is bounded by this. Generous for tsx boot, short enough to fail fast. */
const RPC_TIMEOUT_MS = 10_000;

/**
 * Passed to every test explicitly. `node --test` defaults to no timeout, so a wait that
 * escaped the bounds below would hang the whole run rather than fail this file.
 */
const OPTS = { timeout: 30_000 } as const;

interface RpcResponse {
  id?: number | string | null;
  result?: { content?: Array<{ type: string; text: string }>; isError?: boolean; tools?: Array<{ name: string }> };
  error?: { code: number; message: string };
}

const SERVER = fileURLToPath(new URL('../src/mcp/server.ts', import.meta.url));

let api: Server;
let child: ChildProcessWithoutNullStreams;
let apiPaths: string[] = [];
const received: RpcResponse[] = [];
/** Woken on every line the child emits, so waits are event-driven rather than polled. */
let onLine: (() => void) | null = null;
/**
 * Set if the server process dies. Without it a crash on boot costs every test its full
 * timeout before failing, and the run reports a timeout rather than the exit code and
 * stderr that say what actually broke.
 */
let childExit: string | null = null;
let childStderr = '';

function send(frame: Record<string, unknown>): void {
  child.stdin.write(`${JSON.stringify(frame)}\n`);
}

/**
 * Send a request and resolve its response, matched by id.
 *
 * Matching by id rather than by arrival order matters: `handle()` is async and does not
 * serialise, so two in-flight calls can complete in either order. A test that assumed
 * order would be flaky rather than wrong, which is the worse kind.
 */
async function rpc(id: number, method: string, params?: Record<string, unknown>): Promise<RpcResponse> {
  send({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) });

  const deadline = Date.now() + RPC_TIMEOUT_MS;
  for (;;) {
    const hit = received.find((m) => m.id === id);
    if (hit) return hit;
    if (childExit) throw new Error(`mcp server exited (${childExit})\n${childStderr}`);
    if (Date.now() >= deadline) throw new Error(`no response to ${method} (id ${id}) within ${RPC_TIMEOUT_MS}ms`);
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, 25);
      onLine = () => {
        clearTimeout(timer);
        resolve();
      };
    });
    onLine = null;
  }
}

const callTool = (id: number, name: string, args: Record<string, unknown> = {}): Promise<RpcResponse> =>
  rpc(id, 'tools/call', { name, arguments: args });

/** The text payload of a tools/call result, parsed back from the JSON the tool stringified. */
function toolJson(res: RpcResponse): Record<string, unknown> {
  const text = res.result?.content?.[0]?.text;
  assert.ok(text, 'tools/call returned no text content');
  return JSON.parse(text) as Record<string, unknown>;
}

before(async () => {
  api = createServer((req, res) => {
    apiPaths.push(req.url ?? '');
    res.writeHead(200, { 'content-type': 'application/json' });
    if ((req.url ?? '').startsWith('/v1/insights/redactions')) {
      res.end(JSON.stringify({ leaks: [{ property: 'user_email', rule: 'email' }] }));
    } else if ((req.url ?? '').startsWith('/v1/insights')) {
      res.end(JSON.stringify({ workspaceId: 'ws_test', metrics: { events: 42 } }));
    } else {
      // Anything else is a route this build should no longer be calling. Answering with a
      // marker makes an accidental call show up as a failed assertion, not a silent pass.
      res.end(JSON.stringify({ unexpected_route: req.url }));
    }
  });
  await new Promise<void>((resolve) => api.listen(0, '127.0.0.1', resolve));
  const address = api.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  child = spawn(process.execPath, ['--import', 'tsx', SERVER], {
    env: {
      ...process.env,
      PERCENTILE_ENDPOINT: `http://127.0.0.1:${port}`,
      PERCENTILE_API_KEY: 'pk_test_mcp',
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  }) as ChildProcessWithoutNullStreams;

  child.stderr.on('data', (chunk: Buffer) => {
    childStderr += chunk.toString();
  });
  child.on('exit', (code, signal) => {
    // SIGKILL is the `after` hook doing its job, not a failure.
    if (signal !== 'SIGKILL') childExit = `code ${code}, signal ${signal}`;
    onLine?.();
  });

  createInterface({ input: child.stdout }).on('line', (line) => {
    if (!line.trim()) return;
    received.push(JSON.parse(line) as RpcResponse);
    onLine?.();
  });
});

after(() => {
  // Unconditional, and SIGKILL rather than SIGTERM: the child blocks on a readline over an
  // open stdin, and a suite that fails mid-way must not leave it holding the runner open.
  child?.kill('SIGKILL');
  api?.close();
});

describe('mcp server', () => {
  test('initialize returns the protocol handshake', OPTS, async () => {
    const res = await rpc(1, 'initialize', {});
    assert.equal(res.error, undefined);
    const result = res.result as unknown as { protocolVersion: string; serverInfo: { name: string } };
    assert.equal(result.protocolVersion, '2024-11-05');
    assert.equal(result.serverInfo.name, 'percentile');
  });

  test('tools/list advertises all four tools', OPTS, async () => {
    const res = await rpc(2, 'tools/list');
    const names = (res.result?.tools ?? []).map((t) => t.name);
    assert.deepEqual(names.sort(), ['check_pii_leaks', 'explain_suppression', 'get_benchmark', 'get_metrics']);
  });

  test('get_metrics returns first-party numbers', OPTS, async () => {
    const body = toolJson(await callTool(10, 'get_metrics'));
    assert.equal(body.workspaceId, 'ws_test');
  });

  test('check_pii_leaks returns the redaction findings', OPTS, async () => {
    const body = toolJson(await callTool(11, 'check_pii_leaks'));
    assert.deepEqual(body.leaks, [{ property: 'user_email', rule: 'email' }]);
  });

  /**
   * The point of this block. A coding agent reads whatever comes back as fact, so the two
   * failure modes worth pinning are the ones that read as real data: a zeroed percentile
   * ladder, and a suppression message implying the number unlocks later. Both would pass a
   * test that only checked "the tool responded".
   */
  for (const tool of ['get_benchmark', 'explain_suppression']) {
    test(`${tool} says benchmarks are unavailable, without numbers and without erroring`, OPTS, async () => {
      const res = await callTool(tool === 'get_benchmark' ? 20 : 21, tool, { metric: 'activation_rate' });

      assert.equal(res.error, undefined, 'must not be a JSON-RPC error');
      assert.notEqual(res.result?.isError, true, 'must not be flagged as a tool error');

      const body = toolJson(res);
      assert.equal(body.available, false);
      assert.equal(body.reason, 'benchmark_network_not_in_product');
      assert.match(String(body.explanation), /not part of the current product/i);
      // The alternative has to be named, or the agent's next move is to guess.
      assert.match(String(body.use_instead), /get_metrics/);

      // No fabricated figures anywhere in the payload — a zero here is read as a median.
      const serialised = JSON.stringify(body);
      assert.equal(
        /"(percentile|percentileRank|p10|p25|p50|p75|p90|cohortMedian|deltaVsMedian|yourValue)"/.test(serialised),
        false,
        `benchmark payload leaked a numeric field: ${serialised}`,
      );
      for (const value of Object.values(body)) {
        assert.notEqual(typeof value, 'number', `benchmark payload contains a number: ${serialised}`);
      }
    });
  }

  test('the benchmark tools make no API request at all', OPTS, async () => {
    // Not decoration: an accidental call to /v1/benchmarks would return a privacy
    // suppression phrased as "unlocks when more apps join", which is the exact claim the
    // honest message replaces.
    apiPaths = [];
    await callTool(30, 'get_benchmark', { metric: 'd7_retention' });
    await callTool(31, 'explain_suppression', { metric: 'd7_retention' });
    assert.deepEqual(apiPaths, []);
  });

  test('a notification gets no response', OPTS, async () => {
    // A response to a notification is a protocol violation that desynchronises strict
    // clients, and it is invisible unless something explicitly watches for silence.
    const before = received.length;
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    send({ jsonrpc: '2.0', method: 'no/such/method' });
    await new Promise((resolve) => setTimeout(resolve, 500));
    assert.equal(received.length - before, 0, `server replied to a notification: ${JSON.stringify(received.slice(before))}`);

    // And it is still answering afterwards — silence must mean "ignored", not "died".
    const res = await rpc(40, 'tools/list');
    assert.equal((res.result?.tools ?? []).length, 4);
  });

  test('an unknown tool comes back as a tool error, not a dead channel', OPTS, async () => {
    const res = await callTool(50, 'definitely_not_a_tool');
    assert.equal(res.result?.isError, true);
    assert.match(String(res.result?.content?.[0]?.text), /unknown tool/);
  });

  test('a malformed line gets a parse error and does not kill the server', OPTS, async () => {
    child.stdin.write('{ not json\n');
    const deadline = Date.now() + RPC_TIMEOUT_MS;
    let parseError: RpcResponse | undefined;
    while (!parseError && Date.now() < deadline) {
      parseError = received.find((m) => m.error?.code === -32700);
      if (!parseError) await new Promise((resolve) => setTimeout(resolve, 25));
    }
    assert.ok(parseError, 'no parse error emitted for a malformed line');

    const res = await rpc(60, 'initialize', {});
    assert.equal(res.error, undefined);
  });
});
