/**
 * MCP server — the distribution wedge.
 *
 * The insight the whole go-to-market rests on: for a vibe-coded app, the *agent* is the
 * developer. Claude Code, Cursor and Lovable write the code, so whatever the agent can
 * read, it will optimise against. An analytics product the agent can query becomes part
 * of the build loop instead of a dashboard nobody opens.
 *
 * So the agent gets first-class tools: read your app's metrics, and — the one that spreads
 * on its own — find PII your generated code is leaking.
 *
 * The cohort comparison that used to be the headline tool is gone with the co-op product.
 * `get_benchmark` and `explain_suppression` stay registered and answer honestly that there
 * is no cohort; see `BENCHMARK_UNAVAILABLE` for why they were not deleted outright.
 *
 * Implemented as bare JSON-RPC over stdio to keep the dependency surface at zero.
 */

import { createInterface } from 'node:readline';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: number | string;
  method: string;
  params?: Record<string, unknown>;
}

const API = process.env.PERCENTILE_ENDPOINT ?? 'https://api.percentile.dev';
const KEY = process.env.PERCENTILE_API_KEY ?? '';

const TOOLS = [
  {
    name: 'get_metrics',
    description:
      'Read first-party product metrics for the connected app: event counts, distinct users, funnel steps.',
    inputSchema: {
      type: 'object',
      properties: {
        period: { type: 'string', description: 'ISO week or month, e.g. 2026-W30. Defaults to current.' },
      },
    },
  },
  {
    name: 'get_benchmark',
    // The description is the part an agent reads before deciding to call, so it carries the
    // bad news too. A tool advertised as returning a percentile rank will be called for one,
    // and whatever comes back gets read as that number.
    description:
      'Unavailable in the current product. Cohort comparison needs the Percentile benchmark network, which does not exist here, so this returns an explanation and never a percentile, median or rank. Use get_metrics for this app\'s own numbers.',
    inputSchema: {
      type: 'object',
      properties: {
        metric: { type: 'string', description: 'e.g. activation_rate, d7_retention, checkout_conversion' },
        period: { type: 'string' },
      },
      required: ['metric'],
    },
  },
  {
    name: 'check_pii_leaks',
    description:
      'List personal data this app has been caught sending in event properties, with the property names and rules that matched. Use this to fix the instrumentation at the source.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'explain_suppression',
    description:
      'Explain why a benchmark is unavailable. Under the current product the answer never varies: the benchmark network was cut, so nothing unlocks it.',
    inputSchema: {
      type: 'object',
      properties: { metric: { type: 'string' } },
      required: ['metric'],
    },
  },
] as const;

/**
 * The one answer both benchmark tools give.
 *
 * The co-op network that produced cohort percentiles is not part of the current product, so
 * there is no cohort behind these tools and no amount of waiting produces one.
 *
 * Three deliberate choices, each with a cost:
 *
 * - **It is not an error.** `isError` sends an agent into a retry-and-diagnose loop over a
 *   condition that is permanent and not a fault. The cost is that a client watching only
 *   for errors sees a successful call; the payload has to carry the bad news itself, which
 *   is why `available: false` leads it.
 * - **It carries no numeric field at all** — no zeroed percentile ladder, no `p50: 0`, no
 *   `percentileRank: 0`. A zero is a number, and an agent that reads one writes code
 *   against it. Absence has to be structural or it is not absence.
 * - **The tools stay registered.** Deleting them shrinks the tool list under clients that
 *   already cached it, and an agent that calls a tool it listed a moment ago and gets
 *   `unknown tool` typically retries rather than reads. The cost is two tools in the list
 *   that do nothing but explain themselves — cheaper than a silent break.
 *
 * `reason` is a stable machine-readable slug specifically so nothing has to parse the
 * prose, and it says *not in product* rather than reusing the old suppression reasons: a
 * suppression is a threshold you can cross, and this is not one.
 */
const BENCHMARK_UNAVAILABLE = {
  available: false,
  reason: 'benchmark_network_not_in_product',
  explanation:
    'Benchmarks are unavailable. Ranking this app against comparable apps requires the ' +
    'Percentile benchmark network, and that network is not part of the current product — ' +
    'there is no cohort data behind this tool, so there is no percentile, median or gap to ' +
    'report. This is not a privacy suppression waiting on more apps to join; nothing ' +
    'unlocks it under the current product.',
  use_instead:
    'get_metrics returns this app\'s own first-party numbers, which are real and complete. ' +
    'Compare them against their own history rather than against a cohort.',
} as const;

async function callApi(path: string): Promise<unknown> {
  const res = await fetch(`${API}${path}`, { headers: { authorization: `Bearer ${KEY}` } });
  if (!res.ok) throw new Error(`percentile api ${res.status}: ${await res.text()}`);
  return res.json();
}

async function runTool(name: string, args: Record<string, unknown>): Promise<unknown> {
  switch (name) {
    case 'get_metrics':
      return callApi('/v1/insights');
    // Both benchmark tools answer locally and make no request. Asking `/v1/benchmarks`
    // would return a privacy suppression phrased as "unlocks when more apps like yours
    // join" — true when the co-op existed, and now the precise thing that is false.
    case 'get_benchmark':
    case 'explain_suppression': {
      const metric = String(args.metric ?? '');
      // Echo the metric so a caller batching several can tell the answers apart. It is the
      // caller's own input, not data, so echoing it invents nothing.
      return metric ? { metric, ...BENCHMARK_UNAVAILABLE } : BENCHMARK_UNAVAILABLE;
    }
    case 'check_pii_leaks':
      return callApi('/v1/insights/redactions');
    default:
      throw new Error(`unknown tool: ${name}`);
  }
}

function send(payload: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...payload })}\n`);
}

async function handle(req: JsonRpcRequest): Promise<void> {
  // Notifications carry no id and must never receive a response.
  const isNotification = req.id === undefined;

  try {
    switch (req.method) {
      case 'initialize':
        send({
          id: req.id,
          result: {
            protocolVersion: '2024-11-05',
            capabilities: { tools: {} },
            serverInfo: { name: 'percentile', version: '0.1.0' },
          },
        });
        return;

      case 'tools/list':
        send({ id: req.id, result: { tools: TOOLS } });
        return;

      case 'tools/call': {
        const params = req.params as { name: string; arguments?: Record<string, unknown> };
        const result = await runTool(params.name, params.arguments ?? {});
        send({
          id: req.id,
          result: { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] },
        });
        return;
      }

      default:
        if (!isNotification) {
          send({ id: req.id, error: { code: -32601, message: `method not found: ${req.method}` } });
        }
    }
  } catch (error) {
    if (isNotification) return;
    send({
      id: req.id,
      result: {
        content: [{ type: 'text', text: `Error: ${(error as Error).message}` }],
        isError: true,
      },
    });
  }
}

const rl = createInterface({ input: process.stdin });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req: JsonRpcRequest;
  try {
    req = JSON.parse(trimmed) as JsonRpcRequest;
  } catch {
    send({ id: null, error: { code: -32700, message: 'parse error' } });
    return;
  }
  void handle(req);
});
