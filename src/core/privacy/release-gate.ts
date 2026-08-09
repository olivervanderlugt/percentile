/**
 * The release gate.
 *
 * This is the *only* code path by which data crosses from the first-party plane into the
 * co-op plane. Every dataset we license, every benchmark we show, every number a third
 * party ever sees passes through here.
 *
 * Keeping it to one function is a deliberate architectural bet: the compliance surface of
 * the whole company is auditable in a single file, and any future "just this once" bypass
 * has to be written as an obvious exception rather than hidden in a query somewhere.
 *
 * Gate order matters and is fail-closed at each step:
 *   1. consent filter      — drop observations lacking co-op consent
 *   1b. metric registry    — resolve the metric and its domain from a fixed table
 *   2. k-anonymity         — contributors, subjects, dominance
 *   3. privacy budget      — one rung per (workspace, metric, period); a budget keyed on
 *                            the contributing population; and every contributor charged
 *   4. noise injection     — collapse to one value per workspace, then exponential
 *                            mechanism for quantiles, Laplace for the mean
 *   5. provenance stamp    — bind the release to a consent-ledger head
 */

import { createHash } from 'node:crypto';
import type { AggregateRelease, CohortKey, WorkspaceObservation } from '../types.ts';
import { checkKAnonymity, explainSuppression, type KAnonymityVerdict } from './k-anonymity.ts';
import {
  DEFAULT_EPSILON_PER_QUERY,
  exponentialQuantile,
  laplaceNoise,
  PrivacyBudget,
  clamp,
  type ReleaseSpendRefusal,
} from './differential-privacy.ts';

export interface MetricSpec {
  name: string;
  /** Public domain bounds. Must come from the metric's definition, never from the data. */
  lo: number;
  hi: number;
}

/** A metric as the registry defines it. `id` is what the budget is keyed on. */
export interface RegisteredMetric {
  /** Stable identifier. Never derived from the caller's string. */
  id: string;
  name: string;
  lo: number;
  hi: number;
}

/**
 * The fixed metric registry (F-3).
 *
 * `metric.name` used to reach the budget key as a free string, so appending a space to it
 * minted a fresh 1.0 of epsilon for the identical statistic over the identical population
 * — measured at 50 of 50 releases against a budget permitting 10. A metric is now
 * resolved to a registry entry and the budget is keyed on that entry's `id`, so the only
 * way to obtain a second budget line is to be a genuinely different metric.
 *
 * The registry is also the authority on the domain bounds. `lo`/`hi` are the mechanisms'
 * clamp and the mean's sensitivity, so a caller-chosen domain is its own lever — a gate
 * that accepted `hi: 100` for a rate would inflate the Laplace scale by a hundredfold.
 */
export const METRIC_REGISTRY: readonly RegisteredMetric[] = [
  { id: 'm1_activation_rate', name: 'activation_rate', lo: 0, hi: 1 },
  { id: 'm2_d7_retention', name: 'd7_retention', lo: 0, hi: 1 },
  { id: 'm3_d30_retention', name: 'd30_retention', lo: 0, hi: 1 },
  { id: 'm4_monthly_churn', name: 'monthly_churn', lo: 0, hi: 1 },
  { id: 'm5_power_user_rate', name: 'power_user_rate', lo: 0, hi: 1 },
  { id: 'm6_paid_conversion_rate', name: 'paid_conversion_rate', lo: 0, hi: 1 },
];

/**
 * Fold the cosmetic variations a caller can produce without changing the metric:
 * surrounding and repeated whitespace, case, and `-`/space used where `_` belongs.
 * Anything that survives normalisation and is not in the registry is a different metric
 * and is refused rather than given a budget of its own.
 */
function normaliseMetricName(name: string): string {
  return name.trim().toLowerCase().replace(/[\s-]+/g, '_').replace(/_+/g, '_');
}

export function resolveMetric(name: string): RegisteredMetric | null {
  const wanted = normaliseMetricName(name);
  return METRIC_REGISTRY.find((m) => normaliseMetricName(m.name) === wanted) ?? null;
}

/**
 * Budget key: the population, not the label.
 *
 * `cohort` and `observations` are independent parameters and nothing checks that the label
 * describes the population, so keying on the label meant the same 1000 workspaces could be
 * queried indefinitely by varying `?period=`. Hashing the contributing workspace ids makes
 * the key a property of who is actually in the release.
 */
export function populationHash(workspaceIds: readonly string[]): string {
  const distinct = [...new Set(workspaceIds)].sort();
  return createHash('sha256').update(distinct.join('\n')).digest('hex');
}

export type ReleaseOutcome =
  | { released: true; release: AggregateRelease }
  | { released: false; reason: string; explanation: string; verdict?: KAnonymityVerdict };

export interface ReleaseGateOptions {
  budget: PrivacyBudget;
  epsilonPerQuery?: number;
  minContributors?: number;
  minSubjects?: number;
  maxContributorShare?: number;
}

export function cohortKeyString(c: CohortKey): string {
  return `${c.builder}|${c.vertical}|${c.sizeBucket}|${c.period}`;
}

/**
 * Public ladder used to generalise published counts. Fixed and public — a buyer can read it
 * here, which is the point: a published figure of 250 means "somewhere in [250, 500)",
 * and nothing finer is ever disclosed.
 */
const COUNT_LADDER = [
  10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000, 25_000, 50_000, 100_000, 250_000,
  500_000, 1_000_000,
] as const;

/** Snap a count down to the public ladder. Values below the floor report 0. */
export function generaliseCount(n: number): number {
  let out = 0;
  for (const step of COUNT_LADDER) {
    if (n >= step) out = step;
    else break;
  }
  return out;
}

/**
 * Hard ceiling on rows per contributor entering the noise mechanisms (F-8). The privacy
 * unit is the workspace, so the mechanisms must see exactly one element per workspace —
 * gateRelease collapses to that and asserts it. Exported so tests can pin the constant.
 */
export const MAX_ROWS_PER_CONTRIBUTOR = 1;

/**
 * Refusal prose for each way the accounting can decline. Kept coarse deliberately: a
 * refusal that named the workspace at its cap, or the rung already claimed, would be a
 * free oracle on the cohort's composition (the shape of F-6).
 */
const SPEND_REFUSALS: Record<ReleaseSpendRefusal, string> = {
  privacy_budget_exhausted:
    'This population has answered its maximum number of queries for the period. It refreshes next period.',
  workspace_epsilon_exhausted:
    'One or more contributors to this cohort have reached their privacy budget for the period. It refreshes next period.',
  cohort_rung_already_released:
    'This metric has already been published for these contributors this period, under a different cohort definition. Only one cohort per contributor per metric per period is released.',
};

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) throw new Error('release-gate: empty distribution');
  const idx = (sorted.length - 1) * p;
  const lower = Math.floor(idx);
  const upper = Math.ceil(idx);
  const lo = sorted[lower]!;
  if (lower === upper) return lo;
  const hi = sorted[upper]!;
  return lo + (hi - lo) * (idx - lower);
}

/**
 * Produce a releasable aggregate, or an explained refusal.
 *
 * `consented` decides whether an observation is eligible for the co-op. It is passed in
 * rather than read here so that the gate stays pure and exhaustively testable — the
 * property we most need to be able to prove.
 */
export function gateRelease(
  cohort: CohortKey,
  metric: MetricSpec,
  observations: readonly WorkspaceObservation[],
  consented: (o: WorkspaceObservation) => boolean,
  consentLedgerHead: string,
  opts: ReleaseGateOptions,
): ReleaseOutcome {
  // 1. Consent filter. Non-consented rows are not merely excluded from the output —
  //    they must not influence thresholds either, or their existence leaks.
  //
  //    Two conditions, both required. The caller's predicate carries whatever the caller
  //    knows (e.g. the workspace signed the co-op addendum); `consentedSubjectCount > 0`
  //    is enforced here, unconditionally, so no caller can license an observation whose
  //    subjects never granted `coop_licensing`. The per-subject condition living inside
  //    the gate — not in the predicate — is what makes it auditable in this one file.
  const eligible = observations.filter((o) => consented(o) && o.consentedSubjectCount > 0);
  if (eligible.length === 0) {
    return {
      released: false,
      reason: 'no_consented_observations',
      explanation: 'No observations in this cohort carry co-op licensing consent.',
    };
  }

  // 1b. Resolve the metric against the fixed registry. A name that survives normalisation
  //     and is not registered is not a metric we publish, and must not be able to open a
  //     budget line of its own by existing.
  const registered = resolveMetric(metric.name);
  if (!registered) {
    return {
      released: false,
      reason: 'unknown_metric',
      explanation: `No metric named "${metric.name}" is published. Metrics come from a fixed registry.`,
    };
  }
  if (metric.lo !== registered.lo || metric.hi !== registered.hi) {
    // Refuse rather than silently substituting: the caller and the gate disagree about
    // what the numbers mean, and the domain is the mean's sensitivity and the mechanisms'
    // clamp. Guessing which of the two is right is not the gate's job.
    return {
      released: false,
      reason: 'metric_domain_mismatch',
      explanation:
        `Metric "${registered.name}" is published over [${registered.lo}, ${registered.hi}], ` +
        `not [${metric.lo}, ${metric.hi}]. Domain bounds come from the registry.`,
    };
  }

  // 2. k-anonymity.
  const verdict = checkKAnonymity(eligible, {
    minContributors: opts.minContributors,
    minSubjects: opts.minSubjects,
    maxContributorShare: opts.maxContributorShare,
  });
  if (!verdict.ok) {
    return {
      released: false,
      reason: verdict.reason,
      explanation: explainSuppression(verdict) ?? 'Suppressed.',
      verdict,
    };
  }

  // 3. Privacy budget — keyed on the population and a registry metric id, and charged to
  //    every contributing workspace (F-3, F-4).
  //
  //    The old key was `${cohortKeyString(cohort)}::${metric.name}`, both halves of which
  //    the caller supplies: `period` arrives from `?period=` and `metric.name` was a free
  //    string, so 50 releases of one identical population cleared a budget permitting 10
  //    by varying either. Worse, the four nested rungs of the coarsening ladder each drew
  //    a full 1.0 while every per-cohort ledger honestly reported 1.0, because epsilon
  //    composes over subjects and the ledger was counting labels.
  const epsilon = opts.epsilonPerQuery ?? DEFAULT_EPSILON_PER_QUERY;
  const workspaceIds = [...new Set(eligible.map((o) => o.workspaceId))].sort();
  const budgetKey = `${populationHash(workspaceIds)}::${registered.id}`;

  const spend = opts.budget.trySpendRelease({
    budgetKey,
    workspaceIds,
    metricId: registered.id,
    period: cohort.period,
    cohortLabel: cohortKeyString(cohort),
    epsilon,
  });
  if (!spend.ok) {
    return {
      released: false,
      reason: spend.reason,
      explanation: SPEND_REFUSALS[spend.reason],
    };
  }

  // 4. Noise.
  //
  //    Before any mechanism runs: collapse to ONE value per workspace (F-8). Both
  //    mechanisms below are calibrated per element of `values` — the Laplace mean by
  //    (hi-lo)/values.length, the exponential mechanism by a rank utility with
  //    sensitivity 1 per element — while the declared unit of contribution is the
  //    workspace. Fed raw rows, a workspace holding R of the N rows takes R times the
  //    declared epsilon, and nothing upstream bounds rows per workspace. So each
  //    workspace's rows are collapsed to their subjectCount-weighted mean, and the
  //    mechanisms only ever see one element per privacy unit. This is what makes
  //    (hi-lo)/values.length genuinely the mean's per-workspace sensitivity and makes
  //    the 34% dominance check bind on the same unit the noise is calibrated for.
  const byWorkspace = new Map<string, { weightedSum: number; weight: number }>();
  for (const o of eligible) {
    const v = clamp(o.value, metric.lo, metric.hi);
    const entry = byWorkspace.get(o.workspaceId) ?? { weightedSum: 0, weight: 0 };
    entry.weightedSum += v * o.subjectCount;
    entry.weight += o.subjectCount;
    byWorkspace.set(o.workspaceId, entry);
  }
  const values = [...byWorkspace.values()].map((entry) => {
    // Unreachable while step 1 requires consentedSubjectCount > 0 (subjects carrying
    // consent are a subset of subjects). Fail closed rather than divide by zero.
    if (entry.weight <= 0) {
      throw new Error('release-gate: workspace with non-positive subject weight');
    }
    return entry.weightedSum / entry.weight;
  });

  // One row per workspace, by construction above — asserted against the k-anonymity
  // verdict so a future refactor that feeds raw rows to the mechanisms fails loudly
  // instead of silently reopening F-8.
  if (values.length !== verdict.contributorCount * MAX_ROWS_PER_CONTRIBUTOR) {
    throw new Error(
      `release-gate: ${values.length} rows entering the noise mechanisms for ` +
        `${verdict.contributorCount} contributors — the one-value-per-workspace invariant is broken`,
    );
  }

  // Quantiles go through the exponential mechanism, NOT Laplace. Laplace here needs a
  // sensitivity, and the obvious choice — (hi-lo)/n, correct for a mean — is wrong for
  // an order statistic and decays as 1/n, so larger cohorts would get less noise while
  // the real sensitivity stays flat. See exponentialQuantile for the full reasoning.
  //
  // The mean still uses Laplace, because (hi-lo)/n genuinely IS its sensitivity now
  // that n counts workspaces.

  // The budget splits across the six statistics that consume it: five percentiles and
  // the mean. The published counts are generalised rather than noised (see below), so
  // they draw nothing from the budget.
  const share = epsilon / 6;

  const quantile = (q: number): number =>
    exponentialQuantile({ values, q, lo: metric.lo, hi: metric.hi, epsilon: share });

  // Re-sorted so independent draws cannot produce a non-monotonic ladder. Sorting is
  // post-processing and costs no privacy, but it does bias the extremes — p10 becomes the
  // minimum of five draws — which is tolerable only because the exponential mechanism's
  // draws are tightly concentrated. It was not tolerable under Laplace.
  const ladder = [
    quantile(0.1),
    quantile(0.25),
    quantile(0.5),
    quantile(0.75),
    quantile(0.9),
  ].sort((a, b) => a - b);

  const trueMean = values.reduce((a, b) => a + b, 0) / values.length;
  const meanSensitivity = (metric.hi - metric.lo) / values.length;
  const noisyMeanValue = clamp(
    trueMean + laplaceNoise(meanSensitivity, share),
    metric.lo,
    metric.hi,
  );

  // Thresholds are decided on the exact counts; the *published* counts are generalised
  // down to a public ladder. Exact counts let a buyer difference two releases and recover
  // one workspace's subject count precisely — the headline way an "aggregate" leaks an
  // individual contributor.
  //
  // Be precise about what this is: generalisation, not differential privacy. Laplace on a
  // count at this budget is useless — at eps/6 = 0.017 the scale is 60, which turned a
  // true 25 contributors into a published 111. Snapping to a coarse public ladder instead
  // keeps the figure usable and means the common case (one workspace joins or leaves)
  // does not move the published value at all. What it concedes is that a boundary
  // crossing is observable; that is a bounded, much smaller leak than an exact count, and
  // the ε budget still caps how many times a cohort can be asked.
  const release: AggregateRelease = {
    cohort,
    // The registry's canonical name, not the caller's string — a whitespace variant must
    // not survive into a published release or its provenance preimage.
    metric: registered.name,
    contributorCount: generaliseCount(verdict.contributorCount),
    subjectCount: generaliseCount(verdict.subjectCount),
    percentiles: {
      p10: ladder[0]!,
      p25: ladder[1]!,
      p50: ladder[2]!,
      p75: ladder[3]!,
      p90: ladder[4]!,
    },
    mean: noisyMeanValue,
    epsilonSpent: epsilon,
    provenanceHash: '',
  };

  // 5. Provenance. Binds the numbers to the consent state they were derived from, so a
  //    buyer's compliance team can verify lineage without seeing any underlying data.
  //
  //    The preimage covers the published statistics, not just the counts. Committing to
  //    the counts alone let two releases built from opposite distributions produce
  //    identical stamps, and left a post-hoc edit of p50 undetectable — a stamp that
  //    proves nothing a buyer actually cares about.
  release.provenanceHash = createHash('sha256')
    .update(
      [
        consentLedgerHead,
        cohortKeyString(cohort),
        registered.name,
        registered.lo,
        registered.hi,
        release.contributorCount,
        release.subjectCount,
        release.percentiles.p10,
        release.percentiles.p25,
        release.percentiles.p50,
        release.percentiles.p75,
        release.percentiles.p90,
        release.mean,
        epsilon,
        opts.minContributors ?? '',
        opts.minSubjects ?? '',
        opts.maxContributorShare ?? '',
      ].join(' '),
    )
    .digest('hex');

  return { released: true, release };
}
