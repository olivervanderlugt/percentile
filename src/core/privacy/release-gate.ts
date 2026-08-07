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
 *   2. k-anonymity         — contributors, subjects, dominance
 *   3. privacy budget      — refuse if this cohort's epsilon is exhausted
 *   4. noise injection     — collapse to one value per workspace, then exponential
 *                            mechanism for quantiles, Laplace for the mean
 *   5. provenance stamp    — bind the release to a consent-ledger head
 */

import { createHash } from 'node:crypto';
import type { AggregateRelease, CohortKey, WorkspaceObservation } from '../types.ts';
import {
  checkKAnonymity,
  explainSuppression,
  MIN_CONTRIBUTORS,
  MIN_SUBJECTS,
  type KAnonymityVerdict,
} from './k-anonymity.ts';
import {
  DEFAULT_EPSILON_PER_QUERY,
  exponentialQuantile,
  laplaceNoise,
  PrivacyBudget,
  clamp,
} from './differential-privacy.ts';

export interface MetricSpec {
  name: string;
  /** Public domain bounds. Must come from the metric's definition, never from the data. */
  lo: number;
  hi: number;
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
 * Publish only that a count cleared its k-anonymity floor, never the count itself (F-16).
 *
 * The prior fix (`generaliseCount`, removed) snapped published figures down to a fixed
 * public ladder of rungs. That killed simple differencing but not an adaptive adversary:
 * generalisation is a *deterministic* function of the true count, the ladder is public,
 * and an attacker who contributes to the cohort controls the function's argument — so he
 * can binary-search a rung boundary and read the crossing point off the published figure.
 * Verified: 12-14 adaptive queries recovered a victim's exact subject count, exactly,
 * every time.
 *
 * A single band removes the ladder rather than coarsening it: above `floor` the published
 * value is a constant with respect to `n`, so there is no rung left for an adaptive
 * adversary to search for. Callers must pass the fixed public constants
 * (`MIN_CONTRIBUTORS` / `MIN_SUBJECTS`), not `opts.minContributors` / `opts.minSubjects` —
 * those are caller-overridable with no floor (F-9), and a band computed against a
 * weakened override would announce the override rather than absorb it.
 */
export function countBand(n: number, floor: number): string {
  return n >= floor ? `≥${floor}` : '0';
}

/**
 * Hard ceiling on rows per contributor entering the noise mechanisms (F-8). The privacy
 * unit is the workspace, so the mechanisms must see exactly one element per workspace —
 * gateRelease collapses to that and asserts it. Exported so tests can pin the constant.
 */
export const MAX_ROWS_PER_CONTRIBUTOR = 1;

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

  // 3. Privacy budget.
  const epsilon = opts.epsilonPerQuery ?? DEFAULT_EPSILON_PER_QUERY;
  const budgetKey = `${cohortKeyString(cohort)}::${metric.name}`;
  if (!opts.budget.trySpend(budgetKey, epsilon)) {
    return {
      released: false,
      reason: 'privacy_budget_exhausted',
      explanation:
        'This cohort has answered its maximum number of queries for the period. It refreshes next period.',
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

  // Thresholds are decided on the exact counts; what's *published* is only whether each
  // count cleared its floor (F-16). Exact counts let a buyer difference two releases and
  // recover one workspace's subject count precisely — the headline way an "aggregate"
  // leaks an individual contributor. A deterministic multi-rung ladder closed that but
  // opened a worse channel: an attacker who contributes to the cohort can move the true
  // count and binary-search a rung boundary, which recovered exact victim counts in
  // 12-14 queries. A single band carries no information beyond "the gate did not refuse
  // this release" — which the existence of a release already discloses — so there is no
  // boundary left for an adaptive adversary to find.
  const release: AggregateRelease = {
    cohort,
    metric: metric.name,
    // Bands are pinned to the *public* constants, not `opts.minContributors` /
    // `opts.minSubjects` (F-9: those are caller-overridable with no floor). Otherwise a
    // caller who weakens the threshold would have that weakening announced in the band
    // itself — e.g. a k=1 override publishing '≥1' — which both leaks the override and
    // dresses a marginal release up as if it cleared the real bar. Pinned to the
    // constants, an overridden release either reads '0' (honest: it did not clear the
    // publicly-stated floor) or blends in with every compliant release at '≥10'/'≥500'.
    contributorCount: countBand(verdict.contributorCount, MIN_CONTRIBUTORS),
    subjectCount: countBand(verdict.subjectCount, MIN_SUBJECTS),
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
        metric.name,
        metric.lo,
        metric.hi,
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
