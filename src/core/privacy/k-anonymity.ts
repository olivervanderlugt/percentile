/**
 * k-anonymity thresholds for cohort release.
 *
 * Two independent thresholds must both hold, because they defend against different
 * attackers:
 *
 *   MIN_CONTRIBUTORS — stops one workspace's private metrics being republished as an
 *                      "industry benchmark". A competitor buying the dataset must not be
 *                      able to read a rival's conversion rate off it.
 *   MIN_SUBJECTS     — stops individual end users being inferable from a thin cohort.
 *
 * There is also a dominance check. Ten contributors clears k, but if one of them supplies
 * 90% of the subjects the "aggregate" is really that one company's number wearing a hat.
 *
 * Subjects are counted at the `coop_licensing` tier (`consentedSubjectCount`), not the
 * raw denominator. Everything these thresholds guard is bound for release, so a cohort
 * must clear them on people who agreed to be licensed — subjects who agreed only to be
 * benchmarked must not prop a release over the bar, and a workspace with zero licensed
 * subjects is not a contributor at all. (F-2 in docs/11-privacy-audit.md.)
 */

import type { WorkspaceObservation } from '../types.ts';

/** Minimum distinct workspaces in a released cohort. */
export const MIN_CONTRIBUTORS = 10;

/** Minimum distinct end subjects behind a released cohort. */
export const MIN_SUBJECTS = 500;

/**
 * No single contributor may exceed this share of a cohort's subjects.
 * 0.34 means at least three meaningful contributors, whatever the raw count says.
 */
export const MAX_CONTRIBUTOR_SHARE = 0.34;

export type SuppressionReason =
  | 'too_few_contributors'
  | 'too_few_subjects'
  | 'contributor_dominance';

export type KAnonymityVerdict =
  | { ok: true; contributorCount: number; subjectCount: number }
  | {
      ok: false;
      reason: SuppressionReason;
      contributorCount: number;
      subjectCount: number;
      /** What the cohort still needs, so the UI can say "3 more apps until this unlocks". */
      shortfall: number;
    };

export function checkKAnonymity(
  observations: readonly WorkspaceObservation[],
  opts: {
    minContributors?: number;
    minSubjects?: number;
    maxContributorShare?: number;
  } = {},
): KAnonymityVerdict {
  const minContributors = opts.minContributors ?? MIN_CONTRIBUTORS;
  const minSubjects = opts.minSubjects ?? MIN_SUBJECTS;
  const maxShare = opts.maxContributorShare ?? MAX_CONTRIBUTOR_SHARE;

  // Distinct workspaces — one workspace submitting many rows is still one contributor.
  // A row with no licensed subjects contributes nothing: not to the subject total, and
  // not to the contributor count either, or ten workspaces of unlicensed subjects could
  // clear k for a release built on two real ones.
  const byWorkspace = new Map<string, number>();
  for (const o of observations) {
    if (o.consentedSubjectCount <= 0) continue;
    byWorkspace.set(
      o.workspaceId,
      (byWorkspace.get(o.workspaceId) ?? 0) + o.consentedSubjectCount,
    );
  }

  const contributorCount = byWorkspace.size;
  const subjectCount = [...byWorkspace.values()].reduce((a, b) => a + b, 0);

  if (contributorCount < minContributors) {
    return {
      ok: false,
      reason: 'too_few_contributors',
      contributorCount,
      subjectCount,
      shortfall: minContributors - contributorCount,
    };
  }

  if (subjectCount < minSubjects) {
    return {
      ok: false,
      reason: 'too_few_subjects',
      contributorCount,
      subjectCount,
      shortfall: minSubjects - subjectCount,
    };
  }

  const largest = Math.max(...byWorkspace.values());
  if (subjectCount > 0 && largest / subjectCount > maxShare) {
    return {
      ok: false,
      reason: 'contributor_dominance',
      contributorCount,
      subjectCount,
      shortfall: Math.ceil(largest / maxShare) - subjectCount,
    };
  }

  return { ok: true, contributorCount, subjectCount };
}

/**
 * Band a shortfall so the in-product explanation cannot be inverted to an exact count
 * (F-6, partial fix landed alongside F-16). `explainSuppression` used to interpolate
 * `verdict.shortfall` verbatim — a public floor (`MIN_SUBJECTS`) plus one visible integer
 * is a one-query exact disclosure of the cohort's true count, no released number involved
 * at all. Three bands, per docs/11's F-6 fix: exact enough to be useful copy ("needs a
 * few more end users"), coarse enough that a single query no longer inverts.
 *
 * This does not close F-6: `KAnonymityVerdict.shortfall` is still exact internally (used
 * by `explainSuppression` here and by UI callers that need the real number for their own
 * gated surfaces), and an adversary who can issue many refusals can still bisect the band
 * edges. See docs/11's F-6 section for the rest of that fix (drop the exact fields from
 * the `ok: false` verdict entirely, stop returning `verdict` on the refusal path, budget
 * or rate-limit suppressed queries) — deliberately not done here.
 */
export function shortfallBand(n: number): 'a few' | 'several' | 'many' {
  if (n < 10) return 'a few';
  if (n < 100) return 'several';
  return 'many';
}

/** Human-readable explanation. Shown in-product, so it must not sound like an error. */
export function explainSuppression(verdict: KAnonymityVerdict): string | null {
  if (verdict.ok) return null;
  switch (verdict.reason) {
    case 'too_few_contributors':
      return `This benchmark unlocks once ${shortfallBand(verdict.shortfall)} more comparable app(s) contribute.`;
    case 'too_few_subjects':
      return `This benchmark needs ${shortfallBand(verdict.shortfall)} more end users in the cohort before it can be shown.`;
    case 'contributor_dominance':
      return 'One app dominates this cohort, so publishing it would expose that app. Held back until the mix broadens.';
  }
}
