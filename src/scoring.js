/**
 * Scoring engine.
 *
 * Design decisions worth defending:
 *
 * 1. Penalties are confidence-weighted. A rule that is 40% sure should not
 *    cost the same as one that is 95% sure, or the score becomes a count of
 *    how noisy the ruleset is.
 *
 * 2. Penalties saturate per category rather than summing without limit. Ten
 *    medium findings in one category are bad, but they are not worse than one
 *    critical, and a score that can go to -300 tells you nothing.
 *
 * 3. Categories that could not be checked are EXCLUDED, not passed. If the
 *    CVE check never ran, its 10 points are removed from the denominator. A
 *    score of 90/100 that silently includes 10 free points for a check that
 *    did not happen is a lie, and it is the specific lie that makes security
 *    dashboards useless.
 *
 * 4. Some findings bypass the arithmetic entirely. A verified credential
 *    exfiltration is not a 25-point deduction, it is a BLOCK. Scores are for
 *    comparing shades of grey, not for averaging away a confirmed attack.
 */

import { CATEGORIES, SEVERITY_RANK } from './types.js';
import { CATEGORY_WEIGHTS, LIMITED_WEIGHTS, SEVERITY_PENALTY, THRESHOLDS, TIER_MIN_SCORE } from './config.js';

/**
 * Cap on total penalty per category, as a fraction of the category's weight.
 * At 1.0 a category can be reduced to zero but never below.
 */
const PENALTY_CAP = 1.0;

/**
 * Diminishing returns: the nth finding of the same severity in the same
 * category counts for less. The first costs full price, the second 60%, the
 * third 40%, and so on.
 * @param {number} index
 */
function repeatFactor(index) {
  if (index === 0) return 1;
  if (index === 1) return 0.6;
  if (index === 2) return 0.4;
  return 0.25;
}

/**
 * @param {import('./types.js').Finding} f
 */
function rawPenalty(f) {
  const base = SEVERITY_PENALTY[f.severity] ?? 0;
  // Confidence scales the penalty, but never to zero for a critical: a 50%
  // chance of a critical issue is still a serious finding.
  const weighted = base * (0.4 + 0.6 * clamp01(f.confidence));
  return weighted;
}

/** @param {number} n */
function clamp01(n) {
  return Math.max(0, Math.min(1, Number.isFinite(n) ? n : 0));
}

/**
 * @param {object} input
 * @param {import('./types.js').Finding[]} input.findings
 * @param {Partial<Record<import('./types.js').Category, boolean>>} [input.applicable]
 *        Mark a category false when its checks could not run.
 * @param {'full' | 'limited'} [input.coverage]
 * @param {Partial<Record<import('./types.js').Category, number>>} [input.weightOverrides]
 * @param {'critical'|'high'|'medium'|'low'} [input.tier]
 * @returns {{
 *   score: number,
 *   verdict: import('./types.js').Verdict,
 *   categories: import('./types.js').CategoryScore[],
 *   blockedBy: import('./types.js').Finding[],
 *   confidence: 'high' | 'medium' | 'low',
 *   tierShortfall?: { tier: string, required: number }
 * }}
 */
export function score({ findings, applicable = {}, coverage = 'full', weightOverrides = {}, tier }) {
  const baseWeights = coverage === 'limited' ? LIMITED_WEIGHTS : CATEGORY_WEIGHTS;

  /** @type {Record<string, number>} */
  const weights = { ...baseWeights, ...weightOverrides };

  // Which categories count toward the score at all.
  /** @type {Record<string, boolean>} */
  const isApplicable = {};
  for (const cat of CATEGORIES) {
    const weight = weights[cat] ?? 0;
    isApplicable[cat] = weight > 0 && applicable[cat] !== false;
  }

  // Redistribute the weight of excluded categories across the rest, so the
  // score stays out of 100 and remains comparable between scans.
  const liveTotal = CATEGORIES.filter((c) => isApplicable[c]).reduce((sum, c) => sum + (weights[c] ?? 0), 0);

  /** @type {Record<string, number>} */
  const effectiveWeight = {};
  for (const cat of CATEGORIES) {
    effectiveWeight[cat] = isApplicable[cat] && liveTotal > 0 ? ((weights[cat] ?? 0) / liveTotal) * 100 : 0;
  }

  // Group findings by category and severity for the diminishing-returns pass.
  /** @type {Record<string, Record<string, import('./types.js').Finding[]>>} */
  const grouped = {};
  for (const f of findings) {
    if (f.severity === 'info') continue;
    const cat = (grouped[f.category] ||= {});
    (cat[f.severity] ||= []).push(f);
  }

  /** @type {import('./types.js').CategoryScore[]} */
  const categories = [];

  for (const cat of CATEGORIES) {
    const max = round1(effectiveWeight[cat]);

    if (!isApplicable[cat]) {
      categories.push({ category: cat, max: 0, earned: 0, penalty: 0, applicable: false });
      continue;
    }

    let penalty = 0;
    const bySeverity = grouped[cat] || {};
    for (const sev of ['critical', 'high', 'medium', 'low']) {
      const list = (bySeverity[sev] || []).slice().sort((a, b) => b.confidence - a.confidence);
      list.forEach((f, i) => {
        penalty += rawPenalty(f) * repeatFactor(i);
      });
    }

    // Scale the penalty to this category's effective weight: a category worth
    // 30 points should not be punished on the same absolute scale as one
    // worth 10.
    const nominal = weights[cat] ?? 0;
    const scaled = nominal > 0 ? penalty * (max / nominal) : penalty;

    const capped = Math.min(scaled, max * PENALTY_CAP);
    const earned = Math.max(0, max - capped);

    categories.push({
      category: cat,
      max,
      earned: round1(earned),
      penalty: round1(capped),
      applicable: true,
    });
  }

  const total = categories.reduce((sum, c) => sum + c.earned, 0);
  let finalScore = Math.round(clamp(total, 0, 100));

  // --- instant-block rules ------------------------------------------------
  const blockedBy = findings.filter((f) => f.instantBlock && f.severity === 'critical');

  /** @type {import('./types.js').Verdict} */
  let verdict;
  if (blockedBy.length) {
    verdict = 'BLOCK';
    // Keep the numeric score honest rather than forcing it to 0: the report
    // shows both "score 71" and "BLOCK (overridden by 2 critical findings)",
    // which is more useful than a single flattened number.
    finalScore = Math.min(finalScore, THRESHOLDS.caution - 1);
  } else if (finalScore >= THRESHOLDS.trusted) {
    verdict = 'TRUSTED';
  } else if (finalScore >= THRESHOLDS.caution) {
    verdict = 'CAUTION';
  } else {
    verdict = 'BLOCK';
  }

  // --- tier policy --------------------------------------------------------
  // Only report a shortfall when the tier actually raises the bar above the
  // normal thresholds. A low-risk server falling short of 60 is already
  // covered by the verdict, and saying so twice reads as a contradiction.
  /** @type {{tier: string, required: number} | undefined} */
  let tierShortfall;
  if (tier) {
    const required = TIER_MIN_SCORE[tier];
    const raisesBar = required !== undefined && required > THRESHOLDS.trusted;
    if (raisesBar && finalScore < required) {
      tierShortfall = { tier, required };
      if (verdict === 'TRUSTED') verdict = 'CAUTION';
    }
  }

  // --- how much to trust this score --------------------------------------
  const excluded = categories.filter((c) => !c.applicable).length;
  /** @type {'high'|'medium'|'low'} */
  let confidence;
  if (coverage === 'limited' || excluded >= 3) confidence = 'low';
  else if (excluded >= 1) confidence = 'medium';
  else confidence = 'high';

  return { score: finalScore, verdict, categories, blockedBy, confidence, tierShortfall };
}

/** @param {number} n */
function round1(n) {
  return Math.round(n * 10) / 10;
}

/**
 * @param {number} n
 * @param {number} lo
 * @param {number} hi
 */
function clamp(n, lo, hi) {
  return Math.max(lo, Math.min(hi, n));
}

/**
 * Sort findings worst-first for reporting.
 * @param {import('./types.js').Finding[]} findings
 */
export function sortFindings(findings) {
  return findings.slice().sort((a, b) => {
    const s = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (s !== 0) return s;
    if (a.instantBlock !== b.instantBlock) return a.instantBlock ? -1 : 1;
    if (b.confidence !== a.confidence) return b.confidence - a.confidence;
    return (a.file || '').localeCompare(b.file || '') || (a.line ?? 0) - (b.line ?? 0);
  });
}

/**
 * Count findings by severity.
 * @param {import('./types.js').Finding[]} findings
 */
export function countBySeverity(findings) {
  /** @type {Record<string, number>} */
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return counts;
}

/**
 * One-line explanation of why the verdict is what it is.
 *
 * @param {ReturnType<typeof score>} result
 * @returns {string}
 */
export function explainVerdict(result) {
  if (result.blockedBy.length) {
    return `BLOCK — ${result.blockedBy.length} finding(s) are disqualifying regardless of score: ${result.blockedBy
      .slice(0, 3)
      .map((f) => f.id)
      .join(', ')}`;
  }
  if (result.tierShortfall) {
    return `Score ${result.score} is below the ${result.tierShortfall.required} minimum for a ${result.tierShortfall.tier}-risk server`;
  }
  if (result.verdict === 'TRUSTED') {
    return `Score ${result.score} meets the ${THRESHOLDS.trusted} threshold for TRUSTED`;
  }
  if (result.verdict === 'CAUTION') {
    return `Score ${result.score} is between ${THRESHOLDS.caution} and ${THRESHOLDS.trusted}: usable only after you read the findings`;
  }
  return `Score ${result.score} is below ${THRESHOLDS.caution}`;
}
