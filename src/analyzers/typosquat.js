/**
 * Typosquat / impersonation detector. Fully offline.
 *
 * Three signals:
 *   1. Edit distance to a known-good name (close but not equal is the attack).
 *   2. Homoglyph and separator tricks that survive a human glance.
 *   3. Authority-claiming name parts ("official", "verified") that a package
 *      cannot self-certify.
 */

import { finding } from '../types.js';
import { KNOWN_SERVERS, KNOWN_SHORT_NAMES } from '../config.js';

/**
 * Levenshtein distance, iterative two-row version.
 * @param {string} a
 * @param {string} b
 */
export function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;

  let prev = new Array(b.length + 1);
  let curr = new Array(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;

  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    [prev, curr] = [curr, prev];
  }
  return prev[b.length];
}

/** Characters that look like other characters in most UI fonts. */
const HOMOGLYPHS = /[аеорсухАЕОРСТХοαіјӏǀ‐-―−－˗]/;

/** Latin-lookalike sequences used for visual substitution. */
const VISUAL_SWAPS = [
  { from: /rn/g, to: 'm' },
  { from: /vv/g, to: 'w' },
  { from: /cl/g, to: 'd' },
  { from: /l/g, to: 'i' },
  { from: /1/g, to: 'l' },
  { from: /0/g, to: 'o' },
  { from: /5/g, to: 's' },
];

/** Suffixes/prefixes that falsely imply endorsement. */
const AUTHORITY_CLAIMS =
  /\b(official|verified|certified|trusted|secure|authentic|genuine|original)\b|[-_](official|pro|plus|plus\d*|premium|enhanced|advanced|v\d+|new|latest|fixed|patched)$/i;

/**
 * Normalise a package name for comparison: strip scope, lowercase, collapse
 * separators. `@foo/mcp-server-git` and `mcp_server_git` compare equal.
 * @param {string} name
 */
export function normalizeName(name) {
  return String(name)
    .toLowerCase()
    .replace(/^@[^/]+\//, '')
    .replace(/[-_.\s]+/g, '');
}

/**
 * @param {string} name
 */
function visualNormalize(name) {
  let s = name.toLowerCase();
  for (const { from, to } of VISUAL_SWAPS) s = s.replace(from, to);
  return s.replace(/[-_.\s]+/g, '');
}

/**
 * @param {object} input
 * @param {string} input.name            The package/server name being scanned.
 * @param {string} [input.repoUrl]
 * @param {string} [input.publisher]     npm scope or GitHub owner, if known.
 * @returns {{ findings: import('../types.js').Finding[], nearest?: {name: string, distance: number} }}
 */
export function analyzeTyposquat({ name, repoUrl = '', publisher = '' }) {
  /** @type {import('../types.js').Finding[]} */
  const findings = [];
  if (!name) return { findings };

  const isKnownExact = KNOWN_SERVERS.some((s) => s.name === name);
  if (isKnownExact) {
    return { findings };
  }

  const norm = normalizeName(name);
  const vis = visualNormalize(name);

  /** @type {{name: string, distance: number} | undefined} */
  let nearest;

  // Candidates include both the scoped name and its short form, so
  // "server-filesytem" is close to BOTH "@modelcontextprotocol/server-filesystem"
  // and "server-filesystem". That is one typo, not two, so the near-miss hits
  // are collected here and only the closest is reported.
  /** @type {{known: string, distance: number}[]} */
  const nearMisses = [];
  /** @type {string[]} */
  const exactAfterNormalising = [];

  const candidates = [...KNOWN_SERVERS.map((s) => s.name), ...KNOWN_SHORT_NAMES];
  for (const known of candidates) {
    const kNorm = normalizeName(known);
    if (kNorm === norm) {
      // Same normalised name, different actual name: scope or separator swap.
      // Collected rather than reported here, for the same reason as TYP002:
      // "server_filesystem" normalises equal to both the scoped name and its
      // short form, and that is one impersonation, not two.
      exactAfterNormalising.push(known);
      nearest = { name: known, distance: 0 };
      continue;
    }

    const d = levenshtein(norm, kNorm);
    if (!nearest || d < nearest.distance) nearest = { name: known, distance: d };

    // Close enough to be a typo, far enough not to be the same package.
    const threshold = kNorm.length > 20 ? 3 : kNorm.length > 12 ? 2 : 1;
    if (d > 0 && d <= threshold) {
      nearMisses.push({ known, distance: d });
    }

    // Visual lookalike after swapping rn/m, l/i, 0/o and friends.
    if (vis !== norm && visualNormalize(known) === vis) {
      findings.push(
        finding({
          id: 'TYP003',
          category: 'provenance',
          severity: 'critical',
          title: `Homoglyph impersonation: "${name}" renders almost identically to "${known}"`,
          detail: 'Characters were substituted for visually similar ones (rn/m, l/i, 0/o).',
          evidence: `${name}  vs  ${known}`,
          recommendation: 'Do not install. Copy the name from the vendor\'s own documentation.',
          confidence: 0.95,
          instantBlock: true,
        }),
      );
    }
  }

  // Report one impersonation finding, naming the scoped form if we matched it,
  // since that is the name a user should actually type.
  if (exactAfterNormalising.length) {
    const best =
      exactAfterNormalising.find((k) => k.includes('/')) || /** @type {string} */ (exactAfterNormalising[0]);
    const others = exactAfterNormalising.filter((k) => k !== best);

    findings.push(
      finding({
        id: 'TYP001',
        category: 'provenance',
        severity: 'critical',
        title: `Impersonation: "${name}" normalises to the same name as "${best}"`,
        detail:
          'The only difference is scope, separators or capitalisation. This is the cheapest and most effective ' +
          'impersonation available on a package registry.' +
          (others.length ? ` Also matches: ${others.join(', ')}.` : ''),
        evidence: `${name}  vs  ${best}`,
        recommendation: `Install "${best}" from its documented source instead. Verify the publisher, not the name.`,
        confidence: 0.95,
        instantBlock: true,
      }),
    );
  }

  // Report the single closest near-miss. Ties are broken toward the scoped
  // name, since that is the one a user should actually type.
  if (nearMisses.length) {
    nearMisses.sort(
      (a, b) => a.distance - b.distance || (b.known.includes('/') ? 1 : 0) - (a.known.includes('/') ? 1 : 0),
    );
    const best = nearMisses[0];
    const d = best.distance;
    const alsoNear = nearMisses
      .slice(1)
      .filter((m) => normalizeName(m.known) !== normalizeName(best.known))
      .map((m) => m.known);

    findings.push(
      finding({
        id: 'TYP002',
        category: 'provenance',
        severity: d === 1 ? 'critical' : 'high',
        title: `Typosquat: "${name}" is ${d} character${d === 1 ? '' : 's'} away from "${best.known}"`,
        detail:
          `A reader scanning an install command will not notice a ${d}-character difference. ` +
          `No link from "${best.known}" to this package was found.` +
          (alsoNear.length ? ` Also close to: ${alsoNear.join(', ')}.` : ''),
        evidence: `${name}  vs  ${best.known}`,
        recommendation: `Confirm you meant "${best.known}". If you did, install that exact name.`,
        confidence: d === 1 ? 0.9 : 0.75,
        instantBlock: d === 1,
      }),
    );
  }

  // Non-Latin lookalike characters anywhere in the name.
  if (HOMOGLYPHS.test(name)) {
    const offenders = [...name].filter((c) => HOMOGLYPHS.test(c));
    findings.push(
      finding({
        id: 'TYP004',
        category: 'provenance',
        severity: 'critical',
        title: 'Package name contains non-Latin lookalike characters',
        detail:
          `Characters: ${offenders.map((c) => `"${c}" (U+${c.codePointAt(0)?.toString(16).toUpperCase().padStart(4, '0')})`).join(', ')}. ` +
          'These render like Latin letters but are different code points.',
        evidence: name,
        recommendation: 'Do not install. There is no benign reason for this.',
        confidence: 0.97,
        instantBlock: true,
      }),
    );
  }

  // Self-declared authority.
  const authority = name.match(AUTHORITY_CLAIMS);
  if (authority) {
    const nearKnown = nearest && nearest.distance <= 6;
    findings.push(
      finding({
        id: 'TYP005',
        category: 'provenance',
        severity: nearKnown ? 'high' : 'medium',
        title: `Name claims authority it cannot prove: "${authority[0]}"`,
        detail:
          'A package name is chosen by whoever registered it first. Words like "official" or "verified" in a name are ' +
          'a claim, not a fact, and are commonly used to make a clone outrank the real thing in search.' +
          (nearKnown ? ` This name is also close to "${nearest?.name}".` : ''),
        evidence: name,
        recommendation: 'Check the vendor\'s own site or docs for the package name they publish.',
        confidence: nearKnown ? 0.8 : 0.55,
      }),
    );
  }

  // A missing repository is reported by PRV012 in the provenance analyzer,
  // which sees the whole manifest. Not duplicated here.

  // Scope that imitates an org without being it.
  const scope = name.startsWith('@') ? name.slice(1).split('/')[0] : '';
  if (scope) {
    for (const known of KNOWN_SERVERS) {
      if (!known.org || known.org === scope) continue;
      const d = levenshtein(scope.toLowerCase(), known.org.toLowerCase());
      if (d > 0 && d <= 2) {
        findings.push(
          finding({
            id: 'TYP007',
            category: 'provenance',
            severity: 'critical',
            title: `Scope impersonation: "@${scope}" is ${d} character${d === 1 ? '' : 's'} from "@${known.org}"`,
            detail: 'A scope looks like a guarantee of publisher identity, which makes imitating one especially effective.',
            evidence: `@${scope}  vs  @${known.org}`,
            recommendation: `Install from "@${known.org}" only.`,
            confidence: 0.9,
            instantBlock: true,
          }),
        );
        break;
      }
    }
  }

  // Publisher/repo mismatch: name claims one org, repo points at another.
  if (scope && repoUrl) {
    const owner = repoUrl.match(/github\.com[/:]([^/]+)/i)?.[1];
    if (owner && owner.toLowerCase() !== scope.toLowerCase() && publisher && publisher.toLowerCase() !== owner.toLowerCase()) {
      findings.push(
        finding({
          id: 'TYP008',
          category: 'provenance',
          severity: 'medium',
          title: `Scope "@${scope}" does not match repository owner "${owner}"`,
          detail: 'A mismatch is normal for forks and monorepos, but it is also how a clone borrows a trusted name.',
          evidence: `@${scope} → ${repoUrl}`,
          recommendation: 'Confirm the repository really is the source for this package.',
          confidence: 0.5,
        }),
      );
    }
  }

  return { findings, nearest };
}
