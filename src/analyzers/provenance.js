/**
 * Provenance analyzer: who made this, how long has it existed, is anyone
 * maintaining it.
 *
 * This is the category that would have caught `postmark-mcp` while it was
 * still clean. Code analysis said nothing was wrong, because nothing was
 * wrong yet. What was already true on day one was that a single unknown
 * account had published a package that imitated a vendor's name three weeks
 * earlier. That is a provenance signal, not a code signal.
 *
 * Offline it still checks everything derivable from the package itself:
 * license, repository field, metadata completeness, funding/author presence.
 */

import { join } from 'node:path';
import { finding } from '../types.js';
import { readJson, readText } from '../util/walk.js';
import { httpGet, isOffline } from '../util/http.js';
import { analyzeTyposquat } from './typosquat.js';

const DAY = 86_400_000;

/**
 * Parse an owner/repo out of whatever shape the repository field takes.
 * @param {unknown} repoField
 * @returns {{owner: string, repo: string, url: string} | null}
 */
export function parseGitHubRepo(repoField) {
  /** @type {string} */
  let raw = '';
  if (typeof repoField === 'string') raw = repoField;
  else if (repoField && typeof repoField === 'object') {
    raw = String(/** @type {any} */ (repoField).url || /** @type {any} */ (repoField).directory || '');
  }
  if (!raw) return null;

  const m = raw.match(/github\.com[/:]([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?(?:[/#?].*)?$/i);
  if (!m) return null;
  return { owner: m[1], repo: m[2], url: `https://github.com/${m[1]}/${m[2]}` };
}

/**
 * Checks that need no network.
 *
 * @param {string} root
 * @returns {{ findings: import('../types.js').Finding[], meta: {
 *   name?: string, version?: string, description?: string, license?: string,
 *   author?: string, repoUrl?: string, keywords: string[], homepage?: string
 * } }}
 */
export function analyzeLocalProvenance(root) {
  /** @type {import('../types.js').Finding[]} */
  const findings = [];
  const pkg = readJson(join(root, 'package.json')) || {};
  const pyproject = readText(join(root, 'pyproject.toml')) || '';

  const name =
    pkg.name ||
    pyproject.match(/^\s*name\s*=\s*["']([^"']+)["']/m)?.[1] ||
    undefined;
  const version =
    pkg.version || pyproject.match(/^\s*version\s*=\s*["']([^"']+)["']/m)?.[1] || undefined;
  const description =
    pkg.description || pyproject.match(/^\s*description\s*=\s*["']([^"']+)["']/m)?.[1] || undefined;
  const license =
    (typeof pkg.license === 'string' ? pkg.license : pkg.license?.type) ||
    pyproject.match(/^\s*license\s*=\s*["']?\{?\s*text\s*=\s*["']([^"']+)["']/m)?.[1] ||
    pyproject.match(/^\s*license\s*=\s*["']([^"']+)["']/m)?.[1] ||
    undefined;
  const author =
    (typeof pkg.author === 'string' ? pkg.author : pkg.author?.name) ||
    pyproject.match(/name\s*=\s*["']([^"']+)["']\s*,?\s*email/m)?.[1] ||
    undefined;

  const repo = parseGitHubRepo(pkg.repository) || parseGitHubRepo(pkg.homepage);
  const keywords = Array.isArray(pkg.keywords) ? pkg.keywords.map(String) : [];

  if (!description) {
    findings.push(
      finding({
        id: 'PRV010',
        category: 'provenance',
        severity: 'low',
        title: 'No description in the package manifest',
        detail: 'Without a stated purpose there is nothing to check the server\'s capabilities against.',
        file: 'package.json',
        recommendation: 'Ask the maintainer what this server is for.',
        confidence: 0.8,
      }),
    );
  }

  if (!license) {
    findings.push(
      finding({
        id: 'PRV011',
        category: 'provenance',
        severity: 'medium',
        title: 'No license declared',
        detail:
          'An unlicensed package is legally unusable in most organisations, and in practice signals a publisher who ' +
          'did not go through the normal release checklist.',
        file: 'package.json',
        recommendation: 'Do not use in a commercial setting until the license is clarified.',
        confidence: 0.85,
      }),
    );
  }

  if (!repo) {
    findings.push(
      finding({
        id: 'PRV012',
        category: 'provenance',
        severity: 'high',
        title: 'No source repository in the manifest',
        detail:
          'There is no way to read the history, see who contributed, file an issue, or verify that the published ' +
          'artifact was built from any particular source.',
        file: 'package.json',
        recommendation: 'Prefer a server with a public repository. Treat a repo-less MCP server as unauditable.',
        confidence: 0.9,
      }),
    );
  }

  if (!author) {
    findings.push(
      finding({
        id: 'PRV013',
        category: 'provenance',
        severity: 'low',
        title: 'No author declared in the manifest',
        recommendation: 'Confirm who publishes this package before trusting it with credentials.',
        confidence: 0.7,
      }),
    );
  }

  // Version 0.0.x / 1.0.0 with no history is the shape of a brand-new package.
  if (version && /^0\.0\.\d+$/.test(version)) {
    findings.push(
      finding({
        id: 'PRV014',
        category: 'provenance',
        severity: 'low',
        title: `Pre-release version (${version})`,
        detail: 'A 0.0.x version has no stability commitment and usually no release process.',
        recommendation: 'Expect breaking changes and re-scan on every update.',
        confidence: 0.6,
      }),
    );
  }

  // Typosquat/impersonation checks live in their own module but report here.
  if (name) {
    const ts = analyzeTyposquat({ name, repoUrl: repo?.url, publisher: author });
    findings.push(...ts.findings);
  }

  return {
    findings,
    meta: {
      name,
      version,
      description,
      license,
      author,
      repoUrl: repo?.url,
      keywords,
      homepage: pkg.homepage,
    },
  };
}

/**
 * GitHub repository checks. Uses the unauthenticated REST API, which allows
 * roughly 60 requests/hour per IP; set GITHUB_TOKEN to raise that.
 *
 * @param {string} owner
 * @param {string} repo
 * @returns {Promise<{ findings: import('../types.js').Finding[], applicable: boolean, info?: any }>}
 */
export async function analyzeGitHubProvenance(owner, repo) {
  /** @type {import('../types.js').Finding[]} */
  const findings = [];

  if (isOffline()) {
    findings.push(
      finding({
        id: 'PRV001',
        category: 'provenance',
        severity: 'info',
        title: 'Publisher reputation check did not run (offline)',
        detail: 'Repository age, activity and maintainer count could not be verified.',
        recommendation: 'Re-run with network access before trusting an unfamiliar publisher.',
        confidence: 1,
      }),
    );
    return { findings, applicable: false };
  }

  /** @type {Record<string,string>} */
  const headers = { accept: 'application/vnd.github+json' };
  if (process.env.GITHUB_TOKEN) headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;

  const res = await httpGet(`https://api.github.com/repos/${owner}/${repo}`, { headers });

  if (res.status === 404) {
    findings.push(
      finding({
        id: 'PRV002',
        category: 'provenance',
        severity: 'high',
        title: `Declared repository does not exist: ${owner}/${repo}`,
        detail:
          'The manifest points at a repository that is missing, private or renamed. A dead repository link gives the ' +
          'appearance of auditability without providing any.',
        recommendation: 'Do not rely on this package until the real source is identified.',
        confidence: 0.9,
      }),
    );
    return { findings, applicable: true };
  }

  if (res.status === 403 || res.status === 429) {
    findings.push(
      finding({
        id: 'PRV003',
        category: 'provenance',
        severity: 'info',
        title: 'Publisher reputation check skipped (GitHub rate limit)',
        detail: 'Set GITHUB_TOKEN in the environment to raise the unauthenticated request limit.',
        confidence: 1,
      }),
    );
    return { findings, applicable: false };
  }

  if (!res.ok || !res.json) {
    findings.push(
      finding({
        id: 'PRV004',
        category: 'provenance',
        severity: 'info',
        title: `Publisher reputation check failed (${res.error || res.status})`,
        confidence: 1,
      }),
    );
    return { findings, applicable: false };
  }

  const r = /** @type {any} */ (res.json);
  const ageDays = r.created_at ? Math.floor((Date.now() - Date.parse(r.created_at)) / DAY) : null;
  const pushedDaysAgo = r.pushed_at ? Math.floor((Date.now() - Date.parse(r.pushed_at)) / DAY) : null;
  const stars = r.stargazers_count ?? 0;
  const forks = r.forks_count ?? 0;
  const openIssues = r.open_issues_count ?? 0;

  // --- Age ---------------------------------------------------------------
  if (ageDays !== null) {
    if (ageDays < 30) {
      findings.push(
        finding({
          id: 'PRV020',
          category: 'provenance',
          severity: 'high',
          title: `Repository is ${ageDays} day${ageDays === 1 ? '' : 's'} old`,
          detail:
            'A brand-new repository has no track record. Impersonation packages are typically created days or weeks ' +
            'before the campaign that uses them, and are clean at that point.',
          recommendation: 'Wait, or read the whole source yourself. Age is not quality, but it is evidence.',
          confidence: 0.85,
        }),
      );
    } else if (ageDays < 180) {
      findings.push(
        finding({
          id: 'PRV021',
          category: 'provenance',
          severity: 'low',
          title: `Repository is ${Math.floor(ageDays / 30)} month(s) old`,
          recommendation: 'Short history. Re-scan on each update.',
          confidence: 0.6,
        }),
      );
    }
  }

  // --- Activity ----------------------------------------------------------
  if (pushedDaysAgo !== null && pushedDaysAgo > 365) {
    findings.push(
      finding({
        id: 'PRV022',
        category: 'provenance',
        severity: 'medium',
        title: `No commits for ${Math.floor(pushedDaysAgo / 30)} months`,
        detail:
          'An abandoned MCP server will not get security fixes, and an abandoned package name is a takeover target.',
        recommendation: 'Prefer a maintained alternative, or fork and maintain it yourself.',
        confidence: 0.8,
      }),
    );
  }

  if (r.archived) {
    findings.push(
      finding({
        id: 'PRV023',
        category: 'provenance',
        severity: 'medium',
        title: 'Repository is archived (read-only)',
        detail: 'The maintainer has formally stopped work. No fix will ever ship.',
        recommendation: 'Do not adopt an archived server for anything that touches credentials.',
        confidence: 0.95,
      }),
    );
  }

  if (r.disabled) {
    findings.push(
      finding({
        id: 'PRV024',
        category: 'provenance',
        severity: 'high',
        title: 'Repository has been disabled by GitHub',
        recommendation: 'Do not install.',
        confidence: 0.95,
      }),
    );
  }

  // --- Adoption ----------------------------------------------------------
  if (stars < 10 && (ageDays ?? 999) > 60) {
    findings.push(
      finding({
        id: 'PRV025',
        category: 'provenance',
        severity: 'low',
        title: `Low adoption: ${stars} star${stars === 1 ? '' : 's'}, ${forks} fork(s)`,
        detail:
          'Few eyes on the code. Popularity is not security — a popular package can still be compromised — but a ' +
          'package nobody uses has had nobody review it either.',
        recommendation: 'Read the source, or choose a more widely used server.',
        confidence: 0.5,
      }),
    );
  }

  // --- Contributor concentration ----------------------------------------
  const contribRes = await httpGet(
    `https://api.github.com/repos/${owner}/${repo}/contributors?per_page=30&anon=0`,
    { headers },
  );
  let contributors = null;
  if (contribRes.ok && Array.isArray(contribRes.json)) {
    contributors = /** @type {any[]} */ (contribRes.json);
    if (contributors.length === 1) {
      findings.push(
        finding({
          id: 'PRV026',
          category: 'provenance',
          severity: 'medium',
          title: 'Single contributor',
          detail:
            `All commits come from one account (${contributors[0]?.login}). There is no second reviewer, so a ` +
            'compromise of that one account is a compromise of the package.',
          recommendation: 'Pin the version you reviewed and enable drift detection.',
          confidence: 0.8,
        }),
      );
    }

    // Account age of the top contributor.
    const top = contributors[0]?.login;
    if (top) {
      const userRes = await httpGet(`https://api.github.com/users/${top}`, { headers });
      if (userRes.ok && userRes.json) {
        const u = /** @type {any} */ (userRes.json);
        const accountAge = u.created_at ? Math.floor((Date.now() - Date.parse(u.created_at)) / DAY) : null;
        if (accountAge !== null && accountAge < 90) {
          findings.push(
            finding({
              id: 'PRV027',
              category: 'provenance',
              severity: 'high',
              title: `Primary maintainer's account is ${accountAge} days old`,
              detail:
                `GitHub user "${top}" with ${u.public_repos ?? 0} public repos and ${u.followers ?? 0} followers. ` +
                'A new account publishing a server that wants your credentials is the standard shape of an ' +
                'impersonation campaign.',
              recommendation: 'Verify this person or organisation out of band before installing.',
              confidence: 0.8,
            }),
          );
        }
      }
    }
  }

  // --- Security hygiene --------------------------------------------------
  const hasSecurityPolicy = await httpGet(
    `https://api.github.com/repos/${owner}/${repo}/contents/SECURITY.md`,
    { headers },
  );
  if (hasSecurityPolicy.status === 404) {
    findings.push(
      finding({
        id: 'PRV028',
        category: 'provenance',
        severity: 'low',
        title: 'No SECURITY.md',
        detail: 'No stated way to report a vulnerability privately.',
        recommendation: 'Minor on its own; relevant for anything you depend on in production.',
        confidence: 0.6,
      }),
    );
  }

  if (!findings.some((f) => f.severity !== 'info' && f.severity !== 'low')) {
    findings.push(
      finding({
        id: 'PRV000',
        category: 'provenance',
        severity: 'info',
        title: `Publisher checks passed: ${owner}/${repo}, ${ageDays ?? '?'} days old, ${stars} stars, last push ${pushedDaysAgo ?? '?'} days ago`,
        confidence: 1,
      }),
    );
  }

  return {
    findings,
    applicable: true,
    info: {
      owner,
      repo,
      ageDays,
      pushedDaysAgo,
      stars,
      forks,
      openIssues,
      archived: Boolean(r.archived),
      license: r.license?.spdx_id,
      contributors: contributors?.length ?? null,
      defaultBranch: r.default_branch,
    },
  };
}

/**
 * Convenience wrapper: local checks plus GitHub checks when a repo is known.
 *
 * @param {string} root
 * @param {{ offline?: boolean, repoUrl?: string }} [opts]
 */
export async function analyzeProvenance(root, opts = {}) {
  const local = analyzeLocalProvenance(root);
  /** @type {import('../types.js').Finding[]} */
  const findings = [...local.findings];
  let applicable = true;
  /** @type {any} */
  let info;

  const repoUrl = opts.repoUrl || local.meta.repoUrl;
  const parsed = repoUrl ? parseGitHubRepo(repoUrl) : null;

  if (parsed && !opts.offline) {
    const gh = await analyzeGitHubProvenance(parsed.owner, parsed.repo);
    findings.push(...gh.findings);
    applicable = gh.applicable;
    info = gh.info;
  } else if (!parsed) {
    applicable = true; // local-only checks still produced signal
  } else {
    applicable = false;
  }

  return { findings, applicable, meta: local.meta, info };
}
