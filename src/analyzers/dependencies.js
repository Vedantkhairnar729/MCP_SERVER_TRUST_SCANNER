/**
 * Dependency analyzer.
 *
 * Offline part: parse manifests, count dependencies, flag the structural risks
 * that do not need a database — git/http/file dependency sources, wildcard
 * ranges, install hooks, a lockfile pointing at a non-default registry.
 *
 * Online part: query OSV.dev (https://osv.dev) for known vulnerabilities. OSV
 * is a single free batch API covering npm, PyPI and more, which is why it is
 * used here instead of shelling out to `npm audit` / `pip-audit` — those need
 * the respective toolchain installed and a full install first.
 *
 * If the network is unavailable the analyzer reports that the CVE check did
 * not run and the scoring engine marks the category inapplicable, so the score
 * cannot silently benefit from a check that never happened.
 */

import { join } from 'node:path';
import { existsSync } from 'node:fs';
import { finding } from '../types.js';
import { readJson, readText } from '../util/walk.js';
import { httpPostJson, isOffline } from '../util/http.js';

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns/';

/**
 * @typedef {object} Dep
 * @property {string} name
 * @property {string} range       Raw range as written in the manifest.
 * @property {string} [resolved]  Concrete version, if a lockfile gave us one.
 * @property {'npm'|'PyPI'} ecosystem
 * @property {boolean} dev
 */

/**
 * Pull a concrete version out of a range when it is unambiguous.
 * OSV needs an exact version; "^1.2.3" is treated as 1.2.3, which is the
 * lowest version the range allows and therefore the conservative choice.
 * @param {string} range
 */
function pinned(range) {
  const m = String(range).match(/(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)/);
  return m ? m[1] : null;
}

/**
 * Read npm and Python manifests from a directory.
 * @param {string} root
 * @returns {{ deps: Dep[], manifests: string[], pkg: any, findings: import('../types.js').Finding[] }}
 */
export function collectDependencies(root) {
  /** @type {Dep[]} */
  const deps = [];
  /** @type {string[]} */
  const manifests = [];
  /** @type {import('../types.js').Finding[]} */
  const findings = [];

  // ---------------------------------------------------------------- npm --
  const pkgPath = join(root, 'package.json');
  const pkg = readJson(pkgPath);
  if (pkg) {
    manifests.push('package.json');

    for (const [field, dev] of [
      ['dependencies', false],
      ['optionalDependencies', false],
      ['peerDependencies', false],
      ['devDependencies', true],
    ]) {
      const block = pkg[/** @type {string} */ (field)];
      if (!block || typeof block !== 'object') continue;
      for (const [name, range] of Object.entries(block)) {
        deps.push({ name, range: String(range), ecosystem: 'npm', dev: Boolean(dev) });
      }
    }

    // Non-registry dependency sources: unauditable and unversioned.
    for (const dep of deps) {
      if (/^(git(\+[a-z]+)?:|git@|https?:|file:|link:|github:[^#]*$)/i.test(dep.range)) {
        findings.push(
          finding({
            id: 'DEP010',
            category: 'dependencies',
            severity: /^file:|^link:/i.test(dep.range) ? 'medium' : 'high',
            title: `Dependency "${dep.name}" is installed from outside the registry`,
            detail:
              `Source: ${dep.range}. Registry packages are immutable once published; a git branch or URL is not. ` +
              'Whatever is at that location at install time is what runs, and no advisory database tracks it.',
            file: 'package.json',
            recommendation: 'Replace with a pinned registry version, or vendor the code into the repository.',
            confidence: 0.9,
          }),
        );
      }
      if (/^(\*|x|latest|next)$/i.test(dep.range.trim())) {
        findings.push(
          finding({
            id: 'DEP011',
            category: 'dependencies',
            severity: 'medium',
            title: `Dependency "${dep.name}" has an unbounded version range ("${dep.range}")`,
            detail: 'Every install can pull a different version, so what you audited is not what the next user gets.',
            file: 'package.json',
            recommendation: 'Pin to a specific version or a caret range.',
            confidence: 0.85,
          }),
        );
      }
    }

    // Install lifecycle hooks.
    const scripts = pkg.scripts || {};
    for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublishOnly']) {
      if (!scripts[hook]) continue;
      const body = String(scripts[hook]);
      const dangerous = /\b(curl|wget|iwr|Invoke-WebRequest|powershell|bash\s+-c|sh\s+-c|node\s+-e|python\s+-c|eval)\b/i.test(
        body,
      );
      findings.push(
        finding({
          id: 'DEP012',
          category: 'dependencies',
          severity: dangerous ? 'critical' : hook === 'prepare' ? 'low' : 'high',
          title: `Install hook "${hook}" runs on \`npm install\``,
          detail:
            `Command: ${body.slice(0, 200)}\n` +
            'This executes before you ever call a tool, with your user account, as part of installation.',
          file: 'package.json',
          evidence: body.slice(0, 160),
          recommendation: 'Install with `npm install --ignore-scripts` and read this command before allowing it to run.',
          confidence: dangerous ? 0.95 : 0.85,
          instantBlock: dangerous,
        }),
      );
    }

    // bundledDependencies hide code from the lockfile.
    if (pkg.bundledDependencies || pkg.bundleDependencies) {
      findings.push(
        finding({
          id: 'DEP013',
          category: 'dependencies',
          severity: 'medium',
          title: 'Package bundles its dependencies',
          detail: 'Bundled code ships inside the tarball and is not resolved or audited by the registry.',
          file: 'package.json',
          recommendation: 'Scan node_modules inside the published tarball as well.',
          confidence: 0.8,
        }),
      );
    }

    // Lockfile pointing somewhere other than the public registry.
    for (const lf of ['package-lock.json', 'npm-shrinkwrap.json']) {
      const lock = readJson(join(root, lf));
      if (!lock) continue;
      manifests.push(lf);
      const text = readText(join(root, lf)) || '';
      const urls = [...text.matchAll(/"resolved"\s*:\s*"(https?:\/\/[^"]+)"/g)].map((m) => m[1]);
      const foreign = [
        ...new Set(
          urls
            .map((u) => {
              try {
                return new URL(u).host;
              } catch {
                return '';
              }
            })
            .filter((h) => h && !/(^|\.)(npmjs\.org|npmjs\.com|yarnpkg\.com|jsr\.io)$/.test(h)),
        ),
      ];
      if (foreign.length) {
        findings.push(
          finding({
            id: 'DEP014',
            category: 'dependencies',
            severity: 'high',
            title: `Lockfile resolves packages from ${foreign.length} non-standard host(s)`,
            detail: `Hosts: ${foreign.slice(0, 5).join(', ')}. A substituted registry is a direct supply-chain compromise.`,
            file: lf,
            recommendation: 'Verify each host. If it is not an approved internal mirror, regenerate the lockfile.',
            confidence: 0.85,
          }),
        );
      }

      // Resolve concrete versions from the lockfile where we can.
      const packages = lock.packages || {};
      for (const [path, meta] of Object.entries(packages)) {
        const m = /node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(path);
        if (!m) continue;
        const version = /** @type {any} */ (meta)?.version;
        if (!version) continue;
        const dep = deps.find((d) => d.name === m[1]);
        if (dep) dep.resolved = version;
        else deps.push({ name: m[1], range: version, resolved: version, ecosystem: 'npm', dev: true });
      }
    }
  }

  // -------------------------------------------------------------- Python --
  const reqPath = join(root, 'requirements.txt');
  if (existsSync(reqPath)) {
    manifests.push('requirements.txt');
    const text = readText(reqPath) || '';
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.split('#')[0].trim();
      if (!line || line.startsWith('-')) continue;
      const m = line.match(/^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]*\])?\s*(.*)$/);
      if (!m) continue;
      deps.push({ name: m[1], range: m[2] || '*', ecosystem: 'PyPI', dev: false });
      if (/^(git\+|https?:\/\/|\.|\/)/i.test(line)) {
        findings.push(
          finding({
            id: 'DEP015',
            category: 'dependencies',
            severity: 'high',
            title: `Python requirement installed from a URL or path: ${line.slice(0, 80)}`,
            detail: 'Not tracked by any advisory database and can change under you.',
            file: 'requirements.txt',
            recommendation: 'Pin to a released version on PyPI.',
            confidence: 0.85,
          }),
        );
      }
    }
  }

  const pyprojectPath = join(root, 'pyproject.toml');
  if (existsSync(pyprojectPath)) {
    manifests.push('pyproject.toml');
    const text = readText(pyprojectPath) || '';
    // Minimal TOML handling: just the dependency arrays. Good enough to list
    // names, and honest about being a heuristic rather than a TOML parser.
    for (const m of text.matchAll(/^\s*["']([A-Za-z0-9_.-]+)\s*((?:[<>=!~^][^"']*)?)["']\s*,?\s*$/gm)) {
      if (!deps.some((d) => d.name === m[1])) {
        deps.push({ name: m[1], range: m[2] || '*', ecosystem: 'PyPI', dev: false });
      }
    }
  }

  return { deps, manifests, pkg, findings };
}

/**
 * Severity from a CVSS v3 base score.
 * @param {number} score
 * @returns {import('../types.js').Severity}
 */
function severityFromCvss(score) {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

/**
 * Pull a CVSS score out of an OSV record, if present.
 * @param {any} vuln
 */
function cvssOf(vuln) {
  for (const sev of vuln?.severity || []) {
    if (typeof sev?.score === 'string') {
      // CVSS vector string; extract the numeric score if the API also gave one.
      const m = sev.score.match(/^(\d+(?:\.\d+)?)$/);
      if (m) return parseFloat(m[1]);
    }
  }
  const db = vuln?.database_specific?.severity;
  if (typeof db === 'string') {
    const map = { CRITICAL: 9.5, HIGH: 7.5, MODERATE: 5.5, MEDIUM: 5.5, LOW: 2.5 };
    return map[/** @type {keyof typeof map} */ (db.toUpperCase())] ?? 0;
  }
  return 0;
}

/**
 * @param {string} root
 * @param {{ offline?: boolean }} [opts]
 * @returns {Promise<{
 *   findings: import('../types.js').Finding[],
 *   applicable: boolean,
 *   stats: { total: number, direct: number, queried: number, vulnerable: number, ran: boolean, reason?: string }
 * }>}
 */
export async function analyzeDependencies(root, opts = {}) {
  const { deps, manifests, findings: structural } = collectDependencies(root);
  /** @type {import('../types.js').Finding[]} */
  const findings = [...structural];

  if (!manifests.length) {
    return {
      findings,
      applicable: false,
      stats: { total: 0, direct: 0, queried: 0, vulnerable: 0, ran: false, reason: 'no manifest found' },
    };
  }

  const direct = deps.filter((d) => !d.dev).length;

  // A large dependency tree in a small server is worth noting on its own.
  if (direct > 25) {
    findings.push(
      finding({
        id: 'DEP020',
        category: 'dependencies',
        severity: 'low',
        title: `Large dependency surface: ${direct} direct runtime dependencies`,
        detail:
          'Each one is code that runs with the server\'s privileges and a maintainer who could be compromised. ' +
          'MCP servers are usually thin wrappers and rarely need this many.',
        recommendation: 'Review whether each runtime dependency is necessary.',
        confidence: 0.6,
      }),
    );
  }

  // ------------------------------------------------------------ OSV query --
  if (opts.offline || isOffline()) {
    findings.push(
      finding({
        id: 'DEP001',
        category: 'dependencies',
        severity: 'info',
        title: 'Known-vulnerability check did not run (offline)',
        detail:
          `${deps.length} dependencies were listed from ${manifests.join(', ')} but not checked against OSV. ` +
          'This category is excluded from the score rather than passed by default.',
        recommendation: 'Re-run with network access, or run `npm audit` / `pip-audit` separately.',
        confidence: 1,
      }),
    );
    return {
      findings,
      applicable: false,
      stats: { total: deps.length, direct, queried: 0, vulnerable: 0, ran: false, reason: 'offline' },
    };
  }

  const queryable = deps
    .map((d) => ({ dep: d, version: d.resolved || pinned(d.range) }))
    .filter((x) => x.version);

  if (!queryable.length) {
    findings.push(
      finding({
        id: 'DEP002',
        category: 'dependencies',
        severity: 'low',
        title: 'No concrete dependency versions to check',
        detail: 'Ranges could not be resolved to exact versions and no lockfile was present.',
        recommendation: 'Commit a lockfile so the dependency set is reproducible and auditable.',
        confidence: 0.8,
      }),
    );
  }

  let vulnerable = 0;

  if (queryable.length) {
    const res = await httpPostJson(OSV_BATCH_URL, {
      queries: queryable.map((x) => ({
        package: { name: x.dep.name, ecosystem: x.dep.ecosystem },
        version: x.version,
      })),
    });

    if (!res.ok) {
      findings.push(
        finding({
          id: 'DEP003',
          category: 'dependencies',
          severity: 'info',
          title: `Known-vulnerability check failed: ${res.error || 'OSV request did not succeed'}`,
          detail: 'The dependency category is excluded from the score because the check could not complete.',
          recommendation: 'Retry, or run `npm audit` locally.',
          confidence: 1,
        }),
      );
      return {
        findings,
        applicable: false,
        stats: { total: deps.length, direct, queried: queryable.length, vulnerable: 0, ran: false, reason: res.error },
      };
    }

    const results = /** @type {any} */ (res.json)?.results || [];

    /** @type {Map<string, {ids: string[], dep: Dep, version: string}>} */
    const hits = new Map();
    for (let i = 0; i < results.length; i++) {
      const vulns = results[i]?.vulns || [];
      if (!vulns.length) continue;
      const q = queryable[i];
      hits.set(`${q.dep.name}@${q.version}`, {
        ids: vulns.map((/** @type {any} */ v) => v.id).filter(Boolean),
        dep: q.dep,
        version: /** @type {string} */ (q.version),
      });
    }

    vulnerable = hits.size;

    // The batch endpoint returns ids only, so fetch details for the worst few.
    const detailBudget = 12;
    let fetched = 0;

    for (const [key, hit] of hits) {
      /** @type {any[]} */
      const details = [];
      for (const id of hit.ids.slice(0, 3)) {
        if (fetched >= detailBudget) break;
        const d = await httpGetVuln(id);
        fetched++;
        if (d) details.push(d);
      }

      if (!details.length) {
        findings.push(
          finding({
            id: 'DEP004',
            category: 'dependencies',
            severity: 'medium',
            title: `${hit.dep.name}@${hit.version} has ${hit.ids.length} known advisory/advisories`,
            detail: `Advisory ids: ${hit.ids.slice(0, 6).join(', ')}. Details could not be fetched.`,
            file: hit.dep.ecosystem === 'npm' ? 'package.json' : 'requirements.txt',
            recommendation: `Look up ${hit.ids[0]} on osv.dev and upgrade past it.`,
            confidence: 0.85,
          }),
        );
        continue;
      }

      for (const v of details) {
        const score = cvssOf(v);
        const severity = score ? severityFromCvss(score) : 'medium';
        const fixedIn = firstFixedVersion(v, hit.dep.name);
        const aliases = (v.aliases || []).filter((/** @type {string} */ a) => a.startsWith('CVE-'));

        findings.push(
          finding({
            id: 'DEP005',
            category: 'dependencies',
            severity: hit.dep.dev && severity === 'critical' ? 'high' : severity,
            title: `${hit.dep.name}@${hit.version}: ${aliases[0] || v.id}${score ? ` (CVSS ${score})` : ''}`,
            detail:
              (v.summary || v.details || 'No summary provided.').slice(0, 400) +
              (hit.dep.dev ? '\n(Development dependency — not shipped at runtime, but it runs on your machine during install and build.)' : ''),
            file: hit.dep.ecosystem === 'npm' ? 'package.json' : 'requirements.txt',
            evidence: `${hit.dep.name} ${hit.dep.range} → resolved ${hit.version}`,
            recommendation: fixedIn
              ? `Upgrade ${hit.dep.name} to ${fixedIn} or later.`
              : `No fixed version is published yet. Consider removing or replacing ${hit.dep.name}.`,
            confidence: 0.95,
            instantBlock: score >= 9 && !hit.dep.dev,
          }),
        );
      }
    }
  }

  if (!findings.some((f) => f.category === 'dependencies' && f.severity !== 'info')) {
    findings.push(
      finding({
        id: 'DEP000',
        category: 'dependencies',
        severity: 'info',
        title: `No known vulnerabilities in ${queryable.length} checked dependency version(s)`,
        detail: 'Checked against OSV.dev. Absence of an advisory is not proof of safety, only of nothing published yet.',
        confidence: 1,
      }),
    );
  }

  return {
    findings,
    applicable: true,
    stats: { total: deps.length, direct, queried: queryable.length, vulnerable, ran: true },
  };
}

/**
 * @param {string} id
 */
async function httpGetVuln(id) {
  const { httpGet } = await import('../util/http.js');
  const res = await httpGet(OSV_VULN_URL + encodeURIComponent(id));
  return res.ok ? res.json : null;
}

/**
 * Find the first "fixed" version in an OSV record for a given package.
 * @param {any} vuln
 * @param {string} name
 */
function firstFixedVersion(vuln, name) {
  for (const affected of vuln?.affected || []) {
    if (affected?.package?.name && affected.package.name !== name) continue;
    for (const range of affected?.ranges || []) {
      for (const event of range?.events || []) {
        if (event?.fixed) return event.fixed;
      }
    }
  }
  return null;
}
