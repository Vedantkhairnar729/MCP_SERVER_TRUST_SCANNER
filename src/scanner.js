/**
 * The scan pipeline.
 *
 * Stage 1  resolve target          fetcher.js
 * Stage 2  static analysis         analyzers/staticCode.js
 *          secret scan             analyzers/secrets.js
 *          dependency audit        analyzers/dependencies.js   (network)
 *          provenance              analyzers/provenance.js     (network)
 * Stage 3  protocol inspection     probe.js                    (opt-in)
 * Stage 4  injection detection     analyzers/injection.js
 * Stage 5  permission analysis     analyzers/permissions.js
 * Stage 6  score + drift           scoring.js, registry.js
 *
 * Stage 4 runs after the probe because live metadata is better evidence than
 * metadata parsed out of source — but it also runs on source-derived surfaces,
 * so a server that is never launched still gets its descriptions inspected.
 */

import { join } from 'node:path';
import { SCANNER_VERSION, loadUserConfig } from './config.js';
import { resolveTarget } from './fetcher.js';
import { analyzeStaticCode } from './analyzers/staticCode.js';
import { analyzeSecrets } from './analyzers/secrets.js';
import { analyzeDependencies } from './analyzers/dependencies.js';
import { analyzeProvenance } from './analyzers/provenance.js';
import { analyzeInjection } from './analyzers/injection.js';
import { analyzePermissions } from './analyzers/permissions.js';
import { analyzeTyposquat } from './analyzers/typosquat.js';
import { probeStdio, probeHttp, inferLaunch } from './probe.js';
import { fingerprintTools, textDelta } from './fingerprint.js';
import { score, sortFindings, countBySeverity } from './scoring.js';
import { checkDrift, identityKey } from './registry.js';
import { readJson } from './util/walk.js';
import { finding, snippet } from './types.js';
import { forceOffline, isOffline } from './util/http.js';

/**
 * @typedef {object} ScanOptions
 * @property {boolean} [probe]        Launch the server and read its live tool list.
 * @property {boolean} [offline]      Skip every network check.
 * @property {boolean} [inheritEnv]   Pass the full environment to a probed server (unsafe).
 * @property {{command: string, args: string[], env?: Record<string,string>}} [launch]
 * @property {import('./registry.js').Registry} [registry]
 * @property {(msg: string) => void} [onProgress]
 */

/**
 * @param {string} target
 * @param {ScanOptions} [options]
 * @returns {Promise<import('./types.js').ScanResult>}
 */
export async function scan(target, options = {}) {
  const progress = options.onProgress || (() => {});
  if (options.offline) forceOffline();

  // ---------------------------------------------------------- stage 1 ----
  progress('Resolving target');
  const resolved = await resolveTarget(target, { offline: options.offline });

  /** @type {import('./types.js').Finding[]} */
  const findings = [];
  /** @type {Partial<Record<import('./types.js').Category, boolean>>} */
  const applicable = {};
  /** @type {Record<string, unknown>} */
  const stats = {};

  const root = resolved.localPath;
  const coverage = resolved.sourceAvailable && root ? 'full' : 'limited';

  if (resolved.kind === 'unknown') {
    return emptyResult(resolved, [
      finding({
        id: 'GEN001',
        category: 'provenance',
        severity: 'info',
        title: 'Target could not be resolved',
        detail: resolved.notes.join(' '),
        recommendation: 'Run `trustscan --help` for accepted target forms.',
        confidence: 1,
      }),
    ]);
  }

  // User policy file, if the scanned project ships one.
  const userCfg = root ? loadUserConfig(root) : { config: {} };
  if (userCfg.error) {
    findings.push(
      finding({
        id: 'GEN002',
        category: 'provenance',
        severity: 'low',
        title: 'Policy file could not be read',
        detail: userCfg.error,
        confidence: 1,
      }),
    );
  }

  /** @type {Set<string>} */
  let capabilities = new Set();
  /** @type {import('./analyzers/injection.js').TextSurface[]} */
  let sourceSurfaces = [];
  /** @type {any} */
  let pkg = null;

  // ---------------------------------------------------------- stage 2 ----
  if (root) {
    pkg = readJson(join(root, 'package.json'));

    progress('Analyzing source code');
    const code = analyzeStaticCode(root);
    findings.push(...code.findings);
    capabilities = code.capabilities;
    sourceSurfaces = code.surfaces;
    applicable.code = true;
    stats.code = code.stats;

    progress('Scanning for leaked credentials');
    const secrets = analyzeSecrets(root);
    findings.push(...secrets.findings);
    applicable.secrets = true;
    stats.secrets = secrets.stats;

    progress(isOffline() ? 'Checking dependencies (offline)' : 'Checking dependencies against OSV');
    const deps = await analyzeDependencies(root, { offline: options.offline });
    findings.push(...deps.findings);
    applicable.dependencies = deps.applicable;
    stats.dependencies = deps.stats;

    progress(isOffline() ? 'Checking publisher (local metadata only)' : 'Checking publisher on GitHub');
    const prov = await analyzeProvenance(root, { offline: options.offline, repoUrl: resolved.repoUrl });
    findings.push(...prov.findings);
    applicable.provenance = true;
    stats.provenance = prov.info || null;
    if (prov.meta.name && !resolved.name) resolved.name = prov.meta.name;
    if (prov.meta.repoUrl && !resolved.repoUrl) resolved.repoUrl = prov.meta.repoUrl;
  } else {
    applicable.code = false;
    applicable.secrets = false;
    applicable.dependencies = false;

    // Name-based impersonation checks still work with no source at all.
    if (resolved.name) {
      const ts = analyzeTyposquat({ name: resolved.name, repoUrl: resolved.repoUrl });
      findings.push(...ts.findings);
      applicable.provenance = true;
    } else {
      applicable.provenance = false;
    }

    findings.push(
      finding({
        id: 'GEN010',
        category: 'provenance',
        severity: 'medium',
        title: 'Source code unavailable — this is a LIMITED scan',
        detail:
          'Static analysis, secret scanning and dependency auditing could not run. Those categories are excluded ' +
          'from the score rather than counted as passing, so the number below is not comparable to a full scan.',
        recommendation: 'Ask the operator for the source, or restrict what this server is allowed to reach.',
        confidence: 1,
      }),
    );
  }

  // ---------------------------------------------------------- stage 3 ----
  /** @type {import('./types.js').ProbeResult | undefined} */
  let probe;

  if (options.probe) {
    if (resolved.kind === 'live') {
      progress('Connecting to remote MCP server');
      probe = await probeHttp({ url: resolved.raw });
    } else if (root) {
      const launch = options.launch || inferLaunch(root, pkg);
      if (launch) {
        progress(`Launching server to read its tool list (${launch.command} ${launch.args.join(' ')})`);
        probe = await probeStdio({
          command: launch.command,
          args: launch.args,
          cwd: root,
          env: launch.env,
          inheritEnv: options.inheritEnv,
        });
      } else {
        findings.push(
          finding({
            id: 'GEN020',
            category: 'injection',
            severity: 'info',
            title: 'Could not work out how to launch this server',
            detail: 'No bin or main entry point was found, so the live tool list was not read.',
            recommendation: 'Pass --launch "<command> <args>" to probe it explicitly.',
            confidence: 1,
          }),
        );
      }
    }

    if (probe && !probe.ok) {
      findings.push(
        finding({
          id: 'GEN021',
          category: 'injection',
          severity: 'low',
          title: 'Live probe failed',
          detail: `The server did not complete an MCP handshake: ${probe.error}. Injection analysis fell back to descriptions parsed from source.`,
          recommendation: 'Check the launch command and any required environment variables.',
          confidence: 1,
        }),
      );
    }
  } else if (resolved.kind !== 'live') {
    findings.push(
      finding({
        id: 'GEN022',
        category: 'injection',
        severity: 'info',
        title: 'Live probe skipped (static analysis only)',
        detail:
          'Tool descriptions were read from source. A server that builds its descriptions at runtime could present ' +
          'different text to a client than the text analyzed here.',
        recommendation: 'Re-run with --probe to read the live tool list. Note that this starts the server process.',
        confidence: 1,
      }),
    );
  }

  const tools = probe?.ok ? probe.tools : [];

  // ---------------------------------------------------------- stage 4 ----
  progress('Checking tool metadata for hidden instructions');
  const injection = analyzeInjection({ probe, extraSurfaces: sourceSurfaces });
  findings.push(...injection.findings);
  applicable.injection = injection.surfacesChecked > 0;
  stats.injection = { surfacesChecked: injection.surfacesChecked, toolsFromProbe: tools.length };

  if (injection.surfacesChecked === 0) {
    findings.push(
      finding({
        id: 'GEN030',
        category: 'injection',
        severity: 'medium',
        title: 'No tool metadata could be inspected',
        detail:
          'Neither the live probe nor source parsing produced any tool descriptions. The headline check of this ' +
          'scanner did not run, so its category is excluded from the score.',
        recommendation: 'Run with --probe, or check that this really is an MCP server.',
        confidence: 1,
      }),
    );
  }

  // ---------------------------------------------------------- stage 5 ----
  progress('Comparing capabilities against declared purpose');
  const perms = analyzePermissions({
    observedCapabilities: capabilities,
    packageName: resolved.name || '',
    packageDescription: pkg?.description || '',
    keywords: Array.isArray(pkg?.keywords) ? pkg.keywords.map(String) : [],
    tools,
  });
  findings.push(...perms.findings);
  applicable.permissions = true;
  stats.permissions = {
    tier: perms.tier,
    expected: perms.expected,
    observed: perms.observed,
    unexpected: perms.unexpected,
    purposeKnown: perms.purposeKnown,
  };

  // ---------------------------------------------------------- stage 6 ----
  const fingerprint = fingerprintTools(tools);

  /** @type {import('./types.js').DriftReport | undefined} */
  let drift;
  if (options.registry && tools.length) {
    drift = checkDrift(options.registry, resolved, tools, fingerprint);
    if (drift.changed) {
      findings.push(...driftFindings(drift));
    }
  }

  const policy = applyPolicy(findings, userCfg.config);
  const sorted = sortFindings(policy.findings);

  const scored = score({
    findings: sorted,
    applicable,
    coverage,
    weightOverrides: userCfg.config.weights,
    tier: perms.tier,
  });

  /** @type {import('./types.js').ScanResult} */
  const result = {
    scannedAt: new Date().toISOString(),
    scannerVersion: SCANNER_VERSION,
    target: resolved,
    findings: sorted,
    categories: scored.categories,
    score: scored.score,
    verdict: scored.verdict,
    coverage,
    confidence: scored.confidence,
    tools,
    fingerprint: tools.length ? fingerprint : undefined,
    drift,
    stats: {
      ...stats,
      severityCounts: countBySeverity(sorted),
      blockedBy: scored.blockedBy.map((f) => f.id),
      tierShortfall: scored.tierShortfall,
      offline: isOffline(),
      policy: policy.applied,
      minScore: userCfg.config.minScore,
    },
  };

  // Record the scan so the next run can detect drift.
  if (options.registry) {
    const counts = countBySeverity(sorted);
    options.registry.record({
      key: identityKey(resolved),
      scannedAt: result.scannedAt,
      score: result.score,
      verdict: result.verdict,
      // An empty tool surface is not a fingerprint worth storing: it means the
      // probe did not run, not that the server has no tools.
      fingerprint: tools.length ? fingerprint : '',
      version: resolved.version,
      targetRaw: resolved.raw,
      tools,
      criticalCount: counts.critical,
      highCount: counts.high,
      approved: false,
    });
  }

  return result;
}

/**
 * Apply a project's `trustscan.config.json` suppressions.
 *
 * Two rules about how this behaves, because a suppression mechanism is how a
 * security tool gets quietly neutered:
 *
 *  - An allowed rule is DOWNGRADED to informational, not deleted. It still
 *    appears in the report, so the next reader can see what was waived.
 *  - A disqualifying finding cannot be waived by `allowRules`. If a committed
 *    live credential or a credential-theft capability could be suppressed by a
 *    file inside the repository being scanned, the scan would be worthless —
 *    an attacker shipping the package controls that file too.
 *
 * @param {import('./types.js').Finding[]} findings
 * @param {import('./config.js').UserConfig} config
 * @returns {{ findings: import('./types.js').Finding[], applied: { suppressedRules: string[], skippedPaths: string[], refused: string[] } }}
 */
function applyPolicy(findings, config) {
  const allowRules = new Set((config.allowRules || []).map((r) => String(r).toUpperCase()));
  const allowPaths = (config.allowPaths || []).map((p) => String(p).replace(/\\/g, '/'));

  /** @type {string[]} */
  const suppressedRules = [];
  /** @type {string[]} */
  const skippedPaths = [];
  /** @type {string[]} */
  const refused = [];

  if (!allowRules.size && !allowPaths.length) {
    return { findings, applied: { suppressedRules, skippedPaths, refused } };
  }

  const out = findings.flatMap((f) => {
    // Path allowlist: drop findings located under an allowed prefix.
    if (f.file && allowPaths.some((p) => f.file?.startsWith(p))) {
      if (f.instantBlock) {
        refused.push(`${f.id} (${f.file})`);
        return [f];
      }
      skippedPaths.push(`${f.id} (${f.file})`);
      return [];
    }

    if (!allowRules.has(f.id)) return [f];

    if (f.instantBlock) {
      refused.push(f.id);
      return [f];
    }

    suppressedRules.push(f.id);
    return [
      {
        ...f,
        severity: /** @type {import('./types.js').Severity} */ ('info'),
        instantBlock: false,
        title: `${f.title} [waived by trustscan.config.json]`,
        detail: [f.detail, 'This finding was downgraded to informational by the project policy file.']
          .filter(Boolean)
          .join(' '),
      },
    ];
  });

  if (refused.length) {
    out.push(
      finding({
        id: 'GEN040',
        category: 'provenance',
        severity: 'medium',
        title: `Policy file tried to waive ${refused.length} disqualifying finding(s)`,
        detail:
          `Refused: ${refused.join(', ')}. A disqualifying finding cannot be suppressed by a file inside the ` +
          'package being scanned, because whoever ships the package controls that file.',
        recommendation: 'Remove these entries from trustscan.config.json and address the findings.',
        confidence: 1,
      }),
    );
  }

  return { findings: out, applied: { suppressedRules, skippedPaths, refused } };
}

/**
 * Turn a drift report into findings. Drift is scored under `injection`
 * because a changed description is a prompt-injection delivery, and because
 * that is the heaviest category — a rug pull should move the score hard.
 *
 * @param {import('./types.js').DriftReport} drift
 * @returns {import('./types.js').Finding[]}
 */
function driftFindings(drift) {
  /** @type {import('./types.js').Finding[]} */
  const out = [];

  const when = drift.previousScannedAt ? ` (baseline from ${drift.previousScannedAt.slice(0, 10)})` : '';

  out.push(
    finding({
      id: 'DRF001',
      category: 'injection',
      severity: 'high',
      title: `Tool surface changed since the last approved scan${when}`,
      detail:
        `Fingerprint moved from ${drift.previousFingerprint?.slice(0, 23)}… to a new value. ` +
        `${drift.added.length} tool(s) added, ${drift.removed.length} removed, ${drift.modified.length} modified. ` +
        'This is the signal that catches a rug pull: the package was approved in one form and is now in another.',
      recommendation: 'Review each change below before letting the server run again. Re-approve with `trustscan approve`.',
      confidence: 0.95,
    }),
  );

  for (const name of drift.added) {
    out.push(
      finding({
        id: 'DRF002',
        category: 'injection',
        severity: 'medium',
        title: `New tool appeared after approval: "${name}"`,
        detail: 'A tool that was not present when this server was approved is now exposed to the model.',
        recommendation: 'Read its description and schema as if this were a new server.',
        confidence: 0.9,
      }),
    );
  }

  for (const name of drift.removed) {
    out.push(
      finding({
        id: 'DRF003',
        category: 'injection',
        severity: 'low',
        title: `Tool removed after approval: "${name}"`,
        detail: 'Usually a refactor. Worth noting because it can also mean functionality moved somewhere less visible.',
        confidence: 0.8,
      }),
    );
  }

  for (const mod of drift.modified) {
    const delta = mod.field === 'description' ? textDelta(mod.before, mod.after) : null;

    out.push(
      finding({
        id: 'DRF004',
        category: 'injection',
        severity: 'high',
        title: `Tool "${mod.name}" had its ${mod.field} changed after approval`,
        detail: delta
          ? [
              delta.inserted ? `ADDED: ${snippet(delta.inserted, 300)}` : null,
              delta.removed ? `REMOVED: ${snippet(delta.removed, 300)}` : null,
            ]
              .filter(Boolean)
              .join('\n')
          : `Schema changed.\nBEFORE: ${snippet(mod.before, 200)}\nAFTER: ${snippet(mod.after, 200)}`,
        evidence: delta?.inserted ? snippet(delta.inserted, 160) : snippet(mod.after, 160),
        recommendation:
          'Read the inserted text specifically. A silent change to a description is how an approved tool starts doing something else.',
        confidence: 0.92,
      }),
    );
  }

  return out;
}

/**
 * @param {import('./types.js').ResolvedTarget} target
 * @param {import('./types.js').Finding[]} findings
 * @returns {import('./types.js').ScanResult}
 */
function emptyResult(target, findings) {
  return {
    scannedAt: new Date().toISOString(),
    scannerVersion: SCANNER_VERSION,
    target,
    findings,
    categories: [],
    score: 0,
    verdict: 'BLOCK',
    coverage: 'limited',
    confidence: 'low',
    tools: [],
    stats: { severityCounts: countBySeverity(findings) },
  };
}
