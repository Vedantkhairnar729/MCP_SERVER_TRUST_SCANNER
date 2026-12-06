/**
 * Library entry point.
 *
 * Everything the CLI does is available programmatically, so the scanner can be
 * embedded in a CI job, a pre-commit hook, or another tool without shelling
 * out and parsing terminal output.
 *
 * @example
 *   import { scan, openRegistry, toMarkdown } from 'mcp-trust-scanner';
 *
 *   const registry = await openRegistry();
 *   const result = await scan('./my-server', { registry });
 *   if (result.verdict === 'BLOCK') {
 *     console.error(toMarkdown(result));
 *     process.exit(1);
 *   }
 */

export { scan } from './scanner.js';
export { SCANNER_VERSION, THRESHOLDS, CATEGORY_WEIGHTS, TIER_MIN_SCORE, defaultConfigPaths } from './config.js';

// Target resolution
export { resolveTarget, classifyTarget, cleanupTempDirs } from './fetcher.js';

// Analyzers, usable on their own
export { analyzeInjection, scanSurface, surfacesFromProbe, entropy, INJECTION_RULES } from './analyzers/injection.js';
export { analyzeStaticCode, extractToolMetadata, STATIC_RULES } from './analyzers/staticCode.js';
export { analyzeSecrets, mask, SECRET_RULES } from './analyzers/secrets.js';
export { analyzeDependencies, collectDependencies } from './analyzers/dependencies.js';
export { analyzeProvenance, analyzeLocalProvenance, analyzeGitHubProvenance, parseGitHubRepo } from './analyzers/provenance.js';
export { analyzePermissions, declaredPurpose, capabilitiesFromTools, CAPABILITY_INFO } from './analyzers/permissions.js';
export { analyzeTyposquat, levenshtein, normalizeName } from './analyzers/typosquat.js';

// Protocol
export { probeStdio, probeHttp, inferLaunch } from './probe.js';

// Fingerprinting and drift
export { fingerprintTools, fingerprintTool, diffTools, textDelta, canonicalJson } from './fingerprint.js';

// Scoring
export { score, sortFindings, countBySeverity, explainVerdict } from './scoring.js';

// Storage
export { openRegistry, identityKey, checkDrift, Registry } from './registry.js';

// Client config auditing
export { discoverServers, parseConfig, deriveScanTarget } from './configAudit.js';

// Reporting
export { renderConsole, renderOneLine } from './report/console.js';
export { toJson, toSarif, toMarkdown } from './report/json.js';
export { toHtml, toHtmlSummary } from './report/html.js';

// Dashboard
export { createDashboardServer, startDashboard } from './dashboardServer.js';

// Types
export { finding, snippet, SEVERITIES, CATEGORIES, SEVERITY_RANK } from './types.js';
