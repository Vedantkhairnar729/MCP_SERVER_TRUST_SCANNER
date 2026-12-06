/**
 * Shared types for the MCP Trust Scanner.
 *
 * This project is plain ESM JavaScript with JSDoc types so it runs on a bare
 * Node install with no build step and no third-party packages. A security
 * scanner that pulls in 200 transitive dependencies is its own supply-chain
 * risk, so the runtime dependency count here is deliberately zero.
 */

/**
 * Severity ordered from worst to least bad.
 * @typedef {'critical' | 'high' | 'medium' | 'low' | 'info'} Severity
 */

/** @type {Severity[]} */
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

/** Lower number = worse. Used for sorting. */
export const SEVERITY_RANK = /** @type {Record<Severity, number>} */ ({
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
});

/**
 * The six scoring categories. Each analyzer reports findings into exactly one.
 * @typedef {'injection' | 'code' | 'permissions' | 'secrets' | 'dependencies' | 'provenance'} Category
 */

/** @type {Category[]} */
export const CATEGORIES = [
  'injection',
  'code',
  'permissions',
  'secrets',
  'dependencies',
  'provenance',
];

/**
 * One problem found by one analyzer.
 *
 * @typedef {object} Finding
 * @property {string} id            Stable rule id, e.g. 'INJ001'.
 * @property {Category} category
 * @property {Severity} severity
 * @property {string} title         One line, no trailing period.
 * @property {string} [detail]      Longer explanation for the report.
 * @property {string} [file]        Path relative to the scan root.
 * @property {number} [line]        1-indexed.
 * @property {string} [evidence]    The offending snippet, truncated.
 * @property {string} [recommendation]
 * @property {number} confidence    0..1 — how sure the rule is. Drives penalty weight.
 * @property {boolean} [instantBlock] If true, verdict is BLOCK regardless of score.
 * @property {string} [family]      Rule family for display, e.g. 'Prompt injection'.
 * @property {string} [label]       What specifically matched, e.g. 'instruction override'.
 * @property {string[]} [indicators] Set when several patterns of one rule matched one surface.
 */

/**
 * A tool exposed by a live MCP server, or parsed out of source.
 *
 * @typedef {object} McpTool
 * @property {string} name
 * @property {string} [description]
 * @property {unknown} [inputSchema]
 */

/**
 * What the probe learned by actually talking to the server.
 *
 * @typedef {object} ProbeResult
 * @property {boolean} ok
 * @property {string} [error]
 * @property {string} [serverName]
 * @property {string} [serverVersion]
 * @property {string} [protocolVersion]
 * @property {McpTool[]} tools
 * @property {{uri?: string, name?: string, description?: string}[]} resources
 * @property {{name?: string, description?: string}[]} prompts
 */

/**
 * Where the thing being scanned came from.
 *
 * @typedef {'folder' | 'github' | 'npm' | 'pypi' | 'live' | 'unknown'} TargetKind
 *
 * @typedef {object} ResolvedTarget
 * @property {TargetKind} kind
 * @property {string} raw          Exactly what the user typed.
 * @property {string} [localPath]  Directory holding the source, if we have it.
 * @property {string} [name]       Package or repo name.
 * @property {string} [version]
 * @property {string} [repoUrl]
 * @property {{command: string, args: string[], env?: Record<string,string>}} [launch]
 * @property {boolean} sourceAvailable  false for remote/live-only targets.
 * @property {string[]} notes
 */

/**
 * @typedef {object} CategoryScore
 * @property {Category} category
 * @property {number} max
 * @property {number} earned
 * @property {number} penalty
 * @property {boolean} applicable   false when we could not run the checks at all.
 */

/**
 * @typedef {'TRUSTED' | 'CAUTION' | 'BLOCK'} Verdict
 */

/**
 * @typedef {object} ScanResult
 * @property {string} scannedAt            ISO timestamp.
 * @property {string} scannerVersion
 * @property {ResolvedTarget} target
 * @property {Finding[]} findings
 * @property {CategoryScore[]} categories
 * @property {number} score                0..100, rounded.
 * @property {Verdict} verdict
 * @property {'full' | 'limited'} coverage  'limited' when source was unavailable.
 * @property {string} [confidence]          'high' | 'medium' | 'low'
 * @property {McpTool[]} tools
 * @property {string} [fingerprint]         sha256 over the tool surface.
 * @property {DriftReport} [drift]
 * @property {Record<string, unknown>} [stats]
 */

/**
 * @typedef {object} DriftReport
 * @property {boolean} changed
 * @property {boolean} firstSeen
 * @property {string} [previousFingerprint]
 * @property {string} [previousScannedAt]
 * @property {string[]} added        Tool names.
 * @property {string[]} removed
 * @property {{name: string, field: string, before: string, after: string}[]} modified
 */

/**
 * Build a finding with defaults filled in.
 * @param {Partial<Finding> & Pick<Finding,'id'|'category'|'severity'|'title'>} f
 * @returns {Finding}
 */
export function finding(f) {
  return {
    confidence: 0.9,
    ...f,
  };
}

/**
 * Truncate a snippet so reports stay readable and never dump a whole file.
 * @param {string} s
 * @param {number} [max]
 */
export function snippet(s, max = 160) {
  const flat = String(s).replace(/\s+/g, ' ').trim();
  return flat.length > max ? flat.slice(0, max - 1) + '…' : flat;
}
