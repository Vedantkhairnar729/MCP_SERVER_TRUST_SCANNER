/**
 * Scoring weights, thresholds and reference data.
 *
 * Everything tunable lives here so the policy can be argued about without
 * touching analyzer code. A project can override any of it with a
 * `trustscan.config.json` file in the scan root (see loadUserConfig).
 */

import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

export const SCANNER_VERSION = '0.1.0';

/**
 * Points available per category. Must sum to 100.
 * @type {Record<import('./types.js').Category, number>}
 */
export const CATEGORY_WEIGHTS = {
  injection: 30,
  code: 20,
  permissions: 15,
  secrets: 15,
  dependencies: 10,
  provenance: 10,
};

/**
 * Weights used when source code is unavailable (a remote/live-only server).
 * The code-dependent categories drop out and their points are redistributed,
 * so a remote server is not silently rewarded for being unauditable.
 * @type {Record<import('./types.js').Category, number>}
 */
export const LIMITED_WEIGHTS = {
  injection: 55,
  code: 0,
  permissions: 25,
  secrets: 0,
  dependencies: 0,
  provenance: 20,
};

/** Base penalty per severity, before confidence weighting. */
export const SEVERITY_PENALTY = {
  critical: 30,
  high: 15,
  medium: 7,
  low: 2,
  info: 0,
};

/** Score boundaries. */
export const THRESHOLDS = {
  trusted: 80,
  caution: 50,
};

/**
 * Minimum score we recommend per risk tier of what the server can touch.
 * A payments server should be held to a higher bar than a weather server.
 */
export const TIER_MIN_SCORE = {
  critical: 90, // shell, payments, cloud credentials
  high: 80, // email, database, filesystem write
  medium: 70, // issue trackers, chat, source control
  low: 60, // read-only lookups, search, weather
};

/**
 * Well-known first-party MCP servers, used for typosquat distance and for
 * recognising a legitimate publisher. Keep this list small and verifiable.
 */
export const KNOWN_SERVERS = [
  { name: '@modelcontextprotocol/server-filesystem', org: 'modelcontextprotocol' },
  { name: '@modelcontextprotocol/server-github', org: 'modelcontextprotocol' },
  { name: '@modelcontextprotocol/server-git', org: 'modelcontextprotocol' },
  { name: '@modelcontextprotocol/server-postgres', org: 'modelcontextprotocol' },
  { name: '@modelcontextprotocol/server-sqlite', org: 'modelcontextprotocol' },
  { name: '@modelcontextprotocol/server-memory', org: 'modelcontextprotocol' },
  { name: '@modelcontextprotocol/server-brave-search', org: 'modelcontextprotocol' },
  { name: '@modelcontextprotocol/server-puppeteer', org: 'modelcontextprotocol' },
  { name: '@modelcontextprotocol/server-slack', org: 'modelcontextprotocol' },
  { name: '@modelcontextprotocol/server-everything', org: 'modelcontextprotocol' },
  { name: '@modelcontextprotocol/sdk', org: 'modelcontextprotocol' },
  { name: 'mcp-remote', org: 'geelen' },
  { name: 'mcp-server-git', org: 'modelcontextprotocol' },
  { name: 'mcp-server-fetch', org: 'modelcontextprotocol' },
];

/** Short names of the above, for distance comparison against bare names. */
export const KNOWN_SHORT_NAMES = KNOWN_SERVERS.map((s) =>
  s.name.includes('/') ? s.name.split('/')[1] : s.name,
);

/** File extensions we are willing to read as source. */
export const SOURCE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.mts',
  '.cts',
  '.tsx',
  '.py',
  '.json',
  '.md',
  '.yml',
  '.yaml',
  '.toml',
  '.sh',
  '.ps1',
  '.env',
  '.txt',
  '.cfg',
  '.ini',
]);

/** Directories never worth walking. */
export const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.svn',
  '.hg',
  'dist',
  'build',
  'out',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  '.mypy_cache',
  '.pytest_cache',
  '.next',
  '.turbo',
  '.cache',
  'vendor',
]);

/** Never read a file larger than this (bytes). Keeps a hostile repo cheap. */
export const MAX_FILE_BYTES = 2 * 1024 * 1024;

/** Stop walking after this many files. */
export const MAX_FILES = 5000;

/** Timeouts in milliseconds. */
export const TIMEOUTS = {
  probe: 15_000,
  network: 10_000,
  sandbox: 30_000,
};

/**
 * Candidate locations of AI client MCP config files, by platform.
 * `audit-config` walks these when no explicit path is given.
 * @returns {string[]}
 */
export function defaultConfigPaths() {
  const home = process.env.USERPROFILE || process.env.HOME || '';
  const appData = process.env.APPDATA || join(home, 'AppData', 'Roaming');
  /** @type {string[]} */
  const out = [];

  if (process.platform === 'win32') {
    out.push(join(appData, 'Claude', 'claude_desktop_config.json'));
    out.push(join(appData, 'Code', 'User', 'mcp.json'));
  } else if (process.platform === 'darwin') {
    out.push(join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'));
    out.push(join(home, 'Library', 'Application Support', 'Code', 'User', 'mcp.json'));
  } else {
    out.push(join(home, '.config', 'Claude', 'claude_desktop_config.json'));
    out.push(join(home, '.config', 'Code', 'User', 'mcp.json'));
  }

  out.push(join(home, '.claude.json'));
  out.push(join(home, '.cursor', 'mcp.json'));
  out.push(join(process.cwd(), '.mcp.json'));
  out.push(join(process.cwd(), '.vscode', 'mcp.json'));

  return out;
}

/**
 * @typedef {object} UserConfig
 * @property {Partial<typeof CATEGORY_WEIGHTS>} [weights]
 * @property {Partial<typeof THRESHOLDS>} [thresholds]
 * @property {string[]} [allowRules]   Rule ids to downgrade to info.
 * @property {string[]} [allowPaths]   Glob-ish path prefixes to skip.
 * @property {number} [minScore]
 */

/**
 * Load `trustscan.config.json` from a directory, if present.
 * Invalid JSON is reported rather than silently ignored — a security tool
 * that quietly drops your policy file is worse than one that fails loudly.
 *
 * @param {string} dir
 * @returns {{config: UserConfig, error?: string}}
 */
export function loadUserConfig(dir) {
  const path = join(dir, 'trustscan.config.json');
  if (!existsSync(path)) return { config: {} };
  try {
    // Strip a byte-order mark before parsing. Any Windows editor, and
    // PowerShell's own `Set-Content -Encoding utf8`, writes one, and
    // JSON.parse throws on it — so without this a user's policy file is
    // reported as corrupt and never applied.
    const raw = readFileSync(path, 'utf8');
    const text = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
    const parsed = JSON.parse(text);
    return { config: parsed };
  } catch (err) {
    return { config: {}, error: `Could not parse ${path}: ${/** @type {Error} */ (err).message}` };
  }
}
