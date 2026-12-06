/**
 * Local scan registry: fingerprint history and past verdicts.
 *
 * Backed by `node:sqlite` when the running Node has it (22.5+ behind a flag,
 * unflagged from 23.4), and by a JSON file otherwise. The interface is the
 * same either way, and `backend()` reports which one is in use so the report
 * never implies a durability guarantee it does not have.
 *
 * Stored under ~/.mcp-trust-scanner/ by default. Override with
 * MCP_TRUST_SCANNER_HOME.
 */

import { mkdirSync, readFileSync, writeFileSync, existsSync, renameSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { diffTools } from './fingerprint.js';

/** @typedef {'sqlite' | 'json'} Backend */

/**
 * @typedef {object} ScanRecord
 * @property {string} key             Stable identity of the server (see identityKey).
 * @property {string} scannedAt
 * @property {number} score
 * @property {string} verdict
 * @property {string} fingerprint
 * @property {string} [version]
 * @property {string} [targetRaw]
 * @property {import('./types.js').McpTool[]} tools
 * @property {number} criticalCount
 * @property {number} highCount
 * @property {boolean} approved
 */

function homeDir() {
  if (process.env.MCP_TRUST_SCANNER_HOME) return process.env.MCP_TRUST_SCANNER_HOME;
  const home = process.env.USERPROFILE || process.env.HOME || process.cwd();
  return join(home, '.mcp-trust-scanner');
}

/**
 * A stable identity for a server across scans.
 *
 * Deliberately NOT the version: the whole point is to compare across
 * versions. Deliberately NOT the local path either, since the same package
 * scanned from a different temp directory is still the same package.
 *
 * @param {import('./types.js').ResolvedTarget} target
 */
export function identityKey(target) {
  if (target.name) return `${target.kind === 'pypi' ? 'pypi' : target.kind === 'npm' ? 'npm' : 'pkg'}:${target.name}`;
  if (target.kind === 'live' && target.raw) return `live:${target.raw}`;
  if (target.repoUrl) return `repo:${target.repoUrl.toLowerCase()}`;
  return `path:${(target.localPath || target.raw).toLowerCase()}`;
}

class Registry {
  /** @param {string} [dir] */
  constructor(dir) {
    this.dir = dir || homeDir();
    /** @type {Backend} */
    this.backendName = 'json';
    /** @type {any} */
    this.db = null;
    this.jsonPath = join(this.dir, 'registry.json');
    this.sqlitePath = join(this.dir, 'registry.db');
    /** @type {{records: ScanRecord[]}} */
    this.jsonData = { records: [] };
    this.ready = false;
  }

  /** @returns {Promise<void>} */
  async init() {
    if (this.ready) return;
    mkdirSync(this.dir, { recursive: true });

    try {
      const sqlite = await import('node:sqlite');
      const DatabaseSync = /** @type {any} */ (sqlite).DatabaseSync;
      if (!DatabaseSync) throw new Error('DatabaseSync unavailable');
      this.db = new DatabaseSync(this.sqlitePath);
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS scans (
          id            INTEGER PRIMARY KEY AUTOINCREMENT,
          key           TEXT    NOT NULL,
          scanned_at    TEXT    NOT NULL,
          score         INTEGER NOT NULL,
          verdict       TEXT    NOT NULL,
          fingerprint   TEXT    NOT NULL,
          version       TEXT,
          target_raw    TEXT,
          tools_json    TEXT    NOT NULL,
          critical_count INTEGER NOT NULL DEFAULT 0,
          high_count    INTEGER NOT NULL DEFAULT 0,
          approved      INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_scans_key ON scans(key, scanned_at DESC);
      `);
      this.backendName = 'sqlite';
    } catch {
      // node:sqlite not available (older Node, or built without it).
      this.backendName = 'json';
      if (existsSync(this.jsonPath)) {
        try {
          // BOM-tolerant: the registry file is plain JSON this tool wrote, but
          // a user may well have opened and re-saved it, and an editor that
          // adds a BOM would otherwise silently wipe every stored baseline.
          const raw = readFileSync(this.jsonPath, 'utf8');
          this.jsonData = JSON.parse(raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw);
          if (!Array.isArray(this.jsonData.records)) this.jsonData = { records: [] };
        } catch {
          this.jsonData = { records: [] };
        }
      }
    }

    this.ready = true;
  }

  /** @returns {Backend} */
  backend() {
    return this.backendName;
  }

  storagePath() {
    return this.backendName === 'sqlite' ? this.sqlitePath : this.jsonPath;
  }

  _flushJson() {
    const tmp = this.jsonPath + '.tmp';
    mkdirSync(dirname(this.jsonPath), { recursive: true });
    writeFileSync(tmp, JSON.stringify(this.jsonData, null, 2), 'utf8');
    renameSync(tmp, this.jsonPath);
  }

  /**
   * Most recent record for a key, or null.
   * @param {string} key
   * @returns {ScanRecord | null}
   */
  latest(key) {
    if (this.backendName === 'sqlite') {
      const row = this.db
        .prepare('SELECT * FROM scans WHERE key = ? ORDER BY scanned_at DESC, id DESC LIMIT 1')
        .get(key);
      return row ? rowToRecord(row) : null;
    }
    const matches = this.jsonData.records.filter((r) => r.key === key);
    return matches.length ? matches[matches.length - 1] : null;
  }

  /**
   * The most recent record that was explicitly approved, if any.
   * Drift is measured against what you approved, not against the last thing
   * that happened to be scanned.
   * @param {string} key
   * @returns {ScanRecord | null}
   */
  latestApproved(key) {
    if (this.backendName === 'sqlite') {
      const row = this.db
        .prepare('SELECT * FROM scans WHERE key = ? AND approved = 1 ORDER BY scanned_at DESC, id DESC LIMIT 1')
        .get(key);
      return row ? rowToRecord(row) : null;
    }
    const matches = this.jsonData.records.filter((r) => r.key === key && r.approved);
    return matches.length ? matches[matches.length - 1] : null;
  }

  /**
   * @param {string} key
   * @param {number} [limit]
   * @returns {ScanRecord[]}
   */
  history(key, limit = 20) {
    if (this.backendName === 'sqlite') {
      const rows = this.db
        .prepare('SELECT * FROM scans WHERE key = ? ORDER BY scanned_at DESC, id DESC LIMIT ?')
        .all(key, limit);
      return rows.map(rowToRecord);
    }
    return this.jsonData.records
      .filter((r) => r.key === key)
      .slice(-limit)
      .reverse();
  }

  /** @returns {ScanRecord[]} Latest record per key. */
  all() {
    if (this.backendName === 'sqlite') {
      const rows = this.db
        .prepare(
          `SELECT s.* FROM scans s
           JOIN (SELECT key, MAX(id) AS max_id FROM scans GROUP BY key) m
             ON s.id = m.max_id
           ORDER BY s.scanned_at DESC`,
        )
        .all();
      return rows.map(rowToRecord);
    }
    /** @type {Map<string, ScanRecord>} */
    const byKey = new Map();
    for (const r of this.jsonData.records) byKey.set(r.key, r);
    return [...byKey.values()];
  }

  /**
   * @param {ScanRecord} record
   */
  record(record) {
    if (this.backendName === 'sqlite') {
      this.db
        .prepare(
          `INSERT INTO scans
             (key, scanned_at, score, verdict, fingerprint, version, target_raw, tools_json, critical_count, high_count, approved)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          record.key,
          record.scannedAt,
          Math.round(record.score),
          record.verdict,
          record.fingerprint,
          record.version ?? null,
          record.targetRaw ?? null,
          JSON.stringify(record.tools ?? []),
          record.criticalCount | 0,
          record.highCount | 0,
          record.approved ? 1 : 0,
        );
      return;
    }
    this.jsonData.records.push(record);
    // Keep the JSON backend from growing without bound.
    if (this.jsonData.records.length > 2000) {
      this.jsonData.records = this.jsonData.records.slice(-1500);
    }
    this._flushJson();
  }

  /**
   * Mark the most recent scan of a key as approved.
   * @param {string} key
   * @returns {boolean} false if there was nothing to approve.
   */
  approve(key) {
    if (this.backendName === 'sqlite') {
      const row = this.db.prepare('SELECT id FROM scans WHERE key = ? ORDER BY id DESC LIMIT 1').get(key);
      if (!row) return false;
      this.db.prepare('UPDATE scans SET approved = 1 WHERE id = ?').run(row.id);
      return true;
    }
    for (let i = this.jsonData.records.length - 1; i >= 0; i--) {
      if (this.jsonData.records[i].key === key) {
        this.jsonData.records[i].approved = true;
        this._flushJson();
        return true;
      }
    }
    return false;
  }

  /**
   * Remove every record for a key (used by `trustscan forget`).
   * @param {string} key
   * @returns {number} rows removed
   */
  forget(key) {
    if (this.backendName === 'sqlite') {
      const before = this.db.prepare('SELECT COUNT(*) AS n FROM scans WHERE key = ?').get(key)?.n ?? 0;
      this.db.prepare('DELETE FROM scans WHERE key = ?').run(key);
      return Number(before);
    }
    const before = this.jsonData.records.length;
    this.jsonData.records = this.jsonData.records.filter((r) => r.key !== key);
    this._flushJson();
    return before - this.jsonData.records.length;
  }

  close() {
    if (this.backendName === 'sqlite' && this.db) {
      try {
        this.db.close();
      } catch {
        /* ignore */
      }
    }
  }
}

/**
 * @param {any} row
 * @returns {ScanRecord}
 */
function rowToRecord(row) {
  /** @type {import('./types.js').McpTool[]} */
  let tools = [];
  try {
    tools = JSON.parse(row.tools_json || '[]');
  } catch {
    tools = [];
  }
  return {
    key: row.key,
    scannedAt: row.scanned_at,
    score: Number(row.score),
    verdict: row.verdict,
    fingerprint: row.fingerprint,
    version: row.version ?? undefined,
    targetRaw: row.target_raw ?? undefined,
    tools,
    criticalCount: Number(row.critical_count ?? 0),
    highCount: Number(row.high_count ?? 0),
    approved: Boolean(row.approved),
  };
}

/**
 * Compare a fresh scan against the stored baseline.
 *
 * @param {Registry} registry
 * @param {import('./types.js').ResolvedTarget} target
 * @param {import('./types.js').McpTool[]} tools
 * @param {string} fingerprint
 * @returns {import('./types.js').DriftReport}
 */
export function checkDrift(registry, target, tools, fingerprint) {
  const key = identityKey(target);

  // Only a scan that actually saw tools can serve as a baseline. A scan run
  // without --probe records an empty tool surface; comparing against that
  // would report every real tool as "newly added", which is noise that
  // teaches people to ignore drift alerts.
  const history = registry.history(key, 100).filter((r) => (r.tools?.length ?? 0) > 0);
  const baseline = history.find((r) => r.approved) || history[0];

  if (!baseline) {
    return { changed: false, firstSeen: true, added: [], removed: [], modified: [] };
  }

  if (baseline.fingerprint === fingerprint) {
    return {
      changed: false,
      firstSeen: false,
      previousFingerprint: baseline.fingerprint,
      previousScannedAt: baseline.scannedAt,
      added: [],
      removed: [],
      modified: [],
    };
  }

  const diff = diffTools(baseline.tools || [], tools);
  return {
    changed: true,
    firstSeen: false,
    previousFingerprint: baseline.fingerprint,
    previousScannedAt: baseline.scannedAt,
    ...diff,
  };
}

/**
 * @param {string} [dir]
 * @returns {Promise<Registry>}
 */
export async function openRegistry(dir) {
  const r = new Registry(dir);
  await r.init();
  return r;
}

export { Registry };
