/**
 * Safe directory walking and file reading.
 *
 * Rules that matter for a scanner pointed at hostile input:
 *   - never follow symlinks out of the scan root
 *   - never read a file bigger than MAX_FILE_BYTES
 *   - stop after MAX_FILES so a repo with a million generated files is cheap
 *   - all reported paths are relative to the root, never absolute
 */

import { readdirSync, readFileSync, statSync, lstatSync } from 'node:fs';
import { join, relative, extname, resolve, sep } from 'node:path';
import { IGNORED_DIRS, MAX_FILE_BYTES, MAX_FILES, SOURCE_EXTENSIONS } from '../config.js';

/**
 * @typedef {object} SourceFile
 * @property {string} relPath   Relative to root, always with forward slashes.
 * @property {string} absPath
 * @property {number} size
 * @property {string} ext
 */

/**
 * @param {string} p
 */
function toPosix(p) {
  return p.split(sep).join('/');
}

/**
 * Walk a directory tree and return the source files worth analyzing.
 *
 * @param {string} root
 * @param {{ allExtensions?: boolean, maxFiles?: number }} [opts]
 * @returns {{ files: SourceFile[], truncated: boolean, skippedLarge: string[] }}
 */
export function walkSource(root, opts = {}) {
  const absRoot = resolve(root);
  const limit = opts.maxFiles ?? MAX_FILES;
  /** @type {SourceFile[]} */
  const files = [];
  /** @type {string[]} */
  const skippedLarge = [];
  let truncated = false;

  /** @type {string[]} */
  const queue = [absRoot];

  while (queue.length) {
    if (files.length >= limit) {
      truncated = true;
      break;
    }
    const dir = /** @type {string} */ (queue.shift());

    /** @type {import('node:fs').Dirent[]} */
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      const abs = join(dir, entry.name);

      // Refuse to leave the scan root, however we got pointed outside it.
      const rel = relative(absRoot, abs);
      if (rel.startsWith('..') || resolve(abs).indexOf(absRoot) !== 0) continue;

      if (entry.isSymbolicLink()) {
        // A symlink inside a downloaded package is a red flag, not something
        // to follow. The static analyzer reports it separately.
        continue;
      }

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        queue.push(abs);
        continue;
      }

      if (!entry.isFile()) continue;

      const ext = extname(entry.name).toLowerCase();
      const named = entry.name.toLowerCase();
      const interesting =
        opts.allExtensions ||
        SOURCE_EXTENSIONS.has(ext) ||
        named === 'dockerfile' ||
        named.startsWith('.env') ||
        named === 'makefile';

      if (!interesting) continue;

      let size = 0;
      try {
        size = statSync(abs).size;
      } catch {
        continue;
      }

      if (size > MAX_FILE_BYTES) {
        skippedLarge.push(toPosix(rel));
        continue;
      }

      files.push({ relPath: toPosix(rel), absPath: abs, size, ext });

      if (files.length >= limit) {
        truncated = true;
        break;
      }
    }
  }

  files.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return { files, truncated, skippedLarge };
}

/**
 * Read a text file, returning null rather than throwing.
 * @param {string} absPath
 * @returns {string | null}
 */
export function readText(absPath) {
  try {
    const st = statSync(absPath);
    if (st.size > MAX_FILE_BYTES) return null;
    const buf = readFileSync(absPath);
    // Crude binary check: a NUL byte in the first 8 KiB.
    const head = buf.subarray(0, 8192);
    if (head.includes(0)) return null;

    const text = buf.toString('utf8');

    // Strip a leading byte-order mark. This matters more than it sounds: on
    // Windows, plenty of editors and PowerShell's own `Set-Content -Encoding
    // utf8` write a BOM, and `JSON.parse` throws on one. Without this, a
    // perfectly valid package.json read as unparseable, the scanner concluded
    // there was no manifest, and reported five false findings about a missing
    // license, description and repository. npm tolerates a BOM; so must this.
    return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  } catch {
    return null;
  }
}

/**
 * Read and JSON.parse, returning null on any failure.
 * @param {string} absPath
 */
export function readJson(absPath) {
  const text = readText(absPath);
  if (text === null) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/**
 * Find symlinks directly (walkSource skips them, but we want to report them).
 * @param {string} root
 * @returns {string[]} relative paths
 */
export function findSymlinks(root) {
  const absRoot = resolve(root);
  /** @type {string[]} */
  const found = [];
  /** @type {string[]} */
  const queue = [absRoot];
  let seen = 0;

  while (queue.length && seen < MAX_FILES) {
    const dir = /** @type {string} */ (queue.shift());
    /** @type {import('node:fs').Dirent[]} */
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      seen++;
      const abs = join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        found.push(toPosix(relative(absRoot, abs)));
      } else if (entry.isDirectory() && !IGNORED_DIRS.has(entry.name)) {
        queue.push(abs);
      }
    }
  }
  return found;
}

/**
 * Convert a character offset in `text` to a 1-indexed line number.
 * @param {string} text
 * @param {number} index
 */
export function lineAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * Does a path exist and is it a directory?
 * @param {string} p
 */
export function isDir(p) {
  try {
    return lstatSync(p).isDirectory();
  } catch {
    return false;
  }
}
