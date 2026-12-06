/**
 * Minimal gzip+tar extractor.
 *
 * Exists so the scanner can open an npm or GitHub tarball with no third-party
 * package and without running `npm pack` (which would require the npm CLI and,
 * worse, would run install hooks).
 *
 * Security properties, which are the whole reason this is hand-written:
 *   - every entry path is normalised and verified to stay inside the
 *     destination directory, so `../../../.ssh/authorized_keys` is refused
 *   - absolute paths and Windows drive letters are refused
 *   - symlinks and hardlinks are RECORDED but never created
 *   - device, fifo and other special entries are skipped
 *   - per-entry and total size limits are enforced, so a 10 GB bomb from a
 *     40 KB archive cannot fill the disk
 */

import { gunzipSync, inflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, dirname, normalize, isAbsolute, sep } from 'node:path';

const BLOCK = 512;

/** 100 MB total, 25 MB per file. Generous for a server, tiny for a bomb. */
const MAX_TOTAL_BYTES = 100 * 1024 * 1024;
const MAX_ENTRY_BYTES = 25 * 1024 * 1024;
const MAX_ENTRIES = 20_000;

/**
 * @typedef {object} ExtractResult
 * @property {number} files
 * @property {number} bytes
 * @property {string[]} refusedPaths   Entries rejected for escaping the root.
 * @property {string[]} links          Symlink/hardlink entries that were not created.
 * @property {boolean} truncated
 */

/**
 * @param {Buffer} buf
 */
function isGzip(buf) {
  return buf.length > 2 && buf[0] === 0x1f && buf[1] === 0x8b;
}

/**
 * Read a NUL-terminated ASCII field.
 * @param {Buffer} buf
 * @param {number} offset
 * @param {number} length
 */
function readString(buf, offset, length) {
  const slice = buf.subarray(offset, offset + length);
  const end = slice.indexOf(0);
  return slice.subarray(0, end === -1 ? slice.length : end).toString('utf8');
}

/**
 * Read an octal numeric field. Handles the GNU base-256 extension used for
 * large sizes.
 * @param {Buffer} buf
 * @param {number} offset
 * @param {number} length
 */
function readOctal(buf, offset, length) {
  const field = buf.subarray(offset, offset + length);
  if (field.length && field[0] & 0x80) {
    // Base-256 encoding: first byte has the high bit set.
    let value = field[0] & 0x7f;
    for (let i = 1; i < field.length; i++) value = value * 256 + field[i];
    return value;
  }
  const s = readString(buf, offset, length).trim();
  if (!s) return 0;
  const n = parseInt(s, 8);
  return Number.isFinite(n) ? n : 0;
}

/**
 * Is this path safe to write under `dest`?
 * @param {string} entryPath
 * @returns {boolean}
 */
function isSafePath(entryPath) {
  if (!entryPath) return false;
  if (isAbsolute(entryPath)) return false;
  if (/^[A-Za-z]:/.test(entryPath)) return false; // Windows drive
  if (entryPath.startsWith('\\\\')) return false; // UNC
  const normalized = normalize(entryPath);
  if (normalized.startsWith('..' + sep) || normalized === '..') return false;
  if (normalized.split(/[\\/]/).includes('..')) return false;
  return true;
}

/**
 * Strip the leading path component, the way `tar --strip-components=1` does.
 * GitHub tarballs wrap everything in `<repo>-<sha>/`.
 * @param {string} p
 * @param {number} count
 */
function stripComponents(p, count) {
  if (count <= 0) return p;
  const parts = p.split(/[\\/]/).filter(Boolean);
  return parts.slice(count).join('/');
}

/**
 * Extract a (optionally gzipped) tar archive.
 *
 * @param {Buffer} input
 * @param {string} dest
 * @param {{ strip?: number }} [opts]
 * @returns {ExtractResult}
 */
export function extractTar(input, dest, opts = {}) {
  /** @type {Buffer} */
  let buf;
  if (isGzip(input)) {
    buf = gunzipSync(input, { maxOutputLength: MAX_TOTAL_BYTES });
  } else if (input.length > 2 && input[0] === 0x78) {
    buf = inflateSync(input, { maxOutputLength: MAX_TOTAL_BYTES });
  } else {
    buf = input;
  }

  const strip = opts.strip ?? 0;

  /** @type {ExtractResult} */
  const result = { files: 0, bytes: 0, refusedPaths: [], links: [], truncated: false };

  mkdirSync(dest, { recursive: true });

  let offset = 0;
  /** @type {string | null} */
  let pendingLongName = null;

  while (offset + BLOCK <= buf.length) {
    const header = buf.subarray(offset, offset + BLOCK);

    // Two consecutive zero blocks end the archive.
    if (header.every((b) => b === 0)) break;

    let name = readString(header, 0, 100);
    const size = readOctal(header, 124, 12);
    const typeFlag = String.fromCharCode(header[156] || 0x30);
    const prefix = readString(header, 345, 155);
    const magic = readString(header, 257, 6);

    if (magic.startsWith('ustar') && prefix) name = `${prefix}/${name}`;
    if (pendingLongName) {
      name = pendingLongName;
      pendingLongName = null;
    }

    const dataStart = offset + BLOCK;
    const dataEnd = dataStart + size;
    const padded = Math.ceil(size / BLOCK) * BLOCK;
    offset = dataStart + padded;

    if (result.files >= MAX_ENTRIES) {
      result.truncated = true;
      break;
    }

    // GNU long name/link extensions.
    if (typeFlag === 'L') {
      pendingLongName = buf.subarray(dataStart, dataEnd).toString('utf8').replace(/\0+$/, '');
      continue;
    }
    if (typeFlag === 'K') continue; // long link target; we do not create links anyway

    // PAX headers: skip the metadata block itself.
    if (typeFlag === 'x' || typeFlag === 'g') continue;

    // Links are recorded, never created.
    if (typeFlag === '1' || typeFlag === '2') {
      result.links.push(name);
      continue;
    }

    // Skip character/block devices, fifos.
    if (typeFlag === '3' || typeFlag === '4' || typeFlag === '6') continue;

    const stripped = stripComponents(name, strip);
    if (!stripped) continue;

    if (!isSafePath(stripped)) {
      result.refusedPaths.push(name);
      continue;
    }

    const outPath = join(dest, stripped);

    // Directory entry.
    if (typeFlag === '5' || stripped.endsWith('/')) {
      mkdirSync(outPath, { recursive: true });
      continue;
    }

    // Regular file ('0' or '\0').
    if (typeFlag !== '0' && typeFlag !== '\0' && typeFlag !== '7') continue;

    if (size > MAX_ENTRY_BYTES) {
      result.refusedPaths.push(`${name} (${size} bytes, over per-file limit)`);
      continue;
    }
    if (result.bytes + size > MAX_TOTAL_BYTES) {
      result.truncated = true;
      break;
    }
    if (dataEnd > buf.length) {
      result.truncated = true;
      break;
    }

    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, buf.subarray(dataStart, dataEnd));
    result.files++;
    result.bytes += size;
  }

  return result;
}
