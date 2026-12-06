/**
 * Target resolution: turn whatever the user typed into something scannable.
 *
 * Accepted forms:
 *   ./path, D:\path, /path          local folder
 *   npm:<pkg>  or  <pkg>@<version>  npm registry tarball
 *   pypi:<pkg>                      PyPI sdist
 *   github:owner/repo[#ref]         GitHub source tarball
 *   https://github.com/owner/repo   same
 *   https://host/mcp                live remote server (no source)
 *   @scope/name                     npm scoped package
 *
 * Safety rules for anything downloaded:
 *   - extracted into a fresh, empty directory under the OS temp dir
 *   - never into the project or working directory
 *   - no install step, so no lifecycle hooks run (this is why the tarball is
 *     fetched directly instead of calling `npm pack` or `pip download`)
 *   - path traversal in the archive is refused by src/util/tar.js
 */

import { mkdtempSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, basename } from 'node:path';
import { isDir, readJson } from './util/walk.js';
import { httpGet, isOffline } from './util/http.js';
import { extractTar } from './util/tar.js';

/** Directories created by this process, for cleanup. */
/** @type {string[]} */
const tempDirs = [];

export function cleanupTempDirs() {
  for (const dir of tempDirs.splice(0)) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
  }
}

/**
 * @returns {string} a fresh empty directory, isolated from the project
 */
function freshTempDir() {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-trust-'));
  tempDirs.push(dir);
  return dir;
}

/**
 * Classify a raw target string without touching the network or disk.
 *
 * @param {string} raw
 * @returns {{ kind: import('./types.js').TargetKind, name?: string, version?: string, ref?: string, url?: string, owner?: string, repo?: string }}
 */
export function classifyTarget(raw) {
  const t = String(raw).trim();

  // Explicit prefixes first.
  if (/^npm:/i.test(t)) {
    const spec = t.slice(4);
    const { name, version } = splitNpmSpec(spec);
    return { kind: 'npm', name, version };
  }
  if (/^(pypi|pip):/i.test(t)) {
    const spec = t.replace(/^(pypi|pip):/i, '');
    const m = spec.match(/^([A-Za-z0-9_.-]+)(?:[=@]{1,2}(.+))?$/);
    return { kind: 'pypi', name: m?.[1] || spec, version: m?.[2] };
  }
  if (/^github:/i.test(t)) {
    const spec = t.slice(7);
    const [path, ref] = spec.split('#');
    const [owner, repo] = path.split('/');
    return { kind: 'github', owner, repo, ref, name: repo };
  }

  // URLs.
  if (/^https?:\/\//i.test(t)) {
    const gh = t.match(/^https?:\/\/(?:www\.)?github\.com\/([^/]+)\/([^/#?]+?)(?:\.git)?(?:\/tree\/([^/#?]+))?(?:[/#?].*)?$/i);
    if (gh) return { kind: 'github', owner: gh[1], repo: gh[2], ref: gh[3], name: gh[2] };
    return { kind: 'live', url: t };
  }

  // Local path: anything that exists, or looks like a path.
  if (isDir(t) || /^[.~]|^[A-Za-z]:[\\/]|^\//.test(t) || t.includes('\\') || t.includes('/') === false) {
    if (isDir(resolve(t))) return { kind: 'folder', name: basename(resolve(t)) };
  }

  // A bare name with a slash could be a scoped npm package or owner/repo.
  if (t.startsWith('@')) {
    const { name, version } = splitNpmSpec(t);
    return { kind: 'npm', name, version };
  }
  if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(t)) {
    const [owner, repo] = t.split('/');
    return { kind: 'github', owner, repo, name: repo };
  }
  if (/^[A-Za-z0-9_.-]+(@[^@]+)?$/.test(t)) {
    const { name, version } = splitNpmSpec(t);
    return { kind: 'npm', name, version };
  }

  return { kind: 'unknown' };
}

/**
 * Split `name@version`, handling scoped names where the first @ is the scope.
 * @param {string} spec
 */
function splitNpmSpec(spec) {
  if (spec.startsWith('@')) {
    const idx = spec.indexOf('@', 1);
    if (idx === -1) return { name: spec, version: undefined };
    return { name: spec.slice(0, idx), version: spec.slice(idx + 1) };
  }
  const idx = spec.indexOf('@');
  if (idx === -1) return { name: spec, version: undefined };
  return { name: spec.slice(0, idx), version: spec.slice(idx + 1) };
}

/**
 * Resolve a target to something the analyzers can read.
 *
 * @param {string} raw
 * @param {{ offline?: boolean }} [opts]
 * @returns {Promise<import('./types.js').ResolvedTarget>}
 */
export async function resolveTarget(raw, opts = {}) {
  const cls = classifyTarget(raw);
  /** @type {string[]} */
  const notes = [];

  // ----------------------------------------------------------- folder ----
  if (cls.kind === 'folder') {
    const localPath = resolve(raw);
    const pkg = readJson(join(localPath, 'package.json'));
    return {
      kind: 'folder',
      raw,
      localPath,
      name: pkg?.name || cls.name,
      version: pkg?.version,
      repoUrl: repoUrlOf(pkg),
      sourceAvailable: true,
      notes,
    };
  }

  // ------------------------------------------------------------- live ----
  if (cls.kind === 'live') {
    notes.push(
      'Remote server: no source code is available, so code, secrets and dependency checks cannot run. ' +
        'The score is computed from the checks that can run and is labelled LIMITED.',
    );
    return {
      kind: 'live',
      raw,
      name: safeHost(cls.url || raw),
      sourceAvailable: false,
      notes,
    };
  }

  if (opts.offline || isOffline()) {
    notes.push(`Cannot fetch "${raw}" while offline. Point the scanner at a local folder instead.`);
    return { kind: cls.kind, raw, name: cls.name, sourceAvailable: false, notes };
  }

  // -------------------------------------------------------------- npm ----
  if (cls.kind === 'npm' && cls.name) {
    const metaRes = await httpGet(`https://registry.npmjs.org/${encodeURIComponent(cls.name).replace('%40', '@')}`);
    if (!metaRes.ok || !metaRes.json) {
      notes.push(`npm registry lookup failed for "${cls.name}": ${metaRes.error || metaRes.status}`);
      return { kind: 'npm', raw, name: cls.name, sourceAvailable: false, notes };
    }

    const meta = /** @type {any} */ (metaRes.json);
    const version = cls.version || meta['dist-tags']?.latest;
    const versionMeta = meta.versions?.[version];

    if (!versionMeta) {
      notes.push(`Version "${version}" not found for ${cls.name}.`);
      return { kind: 'npm', raw, name: cls.name, version, sourceAvailable: false, notes };
    }

    const tarballUrl = versionMeta.dist?.tarball;
    if (!tarballUrl) {
      notes.push('Registry metadata has no tarball URL.');
      return { kind: 'npm', raw, name: cls.name, version, sourceAvailable: false, notes };
    }

    const tarRes = await httpGet(tarballUrl, { as: 'buffer', timeout: 30_000 });
    if (!tarRes.ok || !tarRes.buffer) {
      notes.push(`Tarball download failed: ${tarRes.error || tarRes.status}`);
      return { kind: 'npm', raw, name: cls.name, version, sourceAvailable: false, notes };
    }

    const dir = freshTempDir();
    const extracted = extractTar(tarRes.buffer, dir, { strip: 1 }); // npm wraps in package/
    notes.push(
      `Downloaded ${cls.name}@${version} (${formatBytes(tarRes.buffer.length)}) and extracted ${extracted.files} files ` +
        'without running any install script.',
    );
    if (extracted.refusedPaths.length) {
      notes.push(
        `ARCHIVE WARNING: ${extracted.refusedPaths.length} entr${extracted.refusedPaths.length === 1 ? 'y was' : 'ies were'} ` +
          `refused for trying to write outside the extraction directory: ${extracted.refusedPaths.slice(0, 3).join(', ')}`,
      );
    }
    if (extracted.links.length) {
      notes.push(`Archive contained ${extracted.links.length} link entr(ies), which were not created.`);
    }

    const pkg = readJson(join(dir, 'package.json'));
    return {
      kind: 'npm',
      raw,
      localPath: dir,
      name: cls.name,
      version,
      repoUrl: repoUrlOf(pkg) || repoUrlOf(versionMeta),
      sourceAvailable: true,
      notes,
    };
  }

  // ----------------------------------------------------------- github ----
  if (cls.kind === 'github' && cls.owner && cls.repo) {
    const ref = cls.ref || 'HEAD';
    const url = `https://codeload.github.com/${cls.owner}/${cls.repo}/tar.gz/${encodeURIComponent(ref)}`;
    const res = await httpGet(url, { as: 'buffer', timeout: 45_000 });

    if (!res.ok || !res.buffer) {
      notes.push(`GitHub tarball download failed (${res.error || res.status}) for ${cls.owner}/${cls.repo}@${ref}.`);
      return {
        kind: 'github',
        raw,
        name: cls.repo,
        repoUrl: `https://github.com/${cls.owner}/${cls.repo}`,
        sourceAvailable: false,
        notes,
      };
    }

    const dir = freshTempDir();
    const extracted = extractTar(res.buffer, dir, { strip: 1 }); // repo-<sha>/
    notes.push(
      `Downloaded ${cls.owner}/${cls.repo}@${ref} (${formatBytes(res.buffer.length)}), extracted ${extracted.files} files.`,
    );
    if (extracted.refusedPaths.length) {
      notes.push(`ARCHIVE WARNING: ${extracted.refusedPaths.length} unsafe entr(ies) refused.`);
    }

    const pkg = readJson(join(dir, 'package.json'));
    return {
      kind: 'github',
      raw,
      localPath: dir,
      name: pkg?.name || cls.repo,
      version: pkg?.version,
      repoUrl: `https://github.com/${cls.owner}/${cls.repo}`,
      sourceAvailable: true,
      notes,
    };
  }

  // ------------------------------------------------------------- pypi ----
  if (cls.kind === 'pypi' && cls.name) {
    const metaRes = await httpGet(`https://pypi.org/pypi/${encodeURIComponent(cls.name)}/json`);
    if (!metaRes.ok || !metaRes.json) {
      notes.push(`PyPI lookup failed for "${cls.name}": ${metaRes.error || metaRes.status}`);
      return { kind: 'pypi', raw, name: cls.name, sourceAvailable: false, notes };
    }

    const meta = /** @type {any} */ (metaRes.json);
    const version = cls.version || meta.info?.version;
    const files = meta.releases?.[version] || meta.urls || [];

    // Only source distributions: a wheel is a zip, and adding a zip reader
    // here would be more attack surface than it is worth. This is stated
    // rather than silently skipped.
    const sdist = files.find((/** @type {any} */ f) => f.packagetype === 'sdist' && /\.tar\.gz$/.test(f.filename || ''));

    if (!sdist) {
      notes.push(
        `No .tar.gz source distribution published for ${cls.name}@${version} (wheels only). ` +
          'Download and unzip the wheel, then scan the folder.',
      );
      return {
        kind: 'pypi',
        raw,
        name: cls.name,
        version,
        repoUrl: pypiRepoUrl(meta),
        sourceAvailable: false,
        notes,
      };
    }

    const tarRes = await httpGet(sdist.url, { as: 'buffer', timeout: 30_000 });
    if (!tarRes.ok || !tarRes.buffer) {
      notes.push(`sdist download failed: ${tarRes.error || tarRes.status}`);
      return { kind: 'pypi', raw, name: cls.name, version, sourceAvailable: false, notes };
    }

    const dir = freshTempDir();
    const extracted = extractTar(tarRes.buffer, dir, { strip: 1 });
    notes.push(`Downloaded ${cls.name}@${version} sdist, extracted ${extracted.files} files without running setup.py.`);
    if (extracted.refusedPaths.length) {
      notes.push(`ARCHIVE WARNING: ${extracted.refusedPaths.length} unsafe entr(ies) refused.`);
    }

    return {
      kind: 'pypi',
      raw,
      localPath: dir,
      name: cls.name,
      version,
      repoUrl: pypiRepoUrl(meta),
      sourceAvailable: true,
      notes,
    };
  }

  notes.push(
    `Could not work out what "${raw}" is. Expected a folder, npm:<pkg>, pypi:<pkg>, github:owner/repo, or an https:// URL.`,
  );
  return { kind: 'unknown', raw, sourceAvailable: false, notes };
}

/**
 * @param {any} pkg
 */
function repoUrlOf(pkg) {
  if (!pkg) return undefined;
  const r = pkg.repository;
  const raw = typeof r === 'string' ? r : r?.url;
  if (!raw) return undefined;
  const m = String(raw).match(/github\.com[/:]([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?$/i);
  return m ? `https://github.com/${m[1]}/${m[2]}` : String(raw);
}

/**
 * @param {any} meta
 */
function pypiRepoUrl(meta) {
  const urls = meta?.info?.project_urls || {};
  for (const key of ['Source', 'Source Code', 'Repository', 'Homepage', 'Code']) {
    const v = urls[key];
    if (typeof v === 'string' && /github\.com/i.test(v)) return v;
  }
  return meta?.info?.home_page || undefined;
}

/**
 * @param {string} url
 */
function safeHost(url) {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

/**
 * @param {number} n
 */
function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/** Ensure temp dirs go away even on Ctrl-C. */
process.on('exit', cleanupTempDirs);
process.on('SIGINT', () => {
  cleanupTempDirs();
  process.exit(130);
});
