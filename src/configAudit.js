/**
 * MCP client config auditing.
 *
 * Answers the question an organisation cannot currently answer at all: which
 * MCP servers are configured on this machine, and is each one acceptable?
 *
 * Handles the config shapes used by Claude Desktop, VS Code, Cursor and the
 * `.mcp.json` project convention. They differ in wrapper key and in how a
 * remote server is expressed, so the parser is deliberately tolerant and
 * reports what it could not understand rather than skipping it silently.
 */

import { existsSync } from 'node:fs';
import { resolve, dirname, isAbsolute, join } from 'node:path';
import { readJson } from './util/walk.js';
import { defaultConfigPaths } from './config.js';

/**
 * @typedef {object} ConfiguredServer
 * @property {string} name
 * @property {string} configPath
 * @property {'stdio' | 'http' | 'unknown'} transport
 * @property {string} [command]
 * @property {string[]} [args]
 * @property {string} [url]
 * @property {Record<string, string>} [env]
 * @property {boolean} [disabled]
 * @property {string} scanTarget     What to hand to scan().
 * @property {string[]} notes
 */

/**
 * Work out what to scan from a stdio launch command.
 *
 * `npx -y @scope/pkg` means the npm package is the real subject, not npx. A
 * path means scan that folder. Anything else we can only probe.
 *
 * @param {string} command
 * @param {string[]} args
 * @param {string} configPath
 * @returns {{ target: string, notes: string[] }}
 */
export function deriveScanTarget(command, args, configPath) {
  /** @type {string[]} */
  const notes = [];
  const cmd = (command || '').toLowerCase();
  const base = cmd.replace(/\.(cmd|exe|bat|ps1)$/, '').split(/[\\/]/).pop() || cmd;

  // npx / bunx / pnpm dlx: the package name is the subject.
  if (['npx', 'bunx', 'pnpx'].includes(base)) {
    const pkg = args.find((a) => !a.startsWith('-') && a !== 'dlx');
    if (pkg) return { target: `npm:${pkg}`, notes };
    notes.push('npx invocation with no package argument found.');
  }

  if (base === 'pnpm' || base === 'yarn') {
    const idx = args.findIndex((a) => a === 'dlx' || a === 'exec');
    const pkg = idx >= 0 ? args[idx + 1] : undefined;
    if (pkg) return { target: `npm:${pkg}`, notes };
  }

  // uvx / pipx: Python package.
  if (['uvx', 'pipx'].includes(base)) {
    const pkg = args.find((a) => !a.startsWith('-') && a !== 'run');
    if (pkg) return { target: `pypi:${pkg}`, notes };
  }

  if (base === 'uv') {
    const idx = args.indexOf('run');
    const pkg = idx >= 0 ? args.slice(idx + 1).find((a) => !a.startsWith('-')) : undefined;
    if (pkg) return { target: `pypi:${pkg}`, notes };
  }

  // node / python with a script path: scan the directory that holds it.
  if (['node', 'python', 'python3', 'py', 'bun', 'deno', 'tsx', 'ts-node'].includes(base)) {
    const script = args.find((a) => !a.startsWith('-') && /\.(js|mjs|cjs|ts|py)$/i.test(a));
    if (script) {
      const abs = isAbsolute(script) ? script : resolve(dirname(configPath), script);
      const dir = findPackageRoot(dirname(abs));
      if (existsSync(dir)) return { target: dir, notes };
      notes.push(`Script path "${script}" does not exist on this machine.`);
      return { target: script, notes };
    }
    const module = args.find((a) => a === '-m') ? args[args.indexOf('-m') + 1] : undefined;
    if (module) return { target: `pypi:${module.split('.')[0]}`, notes };
  }

  // Docker: we can name the image but cannot read its layers here.
  if (base === 'docker' || base === 'podman') {
    const image = args.find((a) => !a.startsWith('-') && a !== 'run' && !a.includes('='));
    notes.push(
      `Container image "${image || 'unknown'}" — image contents are not inspected by this scanner. ` +
        'Scan the image with a container scanner as well.',
    );
    return { target: image || command, notes };
  }

  // A bare path to a binary or directory.
  const maybePath = isAbsolute(command) ? command : resolve(dirname(configPath), command);
  if (existsSync(maybePath)) {
    return { target: findPackageRoot(dirname(maybePath)), notes };
  }

  notes.push(`Could not work out what "${command}" installs. Only metadata checks will run.`);
  return { target: command, notes };
}

/**
 * Walk up from a directory looking for a package root.
 * @param {string} dir
 */
function findPackageRoot(dir) {
  let current = resolve(dir);
  for (let i = 0; i < 5; i++) {
    if (existsSync(join(current, 'package.json')) || existsSync(join(current, 'pyproject.toml'))) {
      return current;
    }
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return resolve(dir);
}

/**
 * Parse one config file into a list of configured servers.
 *
 * @param {string} configPath
 * @returns {{ servers: ConfiguredServer[], error?: string }}
 */
export function parseConfig(configPath) {
  const json = readJson(configPath);
  if (!json) {
    return { servers: [], error: `could not read or parse ${configPath}` };
  }

  // Different clients nest the map under different keys.
  const block =
    json.mcpServers ||
    json.servers ||
    json['mcp.servers'] ||
    json.mcp?.servers ||
    (isServerMap(json) ? json : null);

  if (!block || typeof block !== 'object') {
    return { servers: [], error: `no MCP server block found in ${configPath}` };
  }

  /** @type {ConfiguredServer[]} */
  const servers = [];

  for (const [name, raw] of Object.entries(block)) {
    if (!raw || typeof raw !== 'object') continue;
    const cfg = /** @type {any} */ (raw);
    /** @type {string[]} */
    const notes = [];

    const disabled = Boolean(cfg.disabled || cfg.enabled === false);

    if (cfg.url || cfg.serverUrl || cfg.endpoint) {
      const url = String(cfg.url || cfg.serverUrl || cfg.endpoint);
      servers.push({
        name,
        configPath,
        transport: 'http',
        url,
        disabled,
        scanTarget: url,
        notes: ['Remote server: no source code to analyze. Only protocol, injection and reputation checks can run.'],
      });
      continue;
    }

    if (cfg.command) {
      const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
      const derived = deriveScanTarget(String(cfg.command), args, configPath);
      notes.push(...derived.notes);

      // Secrets sitting in the client config are worth calling out: they are
      // handed to the server process on every launch.
      const envKeys = cfg.env && typeof cfg.env === 'object' ? Object.keys(cfg.env) : [];
      const secretish = envKeys.filter((k) => /key|token|secret|password|credential/i.test(k));
      if (secretish.length) {
        notes.push(
          `This server is given ${secretish.length} credential-shaped environment variable(s) on every launch: ${secretish.join(', ')}.`,
        );
      }

      servers.push({
        name,
        configPath,
        transport: 'stdio',
        command: String(cfg.command),
        args,
        env: cfg.env,
        disabled,
        scanTarget: derived.target,
        notes,
      });
      continue;
    }

    servers.push({
      name,
      configPath,
      transport: 'unknown',
      disabled,
      scanTarget: name,
      notes: ['Entry has neither "command" nor "url"; it could not be interpreted.'],
    });
  }

  return { servers };
}

/**
 * Does this object look like a bare server map (no wrapper key)?
 * @param {any} json
 */
function isServerMap(json) {
  const values = Object.values(json || {});
  if (!values.length) return false;
  return values.every((v) => v && typeof v === 'object' && ('command' in v || 'url' in v));
}

/**
 * Find and parse every known config location.
 *
 * @param {string[]} [paths]  Explicit paths; defaults to the usual locations.
 * @returns {{ servers: ConfiguredServer[], checked: string[], found: string[], errors: string[] }}
 */
export function discoverServers(paths) {
  const candidates = paths?.length ? paths : defaultConfigPaths();
  /** @type {ConfiguredServer[]} */
  const servers = [];
  /** @type {string[]} */
  const found = [];
  /** @type {string[]} */
  const errors = [];

  for (const path of candidates) {
    if (!existsSync(path)) continue;
    found.push(path);
    const parsed = parseConfig(path);
    if (parsed.error) errors.push(parsed.error);
    servers.push(...parsed.servers);
  }

  return { servers, checked: candidates, found, errors };
}
