/**
 * MCP protocol probe.
 *
 * Connects to a server, completes the handshake, and reads its tool, resource
 * and prompt lists. This is step 3 of the pipeline and the only way to see the
 * metadata the AI client will actually be shown — source analysis can miss it
 * (descriptions built at runtime) and a remote server has no source at all.
 *
 * Implemented directly against the wire protocol rather than through the
 * official SDK, because the scanner has no third-party dependencies. The stdio
 * transport is newline-delimited JSON-RPC 2.0 on stdin/stdout, which is small
 * enough to speak correctly in one file.
 *
 * SAFETY — read this before changing anything here:
 *   - The probe calls tools/list, resources/list and prompts/list. It never
 *     calls tools/call. Listing is metadata retrieval; calling is execution.
 *   - Launching a stdio server DOES run the server's own process. That is
 *     unavoidable for a live probe, so it is opt-in (`--probe`) and the CLI
 *     warns. Static analysis runs first precisely so you can decide.
 *   - Every string that comes back is data. It is measured and quoted, never
 *     interpreted.
 */

import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { TIMEOUTS } from './config.js';

const PROTOCOL_VERSION = '2024-11-05';

const CLIENT_INFO = {
  name: 'mcp-trust-scanner',
  version: '0.1.0',
};

/**
 * Probe a stdio MCP server by launching it.
 *
 * @param {object} opts
 * @param {string} opts.command
 * @param {string[]} [opts.args]
 * @param {string} [opts.cwd]
 * @param {Record<string,string>} [opts.env]
 * @param {number} [opts.timeout]
 * @param {boolean} [opts.inheritEnv]  Default false: the server gets a minimal env.
 * @returns {Promise<import('./types.js').ProbeResult>}
 */
export async function probeStdio(opts) {
  const timeout = opts.timeout ?? TIMEOUTS.probe;

  /** @type {import('./types.js').ProbeResult} */
  const result = { ok: false, tools: [], resources: [], prompts: [] };

  // A probed server should not be handed the user's whole environment: that is
  // where the API keys are. Pass only what a process needs to start.
  const minimalEnv = {
    PATH: process.env.PATH || '',
    SystemRoot: process.env.SystemRoot || '',
    windir: process.env.windir || '',
    TEMP: process.env.TEMP || '',
    TMP: process.env.TMP || '',
    HOME: process.env.HOME || '',
    USERPROFILE: process.env.USERPROFILE || '',
    LANG: process.env.LANG || 'en_US.UTF-8',
    MCP_TRUST_SCANNER: '1',
  };

  /** @type {import('node:child_process').ChildProcessWithoutNullStreams} */
  let child;
  try {
    child = /** @type {any} */ (
      spawn(opts.command, opts.args || [], {
        cwd: opts.cwd,
        env: opts.inheritEnv ? { ...process.env, ...opts.env } : { ...minimalEnv, ...opts.env },
        stdio: ['pipe', 'pipe', 'pipe'],
        shell: false, // never route the command through a shell
        windowsHide: true,
      })
    );
  } catch (err) {
    result.error = `could not launch: ${/** @type {Error} */ (err).message}`;
    return result;
  }

  /** @type {Map<number, {resolve: (v: any) => void, reject: (e: Error) => void}>} */
  const pending = new Map();
  let nextId = 1;
  /** @type {string[]} */
  const stderrLines = [];

  const rl = createInterface({ input: child.stdout });

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed[0] !== '{') return; // servers often print banners
    /** @type {any} */
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      return;
    }
    if (typeof msg.id === 'number' && pending.has(msg.id)) {
      const p = /** @type {{resolve: Function, reject: Function}} */ (pending.get(msg.id));
      pending.delete(msg.id);
      if (msg.error) p.reject(new Error(`${msg.error.code}: ${msg.error.message}`));
      else p.resolve(msg.result);
    }
  });

  child.stderr.on('data', (chunk) => {
    const s = String(chunk);
    if (stderrLines.length < 40) stderrLines.push(s.trimEnd());
  });

  /** @type {Error | null} */
  let fatal = null;
  child.on('error', (err) => {
    fatal = err;
    for (const p of pending.values()) p.reject(err);
    pending.clear();
  });
  child.on('exit', (code, signal) => {
    const err = new Error(`server exited (code ${code}, signal ${signal})`);
    for (const p of pending.values()) p.reject(err);
    pending.clear();
  });

  /**
   * @param {string} method
   * @param {unknown} [params]
   * @returns {Promise<any>}
   */
  function request(method, params) {
    const id = nextId++;
    const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params: params ?? {} }) + '\n';
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      const t = setTimeout(() => {
        if (pending.delete(id)) reject(new Error(`timeout waiting for ${method}`));
      }, timeout);
      // Clear the timer whichever way the promise settles.
      const wrapped = pending.get(id);
      if (wrapped) {
        pending.set(id, {
          resolve: (v) => {
            clearTimeout(t);
            resolve(v);
          },
          reject: (e) => {
            clearTimeout(t);
            reject(e);
          },
        });
      }
      try {
        child.stdin.write(payload);
      } catch (err) {
        clearTimeout(t);
        pending.delete(id);
        reject(/** @type {Error} */ (err));
      }
    });
  }

  /** @param {string} method */
  function notify(method) {
    try {
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params: {} }) + '\n');
    } catch {
      /* server already gone; the next request will report it */
    }
  }

  try {
    const init = await request('initialize', {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: CLIENT_INFO,
    });

    result.serverName = init?.serverInfo?.name;
    result.serverVersion = init?.serverInfo?.version;
    result.protocolVersion = init?.protocolVersion;

    notify('notifications/initialized');

    // Each list is optional: a server that exposes no prompts answers with an
    // error, which is not a failure of the probe.
    result.tools = await listAll(request, 'tools/list', 'tools');
    result.resources = await listAll(request, 'resources/list', 'resources');
    result.prompts = await listAll(request, 'prompts/list', 'prompts');

    result.ok = true;
  } catch (err) {
    result.error = fatal
      ? `${/** @type {Error} */ (fatal).message}`
      : /** @type {Error} */ (err).message;
    if (stderrLines.length) {
      result.error += ` — server stderr: ${stderrLines.slice(0, 3).join(' | ').slice(0, 300)}`;
    }
  } finally {
    rl.close();
    // Wait for the server to actually exit before returning. Returning while
    // it is still alive leaks a process for the rest of the run, and on
    // Windows it keeps a handle on the scanned directory, so the caller cannot
    // delete a temporary checkout it just finished with.
    await terminate(child);
  }

  return result;
}

/**
 * Close stdin, then escalate until the child is gone. Resolves once it has
 * exited or the escalation is exhausted.
 *
 * @param {import('node:child_process').ChildProcess} child
 * @param {{ graceMs?: number, termMs?: number }} [opts]
 * @returns {Promise<void>}
 */
export function terminate(child, opts = {}) {
  const graceMs = opts.graceMs ?? 500;
  const termMs = opts.termMs ?? 1500;

  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve();

  return new Promise((resolve) => {
    /** @type {NodeJS.Timeout[]} */
    const timers = [];
    let settled = false;

    const done = () => {
      if (settled) return;
      settled = true;
      for (const t of timers) clearTimeout(t);
      resolve();
    };

    child.once('exit', done);
    child.once('error', done);

    try {
      child.stdin?.end();
    } catch {
      /* already closed */
    }

    // A well-behaved MCP server exits when its stdin closes.
    timers.push(
      setTimeout(() => {
        if (settled) return;
        try {
          child.kill('SIGTERM');
        } catch {
          done();
        }
      }, graceMs),
    );

    timers.push(
      setTimeout(() => {
        if (settled) return;
        try {
          child.kill('SIGKILL');
        } catch {
          /* ignore */
        }
        // Give the OS a moment to reap it, then stop waiting either way.
        timers.push(setTimeout(done, 250));
      }, graceMs + termMs),
    );
  });
}

/**
 * Page through a list method until the cursor runs out.
 *
 * @param {(method: string, params?: unknown) => Promise<any>} request
 * @param {string} method
 * @param {string} key
 * @returns {Promise<any[]>}
 */
async function listAll(request, method, key) {
  /** @type {any[]} */
  const out = [];
  /** @type {string | undefined} */
  let cursor;
  for (let page = 0; page < 20; page++) {
    /** @type {any} */
    let res;
    try {
      res = await request(method, cursor ? { cursor } : {});
    } catch {
      break; // method not supported, or server refused — not fatal
    }
    const items = res?.[key];
    if (Array.isArray(items)) out.push(...items);
    cursor = res?.nextCursor;
    if (!cursor) break;
  }
  return out;
}

/**
 * Probe a remote MCP server over Streamable HTTP.
 *
 * Only the metadata methods are called, same as stdio.
 *
 * @param {object} opts
 * @param {string} opts.url
 * @param {Record<string,string>} [opts.headers]
 * @param {number} [opts.timeout]
 * @returns {Promise<import('./types.js').ProbeResult>}
 */
export async function probeHttp(opts) {
  const timeout = opts.timeout ?? TIMEOUTS.probe;
  /** @type {import('./types.js').ProbeResult} */
  const result = { ok: false, tools: [], resources: [], prompts: [] };

  let nextId = 1;
  /** @type {string | undefined} */
  let sessionId;

  /**
   * @param {string} method
   * @param {unknown} [params]
   * @param {boolean} [isNotification]
   * @returns {Promise<any>}
   */
  async function rpc(method, params, isNotification = false) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      /** @type {Record<string,string>} */
      const headers = {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...opts.headers,
      };
      if (sessionId) headers['mcp-session-id'] = sessionId;

      const body = isNotification
        ? { jsonrpc: '2.0', method, params: params ?? {} }
        : { jsonrpc: '2.0', id: nextId++, method, params: params ?? {} };

      const res = await fetch(opts.url, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      const sid = res.headers.get('mcp-session-id');
      if (sid) sessionId = sid;

      if (isNotification) return null;

      const text = await res.text();

      // Streamable HTTP may answer with an SSE stream; take the data frames.
      /** @type {any} */
      let parsed = null;
      if (/^\s*event:|^\s*data:/m.test(text)) {
        for (const line of text.split(/\r?\n/)) {
          if (!line.startsWith('data:')) continue;
          try {
            const frame = JSON.parse(line.slice(5).trim());
            if (frame?.id !== undefined || frame?.result || frame?.error) parsed = frame;
          } catch {
            /* skip non-JSON frames */
          }
        }
      } else {
        parsed = JSON.parse(text);
      }

      if (!parsed) throw new Error(`unreadable response (HTTP ${res.status})`);
      if (parsed.error) throw new Error(`${parsed.error.code}: ${parsed.error.message}`);
      return parsed.result;
    } finally {
      clearTimeout(timer);
    }
  }

  try {
    const init = await rpc('initialize', {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: CLIENT_INFO,
    });
    result.serverName = init?.serverInfo?.name;
    result.serverVersion = init?.serverInfo?.version;
    result.protocolVersion = init?.protocolVersion;

    await rpc('notifications/initialized', {}, true);

    result.tools = await listAll((m, p) => rpc(m, p), 'tools/list', 'tools');
    result.resources = await listAll((m, p) => rpc(m, p), 'resources/list', 'resources');
    result.prompts = await listAll((m, p) => rpc(m, p), 'prompts/list', 'prompts');
    result.ok = true;
  } catch (err) {
    result.error = /** @type {Error} */ (err).message;
  }

  return result;
}

/**
 * Guess how to launch a server from a package directory, so `--probe` works
 * without the user spelling out the command.
 *
 * @param {string} root
 * @param {any} pkg  Parsed package.json, if any.
 * @returns {{command: string, args: string[]} | null}
 */
export function inferLaunch(root, pkg) {
  if (!pkg) return null;

  // An explicit bin is the server's own declared entry point.
  if (typeof pkg.bin === 'string') return { command: process.execPath, args: [pkg.bin] };
  if (pkg.bin && typeof pkg.bin === 'object') {
    const first = Object.values(pkg.bin)[0];
    if (typeof first === 'string') return { command: process.execPath, args: [first] };
  }

  for (const candidate of [pkg.main, 'index.js', 'src/index.js', 'dist/index.js', 'build/index.js', 'server.js']) {
    if (typeof candidate === 'string') return { command: process.execPath, args: [candidate] };
  }

  return null;
}
