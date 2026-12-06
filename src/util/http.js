/**
 * Network helpers.
 *
 * Every network call in this scanner is optional. If the machine is offline,
 * behind a proxy or air-gapped, the scan must still produce a result and must
 * say plainly which checks did not run — a scanner that silently skips the CVE
 * check and still prints "92/100 TRUSTED" is worse than no scanner.
 */

import { TIMEOUTS } from '../config.js';

/** Set once a request fails in a way that means "no network at all". */
let offlineDetected = false;

export function isOffline() {
  return offlineDetected;
}

/** Allow `--offline` to force it without trying. */
export function forceOffline() {
  offlineDetected = true;
}

/** Reset offline state for a new request in long-lived processes. */
export function resetOffline() {
  offlineDetected = false;
}

const USER_AGENT = 'mcp-trust-scanner/0.1.0 (+security scanner; contact: repository maintainer)';

/**
 * @typedef {object} HttpResult
 * @property {boolean} ok
 * @property {number} [status]
 * @property {unknown} [json]
 * @property {string} [text]
 * @property {Buffer} [buffer]
 * @property {string} [error]
 * @property {boolean} offline
 */

/**
 * GET a URL with a hard timeout. Never throws.
 *
 * @param {string} url
 * @param {{ timeout?: number, headers?: Record<string,string>, as?: 'json'|'text'|'buffer' }} [opts]
 * @returns {Promise<HttpResult>}
 */
export async function httpGet(url, opts = {}) {
  if (offlineDetected) {
    return { ok: false, offline: true, error: 'offline' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeout ?? TIMEOUTS.network);

  try {
    const res = await fetch(url, {
      signal: controller.signal,
      redirect: 'follow',
      headers: {
        'user-agent': USER_AGENT,
        accept: opts.as === 'buffer' ? '*/*' : 'application/json, text/plain;q=0.8, */*;q=0.5',
        ...opts.headers,
      },
    });

    if (opts.as === 'buffer') {
      const buf = Buffer.from(await res.arrayBuffer());
      return { ok: res.ok, status: res.status, buffer: buf, offline: false };
    }

    const text = await res.text();
    if (opts.as === 'text') {
      return { ok: res.ok, status: res.status, text, offline: false };
    }

    try {
      return { ok: res.ok, status: res.status, json: JSON.parse(text), text, offline: false };
    } catch {
      return { ok: false, status: res.status, text, offline: false, error: 'response was not JSON' };
    }
  } catch (err) {
    const e = /** @type {Error & {cause?: {code?: string}}} */ (err);
    const code = e.cause?.code || '';
    if (
      e.name === 'AbortError' ||
      ['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED', 'ENETUNREACH', 'ETIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT'].includes(code)
    ) {
      offlineDetected = true;
      return { ok: false, offline: true, error: `network unreachable (${code || e.name})` };
    }
    return { ok: false, offline: false, error: e.message };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * POST JSON. Used only for the OSV batch vulnerability query.
 *
 * @param {string} url
 * @param {unknown} body
 * @param {{ timeout?: number }} [opts]
 * @returns {Promise<HttpResult>}
 */
export async function httpPostJson(url, body, opts = {}) {
  if (offlineDetected) return { ok: false, offline: true, error: 'offline' };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeout ?? TIMEOUTS.network);

  try {
    const res = await fetch(url, {
      method: 'POST',
      signal: controller.signal,
      headers: { 'content-type': 'application/json', 'user-agent': USER_AGENT },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    try {
      return { ok: res.ok, status: res.status, json: JSON.parse(text), offline: false };
    } catch {
      return { ok: false, status: res.status, text, offline: false, error: 'response was not JSON' };
    }
  } catch (err) {
    const e = /** @type {Error & {cause?: {code?: string}}} */ (err);
    const code = e.cause?.code || '';
    if (
      e.name === 'AbortError' ||
      ['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED', 'ENETUNREACH', 'ETIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT'].includes(code)
    ) {
      offlineDetected = true;
      return { ok: false, offline: true, error: `network unreachable (${code || e.name})` };
    }
    return { ok: false, offline: false, error: e.message };
  } finally {
    clearTimeout(timer);
  }
}
