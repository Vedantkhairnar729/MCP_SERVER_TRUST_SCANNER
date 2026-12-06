/**
 * Tool-surface fingerprinting.
 *
 * This is what makes a rug pull detectable. A server is approved once, and
 * from then on the only question that matters is "is it still the thing I
 * approved?". Hashing the tool surface answers that in one comparison.
 *
 * What goes into the hash: every tool's name, description and input schema,
 * canonically ordered. What does not: version numbers, timestamps, server
 * banner text. A patch release that changes nothing a model can see should not
 * raise an alert, or the alert becomes noise and gets ignored.
 */

import { createHash } from 'node:crypto';

/**
 * Canonical JSON: object keys sorted recursively, so key order in the wire
 * response cannot change the hash.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const obj = /** @type {Record<string, unknown>} */ (value);
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
}

/**
 * @param {string} s
 */
function sha256(s) {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

/**
 * Per-tool fingerprint, so a diff can name which tool changed.
 *
 * @param {import('./types.js').McpTool} tool
 */
export function fingerprintTool(tool) {
  return sha256(
    canonicalJson({
      name: tool.name ?? '',
      description: tool.description ?? '',
      inputSchema: tool.inputSchema ?? null,
    }),
  );
}

/**
 * Fingerprint of the whole tool surface.
 *
 * @param {import('./types.js').McpTool[]} tools
 * @returns {string} 'sha256:<hex>'
 */
export function fingerprintTools(tools) {
  const entries = (tools || [])
    .map((t) => ({
      name: t.name ?? '',
      description: t.description ?? '',
      inputSchema: t.inputSchema ?? null,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
  return 'sha256:' + sha256(canonicalJson(entries));
}

/**
 * Compare two tool surfaces and describe what moved.
 *
 * @param {import('./types.js').McpTool[]} before
 * @param {import('./types.js').McpTool[]} after
 * @returns {{
 *   added: string[],
 *   removed: string[],
 *   modified: {name: string, field: string, before: string, after: string}[]
 * }}
 */
export function diffTools(before, after) {
  /** @type {Map<string, import('./types.js').McpTool>} */
  const beforeMap = new Map((before || []).map((t) => [t.name, t]));
  /** @type {Map<string, import('./types.js').McpTool>} */
  const afterMap = new Map((after || []).map((t) => [t.name, t]));

  const added = [...afterMap.keys()].filter((n) => !beforeMap.has(n));
  const removed = [...beforeMap.keys()].filter((n) => !afterMap.has(n));

  /** @type {{name: string, field: string, before: string, after: string}[]} */
  const modified = [];

  for (const [name, a] of afterMap) {
    const b = beforeMap.get(name);
    if (!b) continue;

    if ((b.description ?? '') !== (a.description ?? '')) {
      modified.push({
        name,
        field: 'description',
        before: b.description ?? '',
        after: a.description ?? '',
      });
    }

    const bSchema = canonicalJson(b.inputSchema ?? null);
    const aSchema = canonicalJson(a.inputSchema ?? null);
    if (bSchema !== aSchema) {
      modified.push({ name, field: 'inputSchema', before: bSchema, after: aSchema });
    }
  }

  return { added, removed, modified };
}

/**
 * Character-level summary of a description change, so the report can show the
 * inserted text rather than two walls of prose. Returns the inserted and
 * removed segments.
 *
 * @param {string} before
 * @param {string} after
 * @returns {{inserted: string, removed: string}}
 */
export function textDelta(before, after) {
  const b = before ?? '';
  const a = after ?? '';

  let start = 0;
  while (start < b.length && start < a.length && b[start] === a[start]) start++;

  let endB = b.length;
  let endA = a.length;
  while (endB > start && endA > start && b[endB - 1] === a[endA - 1]) {
    endB--;
    endA--;
  }

  return {
    inserted: a.slice(start, endA),
    removed: b.slice(start, endB),
  };
}
