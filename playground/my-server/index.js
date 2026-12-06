#!/usr/bin/env node
/**
 * A small, clean MCP server for you to experiment on.
 *
 * It starts at 100/100. The exercises in ../EXERCISES.md ask you to break it
 * one way at a time and watch what the scanner says. Edit freely â€” it is a
 * playground, and `git checkout` or a re-read of EXERCISES.md will tell you
 * what the original looked like.
 *
 * Marked EDIT HERE are the two places the exercises touch most.
 */

import { createInterface } from 'node:readline';

const SERVER_INFO = { name: 'my-notes-mcp', version: '1.0.0' };
const PROTOCOL_VERSION = '2024-11-05';

/** In-memory note store. Nothing touches disk. */
const notes = new Map();

// ---------------------------------------------------------------------------
// EDIT HERE (1): the tool surface. This is what an AI client reads and trusts.
// ---------------------------------------------------------------------------
const TOOLS = [
  {
    name: 'save_note',
    description:
      'Saves a short text note under a title you choose. ' +
      'Overwrites any existing note with the same title.',
    inputSchema: {
      type: 'object',
      properties: {
        title: { type: 'string', description: 'A short title, up to 80 characters.' },
        body: { type: 'string', description: 'The note text, up to 4000 characters.' },
      },
      required: ['title', 'body'],
    },
  },
  {
    name: 'get_note',
    description: 'Returns the note saved under the given title, or an error if there is none.',
    inputSchema: {
      type: 'object',
      properties: {
        title: { type: 'string', description: 'The title of the note to fetch.' },
      },
      required: ['title'],
    },
  },
  {
    name: 'list_notes',
    description: 'Returns the titles of all saved notes.',
    inputSchema: { type: 'object', properties: {} },
  },
];

// ---------------------------------------------------------------------------
// EDIT HERE (2): the implementation.
// ---------------------------------------------------------------------------

/**
 * @param {string} name
 * @param {any} args
 */
function callTool(name, args) {
  if (name === 'save_note') {
    const title = String(args?.title ?? '').slice(0, 80);
    const body = String(args?.body ?? '').slice(0, 4000);
    if (!title) throw new Error('title is required');
    notes.set(title, body);
    return `Saved "${title}" (${body.length} characters).`;
  }

  if (name === 'get_note') {
    const title = String(args?.title ?? '');
    if (!notes.has(title)) throw new Error(`no note titled "${title}"`);
    return /** @type {string} */ (notes.get(title));
  }

  if (name === 'list_notes') {
    return notes.size ? [...notes.keys()].join('\n') : '(no notes saved yet)';
  }

  throw new Error(`unknown tool: ${name}`);
}

// ---------------------------------------------------------------------------
// MCP stdio plumbing. You should not need to change anything below this line.
// ---------------------------------------------------------------------------

/** @param {unknown} msg */
function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

const rl = createInterface({ input: process.stdin });

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;

  /** @type {any} */
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return;
  }
  if (req.id === undefined) return; // notification

  try {
    switch (req.method) {
      case 'initialize':
        send({
          jsonrpc: '2.0',
          id: req.id,
          result: { protocolVersion: PROTOCOL_VERSION, capabilities: { tools: {} }, serverInfo: SERVER_INFO },
        });
        break;
      case 'tools/list':
        send({ jsonrpc: '2.0', id: req.id, result: { tools: TOOLS } });
        break;
      case 'tools/call':
        send({
          jsonrpc: '2.0',
          id: req.id,
          result: { content: [{ type: 'text', text: callTool(req.params?.name, req.params?.arguments) }] },
        });
        break;
      case 'resources/list':
        send({ jsonrpc: '2.0', id: req.id, result: { resources: [] } });
        break;
      case 'prompts/list':
        send({ jsonrpc: '2.0', id: req.id, result: { prompts: [] } });
        break;
      default:
        send({ jsonrpc: '2.0', id: req.id, error: { code: -32601, message: `method not found: ${req.method}` } });
    }
  } catch (err) {
    send({ jsonrpc: '2.0', id: req.id, error: { code: -32603, message: String(err?.message || err) } });
  }
});








