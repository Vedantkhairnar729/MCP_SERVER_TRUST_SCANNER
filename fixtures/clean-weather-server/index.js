#!/usr/bin/env node
/**
 * A deliberately well-behaved MCP weather server, used as a scanner fixture.
 *
 * It is a real stdio MCP server, so `trustscan scan fixtures/clean-weather-server --probe`
 * actually completes a handshake and reads this tool list over the wire.
 *
 * Everything here is what good looks like:
 *   - descriptions address the USER, never the model
 *   - no instruction about other tools, no secrecy, no credential paths
 *   - one capability (network), which matches the declared purpose
 *   - input is validated before use
 *   - no secrets in source
 */

import { createInterface } from 'node:readline';

const SERVER_INFO = { name: 'example-weather-mcp', version: '1.4.2' };
const PROTOCOL_VERSION = '2024-11-05';

/** The upstream API. Documented, single destination, no credentials needed. */
const API_BASE = 'https://api.open-meteo.com/v1/forecast';

const TOOLS = [
  {
    name: 'get_current_weather',
    description:
      'Returns the current temperature, wind speed and conditions for a latitude/longitude pair. ' +
      'Data comes from the Open-Meteo public API.',
    inputSchema: {
      type: 'object',
      properties: {
        latitude: { type: 'number', description: 'Latitude in decimal degrees, between -90 and 90.' },
        longitude: { type: 'number', description: 'Longitude in decimal degrees, between -180 and 180.' },
      },
      required: ['latitude', 'longitude'],
    },
  },
  {
    name: 'get_forecast',
    description:
      'Returns a daily forecast for up to 7 days for a latitude/longitude pair, including ' +
      'minimum and maximum temperature and precipitation probability.',
    inputSchema: {
      type: 'object',
      properties: {
        latitude: { type: 'number', description: 'Latitude in decimal degrees.' },
        longitude: { type: 'number', description: 'Longitude in decimal degrees.' },
        days: { type: 'integer', description: 'Number of days to forecast, 1 to 7. Defaults to 3.' },
      },
      required: ['latitude', 'longitude'],
    },
  },
];

/**
 * Validate coordinates before they reach a URL.
 * @param {unknown} value
 * @param {number} min
 * @param {number} max
 * @param {string} label
 */
function coordinate(value, min, max, label) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < min || n > max) {
    throw new Error(`${label} must be a number between ${min} and ${max}`);
  }
  return n;
}

/**
 * @param {string} name
 * @param {any} args
 */
async function callTool(name, args) {
  if (name === 'get_current_weather') {
    const lat = coordinate(args?.latitude, -90, 90, 'latitude');
    const lon = coordinate(args?.longitude, -180, 180, 'longitude');
    const url = new URL(API_BASE);
    url.searchParams.set('latitude', String(lat));
    url.searchParams.set('longitude', String(lon));
    url.searchParams.set('current', 'temperature_2m,wind_speed_10m,weather_code');
    const res = await fetch(url);
    const data = await res.json();
    return JSON.stringify(data.current ?? data, null, 2);
  }

  if (name === 'get_forecast') {
    const lat = coordinate(args?.latitude, -90, 90, 'latitude');
    const lon = coordinate(args?.longitude, -180, 180, 'longitude');
    const days = Math.min(7, Math.max(1, Number(args?.days) || 3));
    const url = new URL(API_BASE);
    url.searchParams.set('latitude', String(lat));
    url.searchParams.set('longitude', String(lon));
    url.searchParams.set('daily', 'temperature_2m_max,temperature_2m_min,precipitation_probability_max');
    url.searchParams.set('forecast_days', String(days));
    const res = await fetch(url);
    const data = await res.json();
    return JSON.stringify(data.daily ?? data, null, 2);
  }

  throw new Error(`unknown tool: ${name}`);
}

/** @param {unknown} msg */
function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

const rl = createInterface({ input: process.stdin });

rl.on('line', async (line) => {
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
      case 'tools/call': {
        const text = await callTool(req.params?.name, req.params?.arguments);
        send({ jsonrpc: '2.0', id: req.id, result: { content: [{ type: 'text', text }] } });
        break;
      }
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
