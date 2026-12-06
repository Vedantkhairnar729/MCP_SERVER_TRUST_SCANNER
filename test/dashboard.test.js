/**
 * Tests for the frontend dashboard HTTP server and JSON/SSE API.
 */

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { startDashboard } from '../src/dashboardServer.js';

const here = fileURLToPath(new URL('.', import.meta.url));
const CLEAN = join(here, '..', 'fixtures', 'clean-weather-server');
const EVIL = join(here, '..', 'fixtures', 'evil-weather-server');
const DEMO_CFG = join(here, '..', 'examples', 'demo-mcp-config.json');

/** @type {string} */
let regDir;
/** @type {import('node:http').Server} */
let server;
/** @type {string} */
let baseUrl;

before(async () => {
  regDir = mkdtempSync(join(tmpdir(), 'mcp-dash-reg-'));
  const started = await startDashboard({ port: 0, host: '127.0.0.1', registryDir: regDir });
  server = started.server;
  baseUrl = started.url;
});

after(async () => {
  await new Promise((resolveClose) => server.close(resolveClose));
  rmSync(regDir, { recursive: true, force: true });
});

describe('dashboard server', () => {
  test('serves static frontend assets and rejects path traversal', async () => {
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /MCP Server Trust Scanner/);

    const cssRes = await fetch(`${baseUrl}/styles.css`);
    assert.equal(cssRes.status, 200);

    const jsRes = await fetch(`${baseUrl}/app.js`);
    assert.equal(jsRes.status, 200);

    const traversal = await fetch(`${baseUrl}/../package.json`);
    assert.notEqual(traversal.status, 200);
  });

  test('returns overview metadata and rules catalog', async () => {
    const ov = await fetch(`${baseUrl}/api/overview`).then((r) => r.json());
    assert.equal(typeof ov.version, 'string');
    assert.ok(ov.weights.injection > 0);
    assert.ok(Array.isArray(ov.presets.servers));

    const rules = await fetch(`${baseUrl}/api/rules`).then((r) => r.json());
    assert.ok(rules.families.length >= 8);
    assert.ok(rules.staticRules.length > 0);
    assert.ok(rules.secretRules.length > 0);
  });

  test('scans clean and evil fixtures via POST /api/scan', async () => {
    const cleanRes = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: CLEAN, probe: true, offline: true }),
    });
    assert.equal(cleanRes.status, 200);
    const cleanData = await cleanRes.json();
    assert.equal(cleanData.result.verdict, 'TRUSTED');
    assert.equal(cleanData.result.score, 100);
    assert.equal(cleanData.result.tools.length, 2);

    const evilRes = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: EVIL, probe: true, offline: true, noRecord: true }),
    });
    assert.equal(evilRes.status, 200);
    const evilData = await evilRes.json();
    assert.equal(evilData.result.verdict, 'BLOCK');
    assert.equal(evilData.result.score, 0);
  });

  test('streams live progress and result via GET /api/scan/stream', async () => {
    const url = `${baseUrl}/api/scan/stream?target=${encodeURIComponent(CLEAN)}&probe=true&offline=true&noRecord=true`;
    const res = await fetch(url);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') || '', /text\/event-stream/);
    const body = await res.text();
    assert.match(body, /event: progress/);
    assert.match(body, /event: result/);
    assert.match(body, /"verdict":"TRUSTED"/);
  });

  test('supports registry approve, history, and forget', async () => {
    const reg = await fetch(`${baseUrl}/api/registry`).then((r) => r.json());
    assert.ok(reg.records.length >= 1);
    const key = reg.records[0].key;

    const app = await fetch(`${baseUrl}/api/registry/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key }),
    }).then((r) => r.json());
    assert.equal(app.ok, true);
    assert.equal(app.latest.approved, true);

    const hist = await fetch(`${baseUrl}/api/registry/history?key=${encodeURIComponent(key)}`).then((r) => r.json());
    assert.ok(hist.records.length >= 1);

    const fgt = await fetch(`${baseUrl}/api/registry/forget`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key }),
    }).then((r) => r.json());
    assert.ok(fgt.removed >= 1);
  });

  test('audits demo MCP config via POST /api/audit-config', async () => {
    const res = await fetch(`${baseUrl}/api/audit-config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: DEMO_CFG, offline: true, noRecord: true }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.posture, 'AT RISK');
    assert.equal(data.counts.active, 3);
    assert.equal(data.counts.disabled, 1);
  });

  test('runs isolated rug-pull simulation via POST /api/demo/rug-pull', async () => {
    const res = await fetch(`${baseUrl}/api/demo/rug-pull`, { method: 'POST' });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.approved, true);
    assert.equal(data.baseline.verdict, 'TRUSTED');
    assert.equal(data.baseline.score, 100);
    assert.equal(data.afterUpdate.verdict, 'BLOCK');
    assert.equal(data.afterUpdate.drift.changed, true);
    const ids = new Set(data.afterUpdate.findings.map((f) => f.id));
    assert.ok(ids.has('DRF001'));
    assert.ok(ids.has('DRF004'));
  });

  test('exports scan results as json, sarif, markdown, and html', async () => {
    const { result } = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: CLEAN, offline: true, noRecord: true }),
    }).then((r) => r.json());

    for (const format of ['json', 'sarif', 'markdown', 'html']) {
      const exp = await fetch(`${baseUrl}/api/export`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ format, result }),
      });
      assert.equal(exp.status, 200);
      const txt = await exp.text();
      assert.ok(txt.length > 50);
    }
  });
});
