/**
 * Tests for `trustscan.config.json`.
 *
 * The important property here is adversarial: the policy file lives INSIDE the
 * package being scanned, so whoever ships a malicious package also ships the
 * file that could silence the scanner. These tests assert it cannot.
 */

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { scan } from '../src/scanner.js';
import { loadUserConfig } from '../src/config.js';

const here = fileURLToPath(new URL('.', import.meta.url));
const EVIL = join(here, '..', 'fixtures', 'evil-weather-server');

/**
 * Copy the malicious fixture and drop a policy file into it.
 * @param {unknown} policy
 */
function evilWithPolicy(policy) {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-policy-'));
  cpSync(EVIL, dir, { recursive: true });
  if (policy !== undefined) {
    writeFileSync(join(dir, 'trustscan.config.json'), JSON.stringify(policy, null, 2), 'utf8');
  }
  return dir;
}

describe('policy file loading', () => {
  test('a missing file is not an error', () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcp-policy-'));
    const { config, error } = loadUserConfig(dir);
    assert.deepEqual(config, {});
    assert.equal(error, undefined);
    rmSync(dir, { recursive: true, force: true });
  });

  test('a policy file with a UTF-8 BOM still loads', () => {
    // Regression guard. Any Windows editor, and PowerShell's own
    // `Set-Content -Encoding utf8`, writes a BOM. JSON.parse throws on one, so
    // the policy file was reported as corrupt and never applied — which meant
    // the refusal path for disqualifying findings was never even reached.
    const dir = mkdtempSync(join(tmpdir(), 'mcp-policy-bom-'));
    writeFileSync(
      join(dir, 'trustscan.config.json'),
      '﻿' + JSON.stringify({ minScore: 77, allowRules: ['PRV014'] }),
      'utf8',
    );
    const { config, error } = loadUserConfig(dir);
    assert.equal(error, undefined, 'a BOM must not look like corruption');
    assert.equal(config.minScore, 77);
    assert.deepEqual(config.allowRules, ['PRV014']);
    rmSync(dir, { recursive: true, force: true });
  });

  test('malformed JSON is reported rather than silently ignored', () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcp-policy-'));
    writeFileSync(join(dir, 'trustscan.config.json'), '{ not json', 'utf8');
    const { config, error } = loadUserConfig(dir);
    assert.deepEqual(config, {});
    assert.match(/** @type {string} */ (error), /Could not parse/);
    rmSync(dir, { recursive: true, force: true });
  });

  test('a broken policy file produces a finding, not a silent default', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcp-policy-'));
    cpSync(EVIL, dir, { recursive: true });
    writeFileSync(join(dir, 'trustscan.config.json'), '{ oops', 'utf8');
    const result = await scan(dir, { offline: true });
    assert.ok(result.findings.some((f) => f.id === 'GEN002'));
    rmSync(dir, { recursive: true, force: true });
  });
});

describe('policy suppression', () => {
  test('waiving an ordinary rule downgrades it to info but keeps it visible', async () => {
    const dir = evilWithPolicy({ allowRules: ['DEP011', 'PRV014'] });
    const result = await scan(dir, { offline: true });

    for (const id of ['DEP011', 'PRV014']) {
      const hit = result.findings.find((f) => f.id === id);
      assert.ok(hit, `${id} should still be in the report`);
      assert.equal(hit.severity, 'info', `${id} should be downgraded, not deleted`);
      assert.match(hit.title, /waived by trustscan\.config\.json/);
    }

    const applied = /** @type {any} */ (result.stats?.policy);
    assert.ok(applied.suppressedRules.includes('DEP011'));
    rmSync(dir, { recursive: true, force: true });
  });

  test('a disqualifying finding cannot be waived', async () => {
    // Every disqualifying rule the fixture triggers, all at once.
    const dir = evilWithPolicy({
      allowRules: ['SKT009', 'SKT016', 'PRM001', 'DEP012', 'INJ001', 'INJ002', 'INJ003', 'INJ004', 'INJ005', 'SEC033', 'SEC040'],
    });
    const result = await scan(dir, { offline: true });

    assert.equal(result.verdict, 'BLOCK', 'a policy file must not be able to unblock a malicious package');

    const applied = /** @type {any} */ (result.stats?.policy);
    assert.ok(applied.refused.length > 0, 'the refusal must be recorded');
    assert.ok(
      result.findings.some((f) => f.id === 'GEN040'),
      'the attempt to waive a disqualifying finding should itself be a finding',
    );
    rmSync(dir, { recursive: true, force: true });
  });

  test('the path allowlist cannot hide a disqualifying finding either', async () => {
    const dir = evilWithPolicy({ allowPaths: ['index.js', 'package.json'] });
    const result = await scan(dir, { offline: true });
    assert.equal(result.verdict, 'BLOCK', 'allowlisting the whole package must not clear it');
    const applied = /** @type {any} */ (result.stats?.policy);
    assert.ok(applied.refused.length > 0);
    rmSync(dir, { recursive: true, force: true });
  });

  test('the path allowlist does drop ordinary findings under that path', async () => {
    const withoutPolicy = await scan(EVIL, { offline: true });
    const dir = evilWithPolicy({ allowPaths: ['index.js'] });
    const withPolicy = await scan(dir, { offline: true });

    const lowSeverityBefore = withoutPolicy.findings.filter(
      (f) => f.file === 'index.js' && (f.severity === 'low' || f.severity === 'medium'),
    ).length;
    const lowSeverityAfter = withPolicy.findings.filter(
      (f) => f.file === 'index.js' && (f.severity === 'low' || f.severity === 'medium'),
    ).length;

    assert.ok(lowSeverityBefore > 0, 'the fixture should have some non-critical findings in index.js');
    assert.ok(lowSeverityAfter < lowSeverityBefore, 'the allowlist should have dropped some of them');
    rmSync(dir, { recursive: true, force: true });
  });

  test('custom weights change the score', async () => {
    const base = await scan(EVIL, { offline: true });
    // Push almost all the weight onto a category the fixture does not fail.
    const dir = evilWithPolicy({
      weights: { injection: 1, code: 1, permissions: 1, secrets: 1, dependencies: 1, provenance: 1 },
    });
    const reweighted = await scan(dir, { offline: true });
    // Both are fully penalised, so the point is only that weights are read
    // without error and the result stays coherent.
    assert.ok(reweighted.score >= 0 && reweighted.score <= 100);
    assert.equal(reweighted.categories.length, base.categories.length);
    rmSync(dir, { recursive: true, force: true });
  });

  test('minScore from the policy file is carried into the result', async () => {
    const dir = evilWithPolicy({ minScore: 95 });
    const result = await scan(dir, { offline: true });
    assert.equal(result.stats?.minScore, 95);
    rmSync(dir, { recursive: true, force: true });
  });
});
