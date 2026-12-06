import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { score, countBySeverity, explainVerdict } from '../src/scoring.js';
import { finding } from '../src/types.js';

/**
 * @param {Partial<import('../src/types.js').Finding>} over
 */
function f(over) {
  return finding({
    id: over.id || 'TST001',
    category: over.category || 'code',
    severity: over.severity || 'medium',
    title: over.title || 'test finding',
    confidence: over.confidence ?? 0.9,
    instantBlock: over.instantBlock,
  });
}

describe('scoring', () => {
  test('a clean scan scores 100 and is TRUSTED', () => {
    const r = score({ findings: [] });
    assert.equal(r.score, 100);
    assert.equal(r.verdict, 'TRUSTED');
    assert.equal(r.confidence, 'high');
  });

  test('info findings never cost points', () => {
    const r = score({ findings: [f({ severity: 'info' }), f({ severity: 'info' })] });
    assert.equal(r.score, 100);
  });

  test('a critical finding moves the score hard', () => {
    const r = score({ findings: [f({ severity: 'critical', category: 'injection' })] });
    assert.ok(r.score < 80, `expected below 80, got ${r.score}`);
  });

  test('confidence scales the penalty', () => {
    const sure = score({ findings: [f({ severity: 'high', confidence: 1 })] }).score;
    const unsure = score({ findings: [f({ severity: 'high', confidence: 0.3 })] }).score;
    assert.ok(unsure > sure, 'a low-confidence finding should cost less');
  });

  test('penalties saturate per category instead of summing without limit', () => {
    const many = Array.from({ length: 30 }, (_, i) => f({ id: `T${i}`, severity: 'critical', category: 'code' }));
    const r = score({ findings: many });
    assert.ok(r.score >= 0, 'score must never go negative');
    const codeCat = r.categories.find((c) => c.category === 'code');
    assert.ok(codeCat);
    assert.ok(codeCat.penalty <= codeCat.max + 0.01, 'penalty must not exceed the category weight');
  });

  test('repeated findings of one severity have diminishing cost', () => {
    /** @param {number} n */
    const penaltyFor = (n) => {
      const findings = Array.from({ length: n }, (_, i) => f({ id: `T${i}`, severity: 'medium', category: 'code' }));
      const r = score({ findings });
      return /** @type {import('../src/types.js').CategoryScore} */ (
        r.categories.find((c) => c.category === 'code')
      ).penalty;
    };

    const p1 = penaltyFor(1);
    const p2 = penaltyFor(2);
    const p3 = penaltyFor(3);

    assert.ok(p2 > p1, 'more findings should cost more');
    // Compared on the raw category penalty rather than the rounded 0-100
    // score, where a half-point rounding step can mask the curve.
    assert.ok(p2 - p1 > p3 - p2, 'each additional finding should cost less than the last');
  });

  test('a disqualifying finding forces BLOCK regardless of score', () => {
    const r = score({
      findings: [f({ severity: 'critical', confidence: 0.95, instantBlock: true, category: 'secrets' })],
    });
    assert.equal(r.verdict, 'BLOCK');
    assert.equal(r.blockedBy.length, 1);
    assert.match(explainVerdict(r), /disqualifying/);
  });

  test('excluded categories are removed from the denominator, not passed', () => {
    const r = score({ findings: [], applicable: { dependencies: false, provenance: false } });

    const deps = r.categories.find((c) => c.category === 'dependencies');
    const prov = r.categories.find((c) => c.category === 'provenance');
    assert.equal(deps?.applicable, false);
    assert.equal(deps?.max, 0, 'an unchecked category must contribute no points');
    assert.equal(prov?.max, 0);

    const liveTotal = r.categories.filter((c) => c.applicable).reduce((s, c) => s + c.max, 0);
    assert.ok(Math.abs(liveTotal - 100) < 0.5, `live categories should total 100, got ${liveTotal}`);
    assert.equal(r.confidence, 'medium');
  });

  test('an unchecked category cannot earn points from a clean result', () => {
    // The specific failure mode this guards against: reporting a high score
    // that silently includes credit for a check that never ran.
    const withCheck = score({ findings: [], applicable: { dependencies: true } });
    const withoutCheck = score({ findings: [], applicable: { dependencies: false } });
    const depsWithout = withoutCheck.categories.find((c) => c.category === 'dependencies');
    assert.equal(depsWithout?.earned, 0);
    assert.equal(withCheck.score, withoutCheck.score, 'both are clean, so both are 100');
    assert.equal(withCheck.confidence, 'high');
    assert.equal(withoutCheck.confidence, 'medium', 'but confidence must drop');
  });

  test('limited coverage drops confidence to low', () => {
    const r = score({ findings: [], coverage: 'limited', applicable: { code: false, secrets: false, dependencies: false } });
    assert.equal(r.confidence, 'low');
  });

  test('limited coverage reweights onto the checks that can run', () => {
    const r = score({
      findings: [],
      coverage: 'limited',
      applicable: { code: false, secrets: false, dependencies: false },
    });
    const injection = r.categories.find((c) => c.category === 'injection');
    assert.ok(injection && injection.max > 40, 'injection should carry most of the weight in a limited scan');
  });

  test('a high-risk tier raises the bar above TRUSTED', () => {
    const findings = [f({ severity: 'medium', category: 'code' })];
    const low = score({ findings, tier: 'low' });
    const critical = score({ findings, tier: 'critical' });
    assert.equal(low.tierShortfall, undefined, 'a low tier should not raise the bar');
    if (critical.score < 90) {
      assert.ok(critical.tierShortfall, 'a critical tier should report a shortfall below 90');
      assert.equal(critical.verdict, 'CAUTION');
    }
  });

  test('verdict follows the score bands', () => {
    assert.equal(score({ findings: [] }).verdict, 'TRUSTED');

    // Wiping out one 20-point category lands exactly on 80, the TRUSTED floor.
    const atFloor = score({ findings: [f({ severity: 'critical', category: 'code', confidence: 1 })] });
    assert.equal(atFloor.score, 80);
    assert.equal(atFloor.verdict, 'TRUSTED', '80 is inclusive');

    // Two categories gone puts it in the caution band.
    const caution = score({
      findings: [
        f({ id: 'A', severity: 'critical', category: 'code', confidence: 1 }),
        f({ id: 'B', severity: 'critical', category: 'secrets', confidence: 1 }),
      ],
    });
    assert.ok(caution.score >= 50 && caution.score < 80, `expected the caution band, got ${caution.score}`);
    assert.equal(caution.verdict, 'CAUTION');

    // Enough damage across categories and it blocks on score alone, with no
    // disqualifying finding involved.
    const blocked = score({
      findings: [
        f({ id: 'A', severity: 'critical', category: 'injection', confidence: 1 }),
        f({ id: 'B', severity: 'critical', category: 'code', confidence: 1 }),
        f({ id: 'C', severity: 'critical', category: 'secrets', confidence: 1 }),
      ],
    });
    assert.ok(blocked.score < 50, `expected below 50, got ${blocked.score}`);
    assert.equal(blocked.verdict, 'BLOCK');
    assert.equal(blocked.blockedBy.length, 0, 'this BLOCK comes from the score, not a disqualifier');
  });

  test('category weights sum to 100', () => {
    const r = score({ findings: [] });
    const total = r.categories.reduce((s, c) => s + c.max, 0);
    assert.ok(Math.abs(total - 100) < 0.5, `got ${total}`);
  });
});

describe('countBySeverity', () => {
  test('counts each severity', () => {
    const counts = countBySeverity([
      f({ severity: 'critical' }),
      f({ severity: 'critical' }),
      f({ severity: 'low' }),
      f({ severity: 'info' }),
    ]);
    assert.equal(counts.critical, 2);
    assert.equal(counts.low, 1);
    assert.equal(counts.info, 1);
    assert.equal(counts.high, 0);
  });
});
