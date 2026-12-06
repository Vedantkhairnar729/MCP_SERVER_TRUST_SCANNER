/**
 * Self-contained HTML report.
 *
 * One file, no assets, no network, works offline and in both colour schemes.
 * Every scanned string is escaped on the way in — the report renders text that
 * came from a potentially hostile package, so the output must never be able to
 * execute it.
 */

import { THRESHOLDS } from '../config.js';

/**
 * @param {unknown} s
 */
function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Render invisible characters visibly, so a reader can see what the model saw.
 * @param {unknown} s
 */
function escReveal(s) {
  return esc(s)
    .replace(/[​-‏⁠-⁤﻿­]/g, (c) => `<span class="inv" title="U+${c.codePointAt(0)?.toString(16).toUpperCase()}">·</span>`)
    .replace(/[‪-‮⁦-⁩]/g, (c) => `<span class="inv" title="bidi U+${c.codePointAt(0)?.toString(16).toUpperCase()}">⇄</span>`)
    .replace(/[\u{E0000}-\u{E007F}]/gu, (c) => `<span class="inv" title="tag char U+${c.codePointAt(0)?.toString(16).toUpperCase()}">⌁</span>`);
}

const LABELS = {
  injection: 'Prompt injection',
  code: 'Code security',
  permissions: 'Permissions',
  secrets: 'Leaked secrets',
  dependencies: 'Dependencies',
  provenance: 'Publisher',
};

/**
 * @param {import('../types.js').ScanResult} result
 * @returns {string}
 */
export function toHtml(result) {
  const verdictClass = result.verdict.toLowerCase();
  const counts = /** @type {Record<string, number>} */ (result.stats?.severityCounts || {});
  const blockedBy = /** @type {string[]} */ (result.stats?.blockedBy || []);
  const shortfall = /** @type {any} */ (result.stats?.tierShortfall);

  const findings = result.findings.filter((f) => f.severity !== 'info');
  const infoFindings = result.findings.filter((f) => f.severity === 'info');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Trust Report — ${esc(result.target.name || result.target.raw)}</title>
<style>
  :root {
    --bg: #f7f8fa;
    --surface: #ffffff;
    --border: #e2e5ea;
    --text: #15181d;
    --muted: #5e6672;
    --faint: #8b929e;
    --accent: #2563eb;
    --critical: #b91c1c;
    --critical-bg: #fef2f2;
    --high: #c2410c;
    --high-bg: #fff7ed;
    --medium: #a16207;
    --medium-bg: #fefce8;
    --low: #1d4ed8;
    --low-bg: #eff6ff;
    --ok: #15803d;
    --ok-bg: #f0fdf4;
    --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  }
  @media (prefers-color-scheme: dark) {
    :root:not([data-theme="light"]) {
      --bg: #0f1115;
      --surface: #171a20;
      --border: #272b33;
      --text: #e6e8ec;
      --muted: #9aa2af;
      --faint: #6b7280;
      --accent: #60a5fa;
      --critical: #f87171;
      --critical-bg: #2a1416;
      --high: #fb923c;
      --high-bg: #2a1a10;
      --medium: #fbbf24;
      --medium-bg: #26200d;
      --low: #93c5fd;
      --low-bg: #121c2e;
      --ok: #4ade80;
      --ok-bg: #0f2318;
    }
  }
  :root[data-theme="dark"] {
    --bg: #0f1115; --surface: #171a20; --border: #272b33; --text: #e6e8ec;
    --muted: #9aa2af; --faint: #6b7280; --accent: #60a5fa;
    --critical: #f87171; --critical-bg: #2a1416; --high: #fb923c; --high-bg: #2a1a10;
    --medium: #fbbf24; --medium-bg: #26200d; --low: #93c5fd; --low-bg: #121c2e;
    --ok: #4ade80; --ok-bg: #0f2318;
  }

  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 0 16px 64px;
    background: var(--bg); color: var(--text);
    font: 15px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }
  .wrap { max-width: 920px; margin: 0 auto; }
  header { padding: 40px 0 24px; }
  h1 { font-size: 1.35rem; margin: 0 0 4px; letter-spacing: -0.01em; }
  .sub { color: var(--muted); font-size: 0.875rem; }

  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 24px; margin-bottom: 20px;
  }

  .hero { display: flex; flex-wrap: wrap; gap: 28px; align-items: center; }
  .score { font-size: 3.5rem; font-weight: 650; line-height: 1; letter-spacing: -0.03em; }
  .score small { font-size: 1.1rem; color: var(--faint); font-weight: 400; }
  .score.trusted { color: var(--ok); }
  .score.caution { color: var(--medium); }
  .score.block   { color: var(--critical); }

  .badge {
    display: inline-block; padding: 6px 14px; border-radius: 999px;
    font-size: 0.8rem; font-weight: 650; letter-spacing: 0.04em;
  }
  .badge.trusted { background: var(--ok-bg); color: var(--ok); }
  .badge.caution { background: var(--medium-bg); color: var(--medium); }
  .badge.block   { background: var(--critical-bg); color: var(--critical); }

  .meta { display: grid; grid-template-columns: auto 1fr; gap: 6px 18px; font-size: 0.875rem; }
  .meta dt { color: var(--faint); }
  .meta dd { margin: 0; font-family: var(--mono); font-size: 0.82rem; word-break: break-all; }

  .alert { border-left: 3px solid var(--critical); background: var(--critical-bg);
           padding: 14px 18px; border-radius: 0 8px 8px 0; margin: 16px 0; }
  .alert.warn { border-color: var(--medium); background: var(--medium-bg); }
  .alert strong { color: inherit; }

  h2 { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.08em;
       color: var(--faint); margin: 0 0 16px; font-weight: 650; }

  .cat { display: grid; grid-template-columns: 150px 1fr 80px; gap: 14px;
         align-items: center; padding: 8px 0; font-size: 0.875rem; }
  .cat.excluded { color: var(--faint); }
  .track { height: 7px; background: var(--border); border-radius: 4px; overflow: hidden; }
  .fill { height: 100%; border-radius: 4px; }
  .fill.good { background: var(--ok); }
  .fill.mid  { background: var(--medium); }
  .fill.bad  { background: var(--critical); }
  .num { text-align: right; font-family: var(--mono); font-size: 0.8rem; color: var(--muted); }

  .finding { border: 1px solid var(--border); border-left-width: 3px;
             border-radius: 0 8px 8px 0; padding: 16px 18px; margin-bottom: 12px; }
  .finding.critical { border-left-color: var(--critical); background: var(--critical-bg); }
  .finding.high     { border-left-color: var(--high);     background: var(--high-bg); }
  .finding.medium   { border-left-color: var(--medium);   background: var(--medium-bg); }
  .finding.low      { border-left-color: var(--low);      background: var(--low-bg); }

  .ftop { display: flex; flex-wrap: wrap; gap: 10px; align-items: baseline; margin-bottom: 6px; }
  .sev { font-size: 0.68rem; font-weight: 700; letter-spacing: 0.06em;
         padding: 2px 7px; border-radius: 4px; text-transform: uppercase; }
  .sev.critical { background: var(--critical); color: #fff; }
  .sev.high     { background: var(--high);     color: #fff; }
  .sev.medium   { background: var(--medium);   color: #fff; }
  .sev.low      { background: var(--low);      color: #fff; }
  .rid { font-family: var(--mono); font-size: 0.72rem; color: var(--faint); }
  .ftitle { font-weight: 600; flex: 1 1 100%; }
  .floc { font-family: var(--mono); font-size: 0.78rem; color: var(--accent); }
  .fdetail { font-size: 0.875rem; color: var(--muted); margin: 8px 0 0; white-space: pre-wrap; }
  .fev { font-family: var(--mono); font-size: 0.78rem; background: var(--bg);
         border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px;
         margin: 10px 0 0; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
  .frec { font-size: 0.875rem; margin: 10px 0 0; }
  .frec::before { content: "➜ "; color: var(--accent); font-weight: 700; }
  .conf { font-size: 0.72rem; color: var(--faint); margin-top: 8px; font-family: var(--mono); }
  .inv { color: var(--critical); background: var(--critical-bg);
         outline: 1px solid var(--critical); border-radius: 2px; padding: 0 1px; }

  .chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip { font-family: var(--mono); font-size: 0.76rem; background: var(--bg);
          border: 1px solid var(--border); border-radius: 5px; padding: 3px 8px; }
  .chip.write { border-color: var(--high); color: var(--high); }

  table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--faint); font-weight: 600; font-size: 0.75rem;
       text-transform: uppercase; letter-spacing: 0.05em; }
  td.mono { font-family: var(--mono); font-size: 0.78rem; }

  details { margin-top: 12px; }
  summary { cursor: pointer; font-size: 0.85rem; color: var(--accent); }
  footer { color: var(--faint); font-size: 0.78rem; text-align: center; padding: 24px 0; }
  ul.notes { margin: 0; padding-left: 20px; font-size: 0.875rem; color: var(--muted); }
  ul.notes li { margin-bottom: 8px; }

  @media (max-width: 620px) {
    .cat { grid-template-columns: 110px 1fr 64px; gap: 10px; font-size: 0.8rem; }
    .score { font-size: 2.75rem; }
    header { padding: 28px 0 18px; }
  }
</style>
</head>
<body>
<div class="wrap">

<header>
  <h1>MCP Server Trust Report</h1>
  <div class="sub">${esc(result.target.name || result.target.raw)}${result.target.version ? ' @ ' + esc(result.target.version) : ''} · scanned ${esc(result.scannedAt.replace('T', ' ').slice(0, 19))} UTC</div>
</header>

<div class="card">
  <div class="hero">
    <div>
      <div class="score ${verdictClass}">${result.score}<small>/100</small></div>
      <div style="margin-top:10px"><span class="badge ${verdictClass}">${esc(result.verdict)}</span></div>
    </div>
    <dl class="meta">
      <dt>Target</dt><dd>${esc(result.target.raw)}</dd>
      <dt>Kind</dt><dd>${esc(result.target.kind)}${result.target.sourceAvailable ? '' : ' (no source)'}</dd>
      ${result.target.repoUrl ? `<dt>Repository</dt><dd>${esc(result.target.repoUrl)}</dd>` : ''}
      <dt>Coverage</dt><dd>${esc(result.coverage)}</dd>
      <dt>Confidence</dt><dd>${esc(result.confidence || 'unknown')}</dd>
      ${result.fingerprint ? `<dt>Fingerprint</dt><dd>${esc(result.fingerprint)}</dd>` : ''}
    </dl>
  </div>

  ${
    blockedBy.length
      ? `<div class="alert"><strong>Disqualified.</strong> ${blockedBy.length} finding(s) block this server regardless of its numeric score: <span class="rid">${esc(blockedBy.join(', '))}</span>. A score is for comparing shades of grey; a confirmed attack is not one of them.</div>`
      : ''
  }
  ${
    result.coverage === 'limited'
      ? `<div class="alert warn"><strong>Limited scan.</strong> Source code was not available, so code, secret and dependency checks did not run. Those categories were excluded from the score rather than counted as passing — this number is not comparable to a full scan.</div>`
      : ''
  }
  ${
    shortfall
      ? `<div class="alert warn"><strong>Policy shortfall.</strong> This is a <strong>${esc(shortfall.tier)}-risk</strong> server, which requires a minimum score of ${shortfall.required}. It scored ${result.score}.</div>`
      : ''
  }
</div>

<div class="card">
  <h2>Score breakdown</h2>
  ${result.categories
    .map((c) => {
      const label = LABELS[/** @type {keyof typeof LABELS} */ (c.category)] || c.category;
      if (!c.applicable) {
        return `<div class="cat excluded"><div>${esc(label)}</div><div class="track"></div><div class="num">excluded</div></div>`;
      }
      const ratio = c.max > 0 ? c.earned / c.max : 0;
      const cls = ratio >= 0.85 ? 'good' : ratio >= 0.5 ? 'mid' : 'bad';
      return `<div class="cat"><div>${esc(label)}</div><div class="track"><div class="fill ${cls}" style="width:${(ratio * 100).toFixed(1)}%"></div></div><div class="num">${c.earned.toFixed(1)}/${c.max.toFixed(0)}</div></div>`;
    })
    .join('\n  ')}
  ${
    result.categories.some((c) => !c.applicable)
      ? `<p class="fdetail" style="margin-top:16px">Excluded categories were removed from the denominator and the rest reweighted to total 100. A check that did not run never contributes points.</p>`
      : ''
  }
</div>

${
  result.drift?.changed
    ? `<div class="card">
  <h2>Drift detected</h2>
  <div class="alert"><strong>The tool surface changed since the last approved scan.</strong>
  Baseline recorded ${esc(result.drift.previousScannedAt?.slice(0, 10) || 'unknown')} as <span class="rid">${esc(result.drift.previousFingerprint?.slice(0, 24) || '')}…</span>.
  This is the check that catches a rug pull: a package approved in one form and now running in another.</div>
  <table>
    <tr><th>Change</th><th>Tool</th><th>Detail</th></tr>
    ${result.drift.added.map((n) => `<tr><td>added</td><td class="mono">${esc(n)}</td><td>New tool exposed to the model after approval</td></tr>`).join('')}
    ${result.drift.removed.map((n) => `<tr><td>removed</td><td class="mono">${esc(n)}</td><td>Tool no longer present</td></tr>`).join('')}
    ${result.drift.modified
      .map(
        (m) =>
          `<tr><td>modified</td><td class="mono">${esc(m.name)}</td><td>${esc(m.field)} changed</td></tr>`,
      )
      .join('')}
  </table>
</div>`
    : ''
}

<div class="card">
  <h2>Findings — ${counts.critical || 0} critical · ${counts.high || 0} high · ${counts.medium || 0} medium · ${counts.low || 0} low</h2>
  ${
    findings.length
      ? findings.map(renderFinding).join('\n  ')
      : '<p class="fdetail">No findings above info level.</p>'
  }
  ${
    infoFindings.length
      ? `<details><summary>${infoFindings.length} informational note(s)</summary>${infoFindings
          .map(
            (f) =>
              `<div class="finding" style="border-left-color:var(--border)"><div class="ftop"><span class="rid">${esc(f.id)}</span><span class="ftitle">${esc(f.title)}</span></div>${f.detail ? `<p class="fdetail">${esc(f.detail)}</p>` : ''}</div>`,
          )
          .join('')}</details>`
      : ''
  }
</div>

${
  result.tools.length
    ? `<div class="card">
  <h2>Tools discovered (${result.tools.length})</h2>
  <div class="chips">
    ${result.tools
      .map((t) => {
        const write = /\b(write|create|update|delete|remove|send|post|push|exec|run|drop|pay|refund)\b/i.test(t.name);
        return `<span class="chip${write ? ' write' : ''}" title="${esc((t.description || '').slice(0, 200))}">${esc(t.name)}</span>`;
      })
      .join('\n    ')}
  </div>
  <details>
    <summary>Full tool metadata, with invisible characters revealed</summary>
    <table>
      <tr><th>Tool</th><th>Description as the model receives it</th></tr>
      ${result.tools
        .map(
          (t) =>
            `<tr><td class="mono">${esc(t.name)}</td><td class="mono">${escReveal(t.description || '—')}</td></tr>`,
        )
        .join('\n      ')}
    </table>
    <p class="fdetail">Highlighted marks are characters that render as nothing in a normal client but are read by the model.</p>
  </details>
</div>`
    : ''
}

${
  result.target.notes.length
    ? `<div class="card">
  <h2>Scan notes</h2>
  <ul class="notes">${result.target.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>
</div>`
    : ''
}

<footer>
  mcp-trust-scanner v${esc(result.scannerVersion)} ·
  thresholds: trusted ≥ ${THRESHOLDS.trusted}, caution ≥ ${THRESHOLDS.caution} ·
  this report contains text from the scanned package, rendered as data
</footer>

</div>
</body>
</html>`;
}

/**
 * @param {import('../types.js').Finding} f
 */
function renderFinding(f) {
  return `<div class="finding ${f.severity}">
    <div class="ftop">
      <span class="sev ${f.severity}">${esc(f.severity)}</span>
      <span class="rid">${esc(f.id)}</span>
      ${f.instantBlock ? '<span class="sev critical">disqualifying</span>' : ''}
      <span class="ftitle">${esc(f.title)}</span>
    </div>
    ${f.file ? `<div class="floc">${esc(f.file)}${f.line ? ':' + f.line : ''}</div>` : ''}
    ${f.evidence ? `<div class="fev">${escReveal(f.evidence)}</div>` : ''}
    ${f.detail ? `<p class="fdetail">${esc(f.detail)}</p>` : ''}
    ${f.recommendation ? `<p class="frec">${esc(f.recommendation)}</p>` : ''}
    <div class="conf">confidence ${(f.confidence * 100).toFixed(0)}% · category ${esc(f.category)}</div>
  </div>`;
}

/**
 * Multi-server HTML report for `audit-config`.
 *
 * @param {{ label: string, result: import('../types.js').ScanResult }[]} entries
 * @returns {string}
 */
export function toHtmlSummary(entries) {
  const blocked = entries.filter((e) => e.result.verdict === 'BLOCK').length;
  const caution = entries.filter((e) => e.result.verdict === 'CAUTION').length;
  const trusted = entries.filter((e) => e.result.verdict === 'TRUSTED').length;

  const posture = blocked > 0 ? 'AT RISK' : caution > 0 ? 'NEEDS REVIEW' : 'OK';
  const postureClass = blocked > 0 ? 'block' : caution > 0 ? 'caution' : 'trusted';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCP Config Audit</title>
<style>
  :root { --bg:#f7f8fa; --surface:#fff; --border:#e2e5ea; --text:#15181d; --muted:#5e6672;
          --faint:#8b929e; --ok:#15803d; --medium:#a16207; --critical:#b91c1c;
          --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  @media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
    --bg:#0f1115; --surface:#171a20; --border:#272b33; --text:#e6e8ec; --muted:#9aa2af;
    --faint:#6b7280; --ok:#4ade80; --medium:#fbbf24; --critical:#f87171; } }
  * { box-sizing: border-box; }
  body { margin:0; padding:0 16px 64px; background:var(--bg); color:var(--text);
         font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
  .wrap { max-width:920px; margin:0 auto; }
  header { padding:40px 0 20px; }
  h1 { font-size:1.35rem; margin:0 0 4px; }
  .sub { color:var(--muted); font-size:0.875rem; }
  .card { background:var(--surface); border:1px solid var(--border); border-radius:12px;
          padding:24px; margin-bottom:20px; }
  .posture { font-size:2rem; font-weight:650; letter-spacing:-0.02em; }
  .posture.trusted { color:var(--ok); } .posture.caution { color:var(--medium); }
  .posture.block { color:var(--critical); }
  table { width:100%; border-collapse:collapse; font-size:0.875rem; }
  th,td { text-align:left; padding:10px; border-bottom:1px solid var(--border); }
  th { color:var(--faint); font-size:0.75rem; text-transform:uppercase; letter-spacing:0.05em; }
  td.score { font-family:var(--mono); font-weight:650; text-align:right; }
  .v { font-size:0.7rem; font-weight:700; padding:2px 7px; border-radius:4px; }
  .v.TRUSTED { background:var(--ok); color:#fff; } .v.CAUTION { background:var(--medium); color:#fff; }
  .v.BLOCK { background:var(--critical); color:#fff; }
  td.mono { font-family:var(--mono); font-size:0.8rem; }
  .issue { color:var(--muted); font-size:0.82rem; }
  footer { color:var(--faint); font-size:0.78rem; text-align:center; padding:24px 0; }
  @media (max-width:620px) { th:nth-child(4), td:nth-child(4) { display:none; } }
</style>
</head>
<body>
<div class="wrap">
<header>
  <h1>MCP Configuration Audit</h1>
  <div class="sub">${entries.length} server(s) scanned · ${new Date().toISOString().slice(0, 19).replace('T', ' ')} UTC</div>
</header>

<div class="card">
  <div class="posture ${postureClass}">${posture}</div>
  <div class="sub">${trusted} trusted · ${caution} caution · ${blocked} blocked</div>
</div>

<div class="card">
  <table>
    <tr><th>Server</th><th>Verdict</th><th style="text-align:right">Score</th><th>Top issue</th></tr>
    ${entries
      .slice()
      .sort((a, b) => a.result.score - b.result.score)
      .map((e) => {
        const top = e.result.findings.find((f) => f.severity === 'critical' || f.severity === 'high');
        return `<tr>
      <td class="mono">${esc(e.label)}</td>
      <td><span class="v ${esc(e.result.verdict)}">${esc(e.result.verdict)}</span></td>
      <td class="score">${e.result.score}</td>
      <td class="issue">${esc(top ? top.title : '—')}</td>
    </tr>`;
      })
      .join('\n    ')}
  </table>
</div>

<footer>mcp-trust-scanner · run <span style="font-family:var(--mono)">trustscan scan &lt;server&gt;</span> for a full per-server report</footer>
</div>
</body>
</html>`;
}
