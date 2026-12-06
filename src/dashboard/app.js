/* Frontend controller for the MCP Server Trust Scanner Dashboard. */

const CATEGORY_LABELS = {
  injection: 'Prompt injection',
  code: 'Code security',
  permissions: 'Permissions',
  secrets: 'Leaked secrets',
  dependencies: 'Dependencies',
  provenance: 'Publisher',
};

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const state = {
  overview: null,
  rules: null,
  currentScan: null,
  currentIdentityKey: null,
  currentAudit: null,
  activeStream: null,
};

const $ = (id) => document.getElementById(id);

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escReveal(value) {
  return esc(value)
    .replace(/[\u200B-\u200F\u2060-\u2064\uFEFF\u00AD]/g, (c) => {
      const hex = c.codePointAt(0).toString(16).toUpperCase();
      return `<span class="inv-char" title="Invisible char U+${hex}">U+${hex}</span>`;
    })
    .replace(/[\u202A-\u202E\u2066-\u2069]/g, (c) => {
      const hex = c.codePointAt(0).toString(16).toUpperCase();
      return `<span class="inv-char" title="Bidi override U+${hex}">⇄U+${hex}</span>`;
    })
    .replace(/[\u{E0000}-\u{E007F}]/gu, (c) => {
      const hex = c.codePointAt(0).toString(16).toUpperCase();
      return `<span class="inv-char" title="Tag char U+${hex}">⌁U+${hex}</span>`;
    });
}

function toast(message, kind = 'info') {
  const wrap = $('toastContainer');
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = message;
  wrap.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function apiJson(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

/* ------------------------------------------------------------------ Tabs */
function initTabs() {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.tab;
      switchTab(tab);
    });
  });
}

function switchTab(tab) {
  document.querySelectorAll('.tab-btn').forEach((b) => {
    const active = b.dataset.tab === tab;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `tab-${tab}`);
  });
  if (tab === 'registry') loadRegistry();
}

/* ----------------------------------------------------------------- Theme */
function initTheme() {
  const btn = $('themeToggle');
  const apply = (theme) => {
    document.documentElement.setAttribute('data-theme', theme);
    btn.textContent = theme === 'dark' ? 'Light' : 'Dark';
    localStorage.setItem('mcp-trust-theme', theme);
  };
  const saved = localStorage.getItem('mcp-trust-theme');
  if (saved === 'light' || saved === 'dark') apply(saved);
  btn.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme') || 'dark';
    apply(cur === 'dark' ? 'light' : 'dark');
  });
}

/* -------------------------------------------------------------- Overview */
async function loadOverview() {
  const data = await apiJson('/api/overview');
  state.overview = data;

  $('brandMeta').textContent = `v${data.version} · Zero-dependency MCP security analyzer`;
  $('backendBadge').textContent = `registry: ${data.registry.backend} (${data.registry.records.length})`;

  renderPresets(data.presets);
  renderArchitectureTables(data);
  renderRegistryTable(data.registry);
}

function renderPresets(presets) {
  const list = $('presetsList');
  list.innerHTML = '';
  for (const p of presets.servers) {
    if (!p.available) continue;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'preset-btn';
    btn.dataset.preset = p.id;
    btn.title = p.description;
    btn.innerHTML = `<span>${esc(p.label)}</span><span class="preset-tag">${esc(p.badge)}</span>`;
    btn.addEventListener('click', () => {
      $('targetInput').value = p.target;
      $('launchInput').value = '';
      $('optProbe').checked = p.probe;
      $('optOffline').checked = p.offline;
      $('optNoRecord').checked = false;
      runScanStream();
    });
    list.appendChild(btn);
  }
}

/* -------------------------------------------------------------- Pipeline */
function resetPipeline() {
  document.querySelectorAll('#pipelineGrid .stage-step').forEach((el) => {
    el.classList.remove('active', 'done', 'error');
  });
  const log = $('progressLog');
  log.innerHTML = '';
  log.hidden = false;
}

function setPipelineStage(stageNum, message) {
  $('pipelineStatus').textContent = message;
  document.querySelectorAll('#pipelineGrid .stage-step').forEach((el) => {
    const num = Number(el.dataset.stage);
    el.classList.remove('active', 'error');
    if (num < stageNum) el.classList.add('done');
    else if (num === stageNum) el.classList.add('active');
  });

  const log = $('progressLog');
  const line = document.createElement('div');
  line.textContent = `[stage ${stageNum}] ${message}`;
  log.appendChild(line);
  log.scrollTop = log.scrollHeight;
}

function finishPipeline(ok, message) {
  $('pipelineStatus').textContent = message;
  document.querySelectorAll('#pipelineGrid .stage-step').forEach((el) => {
    el.classList.remove('active');
    el.classList.add(ok ? 'done' : 'error');
  });
}

/* ----------------------------------------------------------- Scan Runner */
function runScanStream(overrides = null) {
  const target = (overrides?.target ?? $('targetInput').value).trim();
  if (!target) {
    toast('Enter a target path, package, GitHub repo, or URL.', 'error');
    return;
  }

  const probe = overrides?.probe ?? $('optProbe').checked;
  const offline = overrides?.offline ?? $('optOffline').checked;
  const noRecord = overrides?.noRecord ?? $('optNoRecord').checked;
  const launch = (overrides?.launch ?? $('launchInput').value).trim();

  if (state.activeStream) {
    state.activeStream.close();
    state.activeStream = null;
  }

  const submitBtn = $('scanSubmitBtn');
  submitBtn.disabled = true;
  submitBtn.textContent = 'Scanning…';

  resetPipeline();
  setPipelineStage(1, `Starting scan for ${target}`);

  const params = new URLSearchParams({
    target,
    probe: String(probe),
    offline: String(offline),
    noRecord: String(noRecord),
  });
  if (launch) params.set('launch', launch);

  const es = new EventSource(`/api/scan/stream?${params.toString()}`);
  state.activeStream = es;

  es.addEventListener('progress', (ev) => {
    const data = JSON.parse(ev.data);
    setPipelineStage(data.stage, data.message);
  });

  es.addEventListener('result', (ev) => {
    const data = JSON.parse(ev.data);
    es.close();
    state.activeStream = null;
    submitBtn.disabled = false;
    submitBtn.textContent = 'Run Trust Scan';

    state.currentScan = data.result;
    state.currentIdentityKey = data.identityKey;
    finishPipeline(
      true,
      `Completed: ${data.result.score}/100 ${data.result.verdict} (${data.result.findings.length} findings)`,
    );
    renderScanResult(data.result);
    if (!noRecord) loadOverview().catch(() => {});
  });

  es.addEventListener('scan_error', (ev) => {
    const data = JSON.parse(ev.data);
    es.close();
    state.activeStream = null;
    submitBtn.disabled = false;
    submitBtn.textContent = 'Run Trust Scan';
    finishPipeline(false, `Error: ${data.error}`);
    toast(data.error, 'error');
  });

  es.onerror = () => {
    if (state.activeStream) {
      es.close();
      state.activeStream = null;
      submitBtn.disabled = false;
      submitBtn.textContent = 'Run Trust Scan';
      finishPipeline(false, 'Connection closed during scan');
    }
  };
}

/* -------------------------------------------------------- Render Results */
function renderScanResult(result) {
  $('scanResultEmpty').hidden = true;
  $('scanResultArea').hidden = false;

  const verdictClass = result.verdict.toLowerCase();
  const score = Number(result.score || 0);
  const circumference = 314.16;
  const offset = circumference - (Math.max(0, Math.min(100, score)) / 100) * circumference;

  const gauge = $('scoreGaugeCircle');
  gauge.style.strokeDashoffset = String(offset);
  gauge.style.stroke =
    verdictClass === 'trusted' ? 'var(--ok)' : verdictClass === 'caution' ? 'var(--warn)' : 'var(--crit)';

  $('heroScore').textContent = String(score);

  const badge = $('heroVerdict');
  badge.textContent = result.verdict;
  badge.className = `verdict-badge ${verdictClass}`;

  const label = result.target?.name || result.target?.raw || 'unknown';
  $('heroTargetName').textContent = result.target?.version ? `${label} @ ${result.target.version}` : label;
  $('heroScannedMeta').textContent = `Scanned ${result.scannedAt.replace('T', ' ').slice(0, 19)} UTC · Scanner v${result.scannerVersion}`;

  const metaRows = [
    ['Target', result.target?.raw || '—'],
    ['Kind', `${result.target?.kind || 'unknown'}${result.target?.sourceAvailable ? '' : ' (no source)'}`],
    ['Coverage', `${result.coverage} · confidence ${result.confidence || 'unknown'}`],
    ['Identity Key', state.currentIdentityKey || '—'],
  ];
  if (result.target?.repoUrl) metaRows.push(['Repository', result.target.repoUrl]);
  if (result.fingerprint) metaRows.push(['Tool Fingerprint', result.fingerprint]);

  $('heroMetaGrid').innerHTML = metaRows
    .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`)
    .join('');

  $('btnApproveResult').disabled = !(result.tools && result.tools.length > 0);

  // Banners
  const banners = [];
  const blockedBy = result.stats?.blockedBy || [];
  if (blockedBy.length) {
    banners.push(
      `<div class="alert-banner crit"><strong>Disqualified:</strong> ${blockedBy.length} finding(s) force <code>BLOCK</code> regardless of numeric score (<span class="mono">${esc(blockedBy.join(', '))}</span>). Confirmed attacks cannot be averaged away or waived by policy.</div>`,
    );
  }
  if (result.coverage === 'limited') {
    banners.push(
      `<div class="alert-banner warn"><strong>Limited Scan:</strong> Source code was unavailable. Code, secret, and dependency categories were excluded from the denominator and remaining weights renormalized to 100.</div>`,
    );
  }
  if (result.stats?.tierShortfall) {
    const sf = result.stats.tierShortfall;
    banners.push(
      `<div class="alert-banner warn"><strong>Policy Shortfall:</strong> Classified as <strong>${esc(sf.tier)}-risk</strong> (requires score ≥ ${esc(sf.required)}), scored ${esc(result.score)}.</div>`,
    );
  }
  if (result.stats?.offline) {
    banners.push(
      `<div class="alert-banner warn"><strong>Offline Mode:</strong> Network checks (OSV vulnerability query &amp; GitHub provenance) were skipped.</div>`,
    );
  }
  $('heroBanners').innerHTML = banners.join('');

  // Categories
  $('coverageHint').textContent = result.coverage === 'limited' ? 'Limited weights active' : 'Full weights (sum 100)';
  $('categoryBars').innerHTML = (result.categories || [])
    .map((c) => {
      const name = CATEGORY_LABELS[c.category] || c.category;
      if (!c.applicable) {
        return `<div class="cat-row excluded"><div>${esc(name)}</div><div class="cat-track"></div><div class="cat-num">excluded</div></div>`;
      }
      const ratio = c.max > 0 ? c.earned / c.max : 0;
      const cls = ratio >= 0.85 ? 'good' : ratio >= 0.5 ? 'mid' : 'bad';
      return `
        <div class="cat-row">
          <div>${esc(name)}</div>
          <div class="cat-track"><div class="cat-fill ${cls}" style="width:${(ratio * 100).toFixed(1)}%"></div></div>
          <div class="cat-num">${c.earned.toFixed(1)}/${c.max.toFixed(0)}</div>
        </div>
      `;
    })
    .join('');

  // Permissions
  const perm = result.stats?.permissions || {};
  $('riskTierPill').textContent = `tier: ${perm.tier || 'unknown'}`;
  const expected = perm.expected || [];
  const observed = perm.observed || [];
  const unexpected = new Set(perm.unexpected || []);

  $('permissionsPanel').innerHTML = `
    <div class="perm-block">
      <div class="perm-label">Declared Purpose</div>
      <div class="chip-list"><span class="chip">${esc(perm.purposeKnown ? 'inferred from package/tools' : 'unspecified')}</span></div>
    </div>
    <div class="perm-block">
      <div class="perm-label">Expected Capabilities (${expected.length})</div>
      <div class="chip-list">${
        expected.length
          ? expected.map((c) => `<span class="chip expected">${esc(c)}</span>`).join('')
          : '<span class="muted-small">None required</span>'
      }</div>
    </div>
    <div class="perm-block">
      <div class="perm-label">Observed Capabilities (${observed.length})</div>
      <div class="chip-list">${
        observed.length
          ? observed
              .map((c) => `<span class="chip ${unexpected.has(c) ? 'unexpected' : ''}">${esc(c)}${unexpected.has(c) ? ' !' : ''}</span>`)
              .join('')
          : '<span class="muted-small">None detected in source or tool names</span>'
      }</div>
    </div>
  `;

  // Drift
  if (result.drift?.changed) {
    $('driftCard').hidden = false;
    const d = result.drift;
    const rows = [
      ...d.added.map((n) => `<tr><td>added</td><td class="mono">${esc(n)}</td><td>New tool exposed after approval</td></tr>`),
      ...d.removed.map((n) => `<tr><td>removed</td><td class="mono">${esc(n)}</td><td>Tool removed since approval</td></tr>`),
      ...d.modified.map((m) => `<tr><td>modified</td><td class="mono">${esc(m.name)}</td><td>${esc(m.field)} changed</td></tr>`),
    ];
    $('driftPanel').innerHTML = `
      <p class="muted-small">Baseline from <span class="mono">${esc((d.previousScannedAt || '').slice(0, 19))}</span> (<span class="mono">${esc((d.previousFingerprint || '').slice(0, 28))}…</span>) changed.</p>
      <div class="table-scroll">
        <table class="data-table">
          <thead><tr><th>Change</th><th>Tool</th><th>Detail</th></tr></thead>
          <tbody>${rows.join('')}</tbody>
        </table>
      </div>
    `;
  } else {
    $('driftCard').hidden = true;
  }

  // Findings summary pills
  const counts = result.stats?.severityCounts || {};
  $('severitySummary').innerHTML = ['critical', 'high', 'medium', 'low', 'info']
    .map((sev) => `<span class="sev-pill ${sev}">${counts[sev] || 0} ${sev}</span>`)
    .join('');

  renderFilteredFindings();

  // Tools
  if (result.tools && result.tools.length) {
    $('toolsCard').hidden = false;
    $('toolsCount').textContent = String(result.tools.length);
    $('toolChips').innerHTML = result.tools
      .map((t) => {
        const write = /\b(write|create|update|delete|remove|send|post|push|exec|run|drop|pay|refund)\b/i.test(t.name);
        return `<span class="chip ${write ? 'write' : ''}">${esc(t.name)}</span>`;
      })
      .join('');

    $('toolsTable').querySelector('tbody').innerHTML = result.tools
      .map(
        (t) => `
        <tr>
          <td class="mono">${esc(t.name)}</td>
          <td class="mono">${escReveal(t.description || '—')}</td>
          <td><details><summary>Schema</summary><pre class="finding-evidence">${esc(JSON.stringify(t.inputSchema || {}, null, 2))}</pre></details></td>
        </tr>`,
      )
      .join('');
  } else {
    $('toolsCard').hidden = true;
  }

  // Notes
  const notes = result.target?.notes || [];
  if (notes.length) {
    $('notesCard').hidden = false;
    $('notesList').innerHTML = notes.map((n) => `<li>${esc(n)}</li>`).join('');
  } else {
    $('notesCard').hidden = true;
  }
}

function renderFilteredFindings() {
  const result = state.currentScan;
  if (!result) return;

  const search = $('findingSearch').value.trim().toLowerCase();
  const sevFilter = $('findingSeverityFilter').value;
  const catFilter = $('findingCategoryFilter').value;

  const list = (result.findings || []).filter((f) => {
    if (sevFilter === 'all' && f.severity === 'info') return false;
    if (sevFilter === 'critical' && f.severity !== 'critical') return false;
    if (sevFilter === 'high' && SEVERITY_RANK[f.severity] > SEVERITY_RANK.high) return false;
    if (sevFilter === 'medium' && SEVERITY_RANK[f.severity] > SEVERITY_RANK.medium) return false;
    if (sevFilter === 'low' && f.severity !== 'low') return false;
    if (sevFilter === 'info' && f.severity !== 'info') return false;

    if (catFilter !== 'all' && f.category !== catFilter) return false;

    if (search) {
      const hay = `${f.id} ${f.title} ${f.detail || ''} ${f.file || ''} ${f.evidence || ''} ${f.category}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  const container = $('findingsList');
  if (!list.length) {
    container.innerHTML = '<p class="muted-small">No findings match the current filter.</p>';
    return;
  }

  container.innerHTML = list
    .map(
      (f) => `
      <div class="finding-card ${esc(f.severity)}">
        <div class="finding-top">
          <span class="sev-tag ${esc(f.severity)}">${esc(f.severity)}</span>
          <span class="rule-id">${esc(f.id)}</span>
          ${f.instantBlock ? '<span class="sev-tag critical">DISQUALIFYING</span>' : ''}
          <span class="muted-small">${esc(CATEGORY_LABELS[f.category] || f.category)}</span>
        </div>
        <div class="finding-title">${esc(f.title)}</div>
        ${f.file ? `<div class="finding-loc">${esc(f.file)}${f.line ? ':' + esc(f.line) : ''}</div>` : ''}
        ${f.evidence ? `<div class="finding-evidence">${escReveal(f.evidence)}</div>` : ''}
        ${f.detail ? `<p class="finding-detail">${esc(f.detail)}</p>` : ''}
        ${f.recommendation ? `<p class="finding-rec"><strong>Fix:</strong> ${esc(f.recommendation)}</p>` : ''}
        <div class="finding-meta">confidence ${(Number(f.confidence || 0) * 100).toFixed(0)}% · category ${esc(f.category)}</div>
      </div>`,
    )
    .join('');
}

/* ---------------------------------------------------------------- Export */
async function exportReport(format) {
  if (!state.currentScan) return;
  try {
    const res = await fetch('/api/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format, result: state.currentScan }),
    });
    const text = await res.text();
    if (!res.ok) throw new Error('Export failed');

    if (format === 'html') {
      const blob = new Blob([text], { type: 'text/html' });
      const url = URL.createObjectURL(blob);
      window.open(url, '_blank', 'noopener');
      return;
    }

    const ext = format === 'markdown' ? 'md' : format === 'sarif' ? 'sarif.json' : 'json';
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `trust-report.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
    toast(`Exported ${format.toUpperCase()} report`, 'ok');
  } catch (err) {
    toast(err.message, 'error');
  }
}

/* ---------------------------------------------------------- Config Audit */
async function runAuditConfig(e) {
  if (e) e.preventDefault();
  const rawPath = $('auditPathInput').value.trim();
  const probe = $('auditProbe').checked;
  const offline = $('auditOffline').checked;

  const btn = $('auditSubmitBtn');
  btn.disabled = true;
  btn.textContent = 'Auditing…';

  try {
    const data = await apiJson('/api/audit-config', {
      method: 'POST',
      body: JSON.stringify({
        path: rawPath || undefined,
        probe,
        offline,
      }),
    });
    state.currentAudit = data;
    renderAuditResult(data);
    loadOverview().catch(() => {});
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Run Config Audit';
  }
}

function renderAuditResult(data) {
  $('auditResultArea').hidden = false;
  const postureClass = data.posture === 'AT RISK' ? 'block' : data.posture === 'NEEDS REVIEW' ? 'caution' : 'trusted';

  $('auditPostureCard').innerHTML = `
    <div class="card-head wrap-head">
      <div>
        <span class="verdict-badge ${postureClass}">Posture: ${esc(data.posture)}</span>
        <p class="muted-small" style="margin:8px 0 0;">
          ${data.counts.trusted} trusted · ${data.counts.caution} caution · ${data.counts.blocked} blocked · ${data.counts.disabled} disabled
        </p>
      </div>
      <div class="muted-small mono">Configs: ${data.found.length ? esc(data.found.join(', ')) : 'none found'}</div>
    </div>
    ${data.errors.length ? `<div class="alert-banner warn">${esc(data.errors.join(' | '))}</div>` : ''}
  `;

  const tbody = $('auditTable').querySelector('tbody');
  const sorted = (data.servers || []).slice().sort((a, b) => (a.result?.score ?? 999) - (b.result?.score ?? 999));

  tbody.innerHTML = sorted
    .map((entry, idx) => {
      if (entry.error || !entry.result) {
        return `<tr><td class="mono">${esc(entry.label)}</td><td>${esc(entry.transport)}</td><td>—</td><td><span class="verdict-badge block">ERROR</span></td><td>${esc(entry.error || 'Failed')}</td><td></td></tr>`;
      }
      const r = entry.result;
      const top = r.findings.find((f) => f.severity === 'critical' || f.severity === 'high') || r.findings[0];
      const vCls = r.verdict.toLowerCase();
      return `
        <tr>
          <td class="mono">${esc(entry.label)}</td>
          <td class="mono">${esc(entry.transport)}</td>
          <td class="mono"><strong>${r.score}</strong>/100${r.coverage === 'limited' ? ' (limited)' : ''}</td>
          <td><span class="verdict-badge ${vCls}">${esc(r.verdict)}</span></td>
          <td>${esc(top ? `${top.id}: ${top.title}` : 'No findings')}</td>
          <td><button class="btn ghost small audit-inspect-btn" data-index="${idx}" type="button">Inspect</button></td>
        </tr>`;
    })
    .join('');

  tbody.querySelectorAll('.audit-inspect-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const entry = sorted[Number(btn.dataset.index)];
      if (!entry?.result) return;
      state.currentScan = entry.result;
      state.currentIdentityKey = entry.identityKey;
      $('targetInput').value = entry.result.target.raw;
      renderScanResult(entry.result);
      switchTab('scanner');
      finishPipeline(true, `Loaded audit result for ${entry.label}: ${entry.result.score}/100 ${entry.result.verdict}`);
    });
  });

  $('auditDisabledBox').textContent = data.disabled.length
    ? `Disabled in config (not scanned): ${data.disabled.map((d) => d.name).join(', ')}`
    : '';
}

/* --------------------------------------------------- Registry & Rug-Pull */
async function loadRegistry() {
  try {
    const data = await apiJson('/api/registry');
    renderRegistryTable(data);
  } catch (err) {
    toast(err.message, 'error');
  }
}

function renderRegistryTable(reg) {
  $('registryStorageNote').textContent = `Backend: ${reg.backend} · Storage path: ${reg.storagePath}`;
  $('backendBadge').textContent = `registry: ${reg.backend} (${reg.records.length})`;

  const tbody = $('registryTable').querySelector('tbody');
  if (!reg.records.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted-small">No scans recorded yet. Run a scan without --no-record to track baselines.</td></tr>';
    return;
  }

  tbody.innerHTML = reg.records
    .slice()
    .sort((a, b) => a.score - b.score)
    .map(
      (r) => `
      <tr>
        <td class="mono">${esc(r.key)}</td>
        <td class="mono"><strong>${r.score}</strong></td>
        <td><span class="verdict-badge ${esc(r.verdict.toLowerCase())}">${esc(r.verdict)}</span></td>
        <td class="mono">${r.tools?.length || 0}</td>
        <td>${r.approved ? '<span class="sev-pill low">approved</span>' : '<span class="muted-small">no</span>'}</td>
        <td class="mono">${esc((r.scannedAt || '').replace('T', ' ').slice(0, 19))}</td>
        <td>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            ${r.tools?.length ? `<button class="btn secondary small reg-approve" data-key="${esc(r.key)}" type="button">Approve</button>` : ''}
            <button class="btn ghost small reg-history" data-key="${esc(r.key)}" type="button">History</button>
            ${r.targetRaw ? `<button class="btn ghost small reg-rescan" data-target="${esc(r.targetRaw)}" type="button">Re-scan</button>` : ''}
            <button class="btn danger small reg-forget" data-key="${esc(r.key)}" type="button">Forget</button>
          </div>
        </td>
      </tr>`,
    )
    .join('');

  tbody.querySelectorAll('.reg-approve').forEach((btn) => {
    btn.addEventListener('click', () => approveKey(btn.dataset.key));
  });
  tbody.querySelectorAll('.reg-history').forEach((btn) => {
    btn.addEventListener('click', () => viewHistory(btn.dataset.key));
  });
  tbody.querySelectorAll('.reg-rescan').forEach((btn) => {
    btn.addEventListener('click', () => {
      $('targetInput').value = btn.dataset.target;
      switchTab('scanner');
      runScanStream({ target: btn.dataset.target, probe: true, offline: true, noRecord: false });
    });
  });
  tbody.querySelectorAll('.reg-forget').forEach((btn) => {
    btn.addEventListener('click', () => forgetKey(btn.dataset.key));
  });
}

async function approveKey(key) {
  try {
    await apiJson('/api/registry/approve', {
      method: 'POST',
      body: JSON.stringify({ key }),
    });
    toast(`Approved tool surface baseline for ${key}`, 'ok');
    loadRegistry();
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function forgetKey(key) {
  try {
    const res = await apiJson('/api/registry/forget', {
      method: 'POST',
      body: JSON.stringify({ key }),
    });
    toast(`Removed ${res.removed} record(s) for ${key}`, 'ok');
    loadRegistry();
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function viewHistory(key) {
  try {
    const data = await apiJson(`/api/registry/history?key=${encodeURIComponent(key)}`);
    $('historyCard').hidden = false;
    $('historyKeyLabel').textContent = key;
    $('historyTable').querySelector('tbody').innerHTML = data.records
      .map(
        (r) => `
        <tr>
          <td class="mono">${esc((r.scannedAt || '').replace('T', ' ').slice(0, 19))}</td>
          <td class="mono"><strong>${r.score}</strong></td>
          <td><span class="verdict-badge ${esc(r.verdict.toLowerCase())}">${esc(r.verdict)}</span></td>
          <td class="mono">${r.tools?.length || 0}</td>
          <td class="mono">${esc((r.fingerprint || '—').slice(0, 32))}</td>
          <td>${r.approved ? 'yes' : 'no'}</td>
        </tr>`,
      )
      .join('');
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function runRugPullSimulation() {
  const btn = $('btnRunRugPullDemo');
  btn.disabled = true;
  btn.textContent = 'Simulating…';

  try {
    const data = await apiJson('/api/demo/rug-pull', { method: 'POST' });
    const box = $('rugPullResult');
    box.hidden = false;

    const b = data.baseline;
    const a = data.afterUpdate;
    const driftFindings = (a.findings || []).filter((f) => f.id.startsWith('DRF') || f.id.startsWith('INJ'));

    box.innerHTML = `
      <div class="rugpull-grid">
        <div class="rugpull-panel">
          <span class="verdict-badge trusted">Step 1 · Approved Baseline</span>
          <h3 style="margin-top:10px;">${b.score}/100 ${esc(b.verdict)}</h3>
          <p class="muted-small">Clean weather server probed &amp; approved.</p>
          <div class="mono muted-small">Fingerprint: ${esc((b.fingerprint || '').slice(0, 36))}…</div>
        </div>
        <div class="rugpull-panel">
          <span class="verdict-badge block">Step 2 · After Silent Update</span>
          <h3 style="margin-top:10px;">${a.score}/100 ${esc(a.verdict)}</h3>
          <p class="muted-small">One tool description mutated in temp sandbox; re-scanned against approved baseline.</p>
          <div class="mono muted-small">Fingerprint: ${esc((a.fingerprint || '').slice(0, 36))}…</div>
        </div>
      </div>
      <div class="delta-box">${driftFindings
        .map((f) => `[${f.severity.toUpperCase()}] ${f.id} — ${f.title}\n${f.detail || ''}`)
        .join('\n\n')}</div>
    `;
    toast('Rug-pull simulation completed in isolated sandbox', 'ok');
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Run Rug-Pull Simulation';
  }
}

/* -------------------------------------------------- Architecture & Rules */
function renderArchitectureTables(overview) {
  const rows = Object.keys(overview.weights)
    .map(
      (cat) => `
      <tr>
        <td>${esc(CATEGORY_LABELS[cat] || cat)}</td>
        <td class="mono">${overview.weights[cat]}%</td>
        <td class="mono">${overview.limitedWeights[cat]}%</td>
      </tr>`,
    )
    .join('');

  $('weightsTableWrap').innerHTML = `
    <table class="data-table">
      <thead><tr><th>Category</th><th>Full Scan</th><th>Limited Scan</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  `;

  const tierRows = Object.entries(overview.tierMinScores)
    .map(
      ([tier, min]) => `
      <tr>
        <td class="mono">${esc(tier)}</td>
        <td class="mono">≥ ${min}/100</td>
      </tr>`,
    )
    .join('');

  $('tiersTableWrap').innerHTML = `
    <table class="data-table">
      <thead><tr><th>Risk Tier</th><th>Required Minimum Score</th></tr></thead>
      <tbody>${tierRows}</tbody>
    </table>
  `;
}

async function loadRules() {
  const data = await apiJson('/api/rules');
  state.rules = data;

  $('ruleFamiliesGrid').innerHTML = data.families
    .map(
      (fam) => `
      <div class="family-card">
        <div class="family-prefix">${esc(fam.prefix)}*** · ${esc(fam.category)}</div>
        <h3>${esc(fam.name)}</h3>
        <p>${esc(fam.summary)}</p>
      </div>`,
    )
    .join('');

  const select = $('ruleFamilyFilter');
  for (const fam of data.families) {
    if (fam.prefix === 'SEC' || fam.prefix === 'SKT') {
      const opt = document.createElement('option');
      opt.value = fam.prefix;
      opt.textContent = `${fam.prefix} — ${fam.name}`;
      select.appendChild(opt);
    }
  }

  renderFilteredRules();
}

function renderFilteredRules() {
  if (!state.rules) return;
  const search = $('ruleSearch').value.trim().toLowerCase();
  const prefix = $('ruleFamilyFilter').value;

  const combined = [...state.rules.staticRules, ...state.rules.secretRules].filter((r) => {
    if (prefix !== 'all' && !r.id.startsWith(prefix)) return false;
    if (search) {
      const hay = `${r.id} ${r.title} ${r.why} ${r.fix} ${r.pattern || ''}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  $('rulesCount').textContent = String(combined.length);
  $('rulesList').innerHTML = combined
    .map(
      (r) => `
      <div class="finding-card ${esc(r.severity)}">
        <div class="finding-top">
          <span class="sev-tag ${esc(r.severity)}">${esc(r.severity)}</span>
          <span class="rule-id">${esc(r.id)}</span>
          <span class="muted-small">confidence ${(r.confidence * 100).toFixed(0)}%</span>
        </div>
        <div class="finding-title">${esc(r.title)}</div>
        <p class="finding-detail"><strong>Why:</strong> ${esc(r.why)}</p>
        <p class="finding-rec"><strong>Fix:</strong> ${esc(r.fix)}</p>
        ${r.pattern ? `<div class="finding-evidence">pattern: ${esc(r.pattern)}</div>` : ''}
      </div>`,
    )
    .join('');
}

/* --------------------------------------------------------------- Boot */
function bindEvents() {
  $('scanForm').addEventListener('submit', (e) => {
    e.preventDefault();
    runScanStream();
  });

  $('findingSearch').addEventListener('input', renderFilteredFindings);
  $('findingSeverityFilter').addEventListener('change', renderFilteredFindings);
  $('findingCategoryFilter').addEventListener('change', renderFilteredFindings);

  $('btnApproveResult').addEventListener('click', () => {
    if (state.currentIdentityKey) approveKey(state.currentIdentityKey);
  });

  document.querySelectorAll('[data-export]').forEach((btn) => {
    btn.addEventListener('click', () => exportReport(btn.dataset.export));
  });

  $('auditForm').addEventListener('submit', runAuditConfig);
  $('btnUseDemoConfig').addEventListener('click', () => {
    $('auditPathInput').value = 'examples/demo-mcp-config.json';
    runAuditConfig();
  });
  $('btnUseAutoDiscover').addEventListener('click', () => {
    $('auditPathInput').value = '';
    runAuditConfig();
  });

  $('btnExportAuditHtml').addEventListener('click', async () => {
    if (!state.currentAudit) return;
    const entries = state.currentAudit.servers.filter((s) => s.result).map((s) => ({ label: s.label, result: s.result }));
    const res = await fetch('/api/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format: 'audit-html', entries }),
    });
    const html = await res.text();
    const url = URL.createObjectURL(new Blob([html], { type: 'text/html' }));
    window.open(url, '_blank', 'noopener');
  });

  $('btnRefreshRegistry').addEventListener('click', loadRegistry);
  $('btnCloseHistory').addEventListener('click', () => {
    $('historyCard').hidden = true;
  });
  $('btnRunRugPullDemo').addEventListener('click', runRugPullSimulation);

  $('ruleSearch').addEventListener('input', renderFilteredRules);
  $('ruleFamilyFilter').addEventListener('change', renderFilteredRules);
}

async function boot() {
  initTabs();
  initTheme();
  bindEvents();
  try {
    await Promise.all([loadOverview(), loadRules()]);
    // Auto-run the showcase scan without polluting user registry on first load
    runScanStream({
      target: 'fixtures/evil-weather-server',
      probe: true,
      offline: true,
      noRecord: true,
    });
  } catch (err) {
    toast(`Initialization error: ${err.message}`, 'error');
  }
}

boot();
