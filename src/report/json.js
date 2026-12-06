/**
 * Machine-readable reports.
 *
 * Two shapes:
 *   - `toJson`  the scanner's own schema, stable and complete
 *   - `toSarif` SARIF 2.1.0, so findings show up in GitHub code scanning and
 *               in any IDE that already reads SARIF
 */

/**
 * @param {import('../types.js').ScanResult} result
 * @returns {string}
 */
export function toJson(result) {
  return JSON.stringify(
    {
      schemaVersion: 1,
      scanner: { name: 'mcp-trust-scanner', version: result.scannerVersion },
      scannedAt: result.scannedAt,
      target: result.target,
      verdict: result.verdict,
      score: result.score,
      coverage: result.coverage,
      confidence: result.confidence,
      categories: result.categories,
      fingerprint: result.fingerprint,
      drift: result.drift,
      tools: result.tools.map((t) => ({
        name: t.name,
        description: t.description,
        inputSchema: t.inputSchema,
      })),
      findings: result.findings,
      stats: result.stats,
    },
    null,
    2,
  );
}

/**
 * Map our severities onto SARIF levels.
 * @param {import('../types.js').Severity} sev
 */
function sarifLevel(sev) {
  switch (sev) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
      return 'note';
    default:
      return 'none';
  }
}

/**
 * SARIF security-severity is a CVSS-like 0–10 number; GitHub uses it to sort.
 * @param {import('../types.js').Severity} sev
 */
function securitySeverity(sev) {
  switch (sev) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.5';
    case 'medium':
      return '5.0';
    case 'low':
      return '2.5';
    default:
      return '0.0';
  }
}

/**
 * @param {import('../types.js').ScanResult} result
 * @returns {string}
 */
export function toSarif(result) {
  /** @type {Map<string, import('../types.js').Finding>} */
  const ruleById = new Map();
  for (const f of result.findings) {
    if (!ruleById.has(f.id)) ruleById.set(f.id, f);
  }

  const rules = [...ruleById.values()].map((f) => ({
    id: f.id,
    name: f.id,
    shortDescription: { text: f.title.slice(0, 120) },
    fullDescription: { text: f.detail || f.title },
    help: {
      text: f.recommendation || 'See the scanner report.',
      markdown: `**${f.title}**\n\n${f.detail || ''}\n\n**Recommendation:** ${f.recommendation || 'n/a'}`,
    },
    defaultConfiguration: { level: sarifLevel(f.severity) },
    properties: {
      category: f.category,
      'security-severity': securitySeverity(f.severity),
      tags: ['security', 'mcp', f.category],
    },
  }));

  const results = result.findings
    .filter((f) => f.severity !== 'info')
    .map((f) => ({
      ruleId: f.id,
      level: sarifLevel(f.severity),
      message: {
        text: [f.title, f.detail, f.recommendation ? `Recommendation: ${f.recommendation}` : null]
          .filter(Boolean)
          .join('\n\n'),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.file || 'mcp-server-metadata' },
            region: f.line ? { startLine: f.line } : { startLine: 1 },
          },
        },
      ],
      partialFingerprints: {
        trustScannerFinding: `${f.id}:${f.file || 'metadata'}:${f.line || 0}`,
      },
      properties: {
        confidence: f.confidence,
        disqualifying: Boolean(f.instantBlock),
      },
    }));

  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'MCP Server Trust Scanner',
              version: result.scannerVersion,
              informationUri: 'https://github.com/',
              rules,
            },
          },
          invocations: [
            {
              executionSuccessful: true,
              startTimeUtc: result.scannedAt,
              properties: {
                score: result.score,
                verdict: result.verdict,
                coverage: result.coverage,
              },
            },
          ],
          results,
        },
      ],
    },
    null,
    2,
  );
}

/**
 * Markdown summary, for a PR comment or a GitHub Actions job summary.
 *
 * @param {import('../types.js').ScanResult} result
 * @returns {string}
 */
export function toMarkdown(result) {
  const icon = result.verdict === 'TRUSTED' ? '🟢' : result.verdict === 'CAUTION' ? '🟡' : '🔴';
  const lines = [];

  lines.push(`## ${icon} MCP Trust Scan — ${result.verdict} (${result.score}/100)`);
  lines.push('');
  lines.push(`**Target:** \`${result.target.raw}\``);
  if (result.target.name) {
    lines.push(`**Package:** \`${result.target.name}${result.target.version ? '@' + result.target.version : ''}\``);
  }
  if (result.coverage === 'limited') {
    lines.push('');
    lines.push('> ⚠️ **Limited scan** — source-dependent checks did not run. Excluded categories were removed from the score rather than counted as passing.');
  }
  lines.push('');

  lines.push('| Category | Score | Status |');
  lines.push('|---|---|---|');
  const labels = {
    injection: 'Prompt injection',
    code: 'Code security',
    permissions: 'Permissions',
    secrets: 'Leaked secrets',
    dependencies: 'Dependencies',
    provenance: 'Publisher',
  };
  for (const c of result.categories) {
    const label = labels[/** @type {keyof typeof labels} */ (c.category)] || c.category;
    if (!c.applicable) {
      lines.push(`| ${label} | — | not checked |`);
    } else {
      const status = c.penalty === 0 ? '✅' : c.earned / c.max >= 0.5 ? '⚠️' : '❌';
      lines.push(`| ${label} | ${c.earned.toFixed(1)}/${c.max.toFixed(0)} | ${status} |`);
    }
  }
  lines.push('');

  if (result.drift?.changed) {
    lines.push('### 🚨 Drift detected');
    lines.push('');
    lines.push(`The tool surface changed since the last approved scan (baseline ${result.drift.previousScannedAt?.slice(0, 10)}).`);
    for (const m of result.drift.modified) {
      lines.push(`- \`${m.name}\` — ${m.field} changed`);
    }
    for (const n of result.drift.added) lines.push(`- \`${n}\` — new tool added`);
    lines.push('');
  }

  const serious = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
  if (serious.length) {
    lines.push(`### Findings (${serious.length} critical/high)`);
    lines.push('');
    for (const f of serious.slice(0, 20)) {
      const loc = f.file ? ` — \`${f.file}${f.line ? ':' + f.line : ''}\`` : '';
      lines.push(`- **[${f.severity.toUpperCase()}]** ${f.title}${loc}`);
      if (f.recommendation) lines.push(`  - ➜ ${f.recommendation}`);
    }
    lines.push('');
  }

  if (result.tools.length) {
    lines.push('<details><summary>Tools discovered (' + result.tools.length + ')</summary>');
    lines.push('');
    for (const t of result.tools) {
      lines.push(`- \`${t.name}\``);
    }
    lines.push('');
    lines.push('</details>');
    lines.push('');
  }

  lines.push(`<sub>mcp-trust-scanner v${result.scannerVersion} · score confidence: ${result.confidence}</sub>`);

  return lines.join('\n');
}
