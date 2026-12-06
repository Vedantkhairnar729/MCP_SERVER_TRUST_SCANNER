/**
 * Terminal report.
 *
 * The goal is that a developer can decide in five seconds and, if they want
 * to, understand in sixty. So: verdict first, reasons second, evidence third.
 * Every finding shows the file and line, because a finding you cannot locate
 * is a finding you will not fix.
 */

import {
  bold,
  dim,
  red,
  green,
  yellow,
  blue,
  cyan,
  gray,
  bgRed,
  bgGreen,
  bgYellow,
  pad,
  padStart,
} from '../util/ansi.js';
import { THRESHOLDS } from '../config.js';

const W = 74;

/** @param {string} s */
function rule(s = '─') {
  return gray(s.repeat(W));
}

/**
 * @param {import('../types.js').Verdict} verdict
 */
function verdictBadge(verdict) {
  if (verdict === 'TRUSTED') return bgGreen(' TRUSTED ');
  if (verdict === 'CAUTION') return bgYellow(' CAUTION ');
  return bgRed(' BLOCK ');
}

/**
 * @param {number} score
 */
function scoreColor(score) {
  if (score >= THRESHOLDS.trusted) return green;
  if (score >= THRESHOLDS.caution) return yellow;
  return red;
}

/**
 * @param {import('../types.js').Severity} sev
 */
function sevLabel(sev) {
  const label = sev.toUpperCase().padEnd(8);
  switch (sev) {
    case 'critical':
      return bgRed(` ${label.trim()} `);
    case 'high':
      return red(`[${label.trim()}]`);
    case 'medium':
      return yellow(`[${label.trim()}]`);
    case 'low':
      return blue(`[${label.trim()}]`);
    default:
      return gray(`[${label.trim()}]`);
  }
}

/**
 * Horizontal bar for a category score.
 * @param {number} earned
 * @param {number} max
 */
function bar(earned, max) {
  if (max <= 0) return gray('─'.repeat(20));
  const width = 20;
  const filled = Math.round((earned / max) * width);
  const ratio = earned / max;
  const color = ratio >= 0.85 ? green : ratio >= 0.5 ? yellow : red;
  return color('█'.repeat(filled)) + gray('░'.repeat(width - filled));
}

/**
 * Wrap text to a width, with a hanging indent.
 * @param {string} text
 * @param {number} width
 * @param {string} indent
 */
function wrap(text, width, indent = '') {
  /** @type {string[]} */
  const lines = [];
  for (const paragraph of String(text).split('\n')) {
    let line = '';
    for (const word of paragraph.split(/\s+/)) {
      if (!word) continue;
      if ((line + ' ' + word).trim().length > width) {
        if (line) lines.push(indent + line.trim());
        line = word;
      } else {
        line += ' ' + word;
      }
    }
    if (line.trim()) lines.push(indent + line.trim());
  }
  return lines;
}

/**
 * @param {import('../types.js').ScanResult} result
 * @param {{ verbose?: boolean, maxFindings?: number, showInfo?: boolean }} [opts]
 * @returns {string}
 */
export function renderConsole(result, opts = {}) {
  const out = [];
  const maxFindings = opts.maxFindings ?? 25;

  // ----------------------------------------------------------- header ----
  out.push('');
  out.push(bold(cyan('  MCP Server Trust Scanner')) + gray(`  v${result.scannerVersion}`));
  out.push(rule('═'));

  const t = result.target;
  out.push(`  ${gray('Target')}      ${bold(t.raw)}`);
  if (t.name && t.name !== t.raw) out.push(`  ${gray('Package')}     ${t.name}${t.version ? gray('@' + t.version) : ''}`);
  out.push(`  ${gray('Kind')}        ${t.kind}${t.sourceAvailable ? '' : red(' (no source available)')}`);
  if (t.repoUrl) out.push(`  ${gray('Repository')}  ${t.repoUrl}`);
  out.push(`  ${gray('Scanned')}     ${result.scannedAt.replace('T', ' ').slice(0, 19)} UTC`);
  out.push('');

  // ---------------------------------------------------------- verdict ----
  const sc = scoreColor(result.score);
  out.push(
    `  ${bold('TRUST SCORE')}  ${sc(bold(String(result.score)))}${gray('/100')}   ${verdictBadge(result.verdict)}`,
  );

  if (result.coverage === 'limited') {
    out.push(`  ${yellow('⚠ LIMITED SCAN')} ${gray('— source-dependent checks did not run')}`);
  }
  out.push(`  ${gray('Confidence in this score:')} ${confidenceWord(result.confidence)}`);

  const blockedBy = /** @type {string[]} */ (result.stats?.blockedBy || []);
  if (blockedBy.length) {
    // Group repeats: "INJ003 ×3" reads better than the same id three times in
    // a line that wraps across the terminal.
    /** @type {Map<string, number>} */
    const byRule = new Map();
    for (const id of blockedBy) byRule.set(id, (byRule.get(id) || 0) + 1);
    const summary = [...byRule.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([id, n]) => (n > 1 ? `${id} ×${n}` : id))
      .join(', ');

    out.push('');
    out.push(
      `  ${bgRed(' DISQUALIFIED ')} ${red(`${blockedBy.length} finding(s) block this regardless of score`)}`,
    );
    for (const line of wrap(summary, W - 13, '           ')) out.push(gray(line));
  }

  const shortfall = /** @type {any} */ (result.stats?.tierShortfall);
  if (shortfall) {
    out.push('');
    out.push(
      `  ${yellow('POLICY')} ${gray(`This is a ${shortfall.tier}-risk server (it can reach sensitive systems).`)}`,
    );
    out.push(`         ${gray(`Minimum score for that tier is ${shortfall.required}; this scored ${result.score}.`)}`);
  }

  // -------------------------------------------------------- breakdown ----
  out.push('');
  out.push(rule());
  out.push(`  ${bold('Score breakdown')}`);
  out.push('');

  const labels = {
    injection: 'Prompt injection',
    code: 'Code security',
    permissions: 'Permissions',
    secrets: 'Leaked secrets',
    dependencies: 'Dependencies',
    provenance: 'Publisher',
  };

  for (const cat of result.categories) {
    const label = pad(labels[/** @type {keyof typeof labels} */ (cat.category)] || cat.category, 18);
    if (!cat.applicable) {
      out.push(`  ${gray(label)} ${gray('─'.repeat(20))}  ${gray('excluded — not checked')}`);
      continue;
    }
    const scoreText = `${padStart(cat.earned.toFixed(1), 5)}/${cat.max.toFixed(0)}`;
    const note = cat.penalty > 0 ? gray(`  −${cat.penalty.toFixed(1)}`) : green('  ✓');
    out.push(`  ${label} ${bar(cat.earned, cat.max)}  ${scoreText}${note}`);
  }

  const excluded = result.categories.filter((c) => !c.applicable);
  if (excluded.length) {
    out.push('');
    for (const line of wrap(
      `${excluded.length} categor${excluded.length === 1 ? 'y was' : 'ies were'} excluded from the score rather than ` +
        `counted as passing. The remaining categories were reweighted to total 100, so this number is not directly ` +
        `comparable to a full scan.`,
      W - 4,
      '  ',
    )) {
      out.push(gray(line));
    }
  }

  // ------------------------------------------------------------ tools ----
  if (result.tools.length) {
    out.push('');
    out.push(rule());
    out.push(`  ${bold(`Tools discovered`)} ${gray(`(${result.tools.length})`)}`);
    out.push('');
    const names = result.tools.map((x) => x.name);
    for (const line of chunkList(names, W - 6)) out.push('  ' + gray(line));
    if (result.fingerprint) {
      out.push('');
      out.push(`  ${gray('Fingerprint')} ${result.fingerprint.slice(0, 30)}${gray('…')}`);
      out.push(`  ${gray('Stored, so a later change to any tool will raise a drift alert.')}`);
    }
  }

  // ------------------------------------------------------------ drift ----
  if (result.drift?.changed) {
    out.push('');
    out.push(bgRed(' DRIFT DETECTED '));
    out.push('');
    out.push(`  ${gray('Baseline')}  ${result.drift.previousFingerprint?.slice(0, 30)}${gray('…')} ${gray(`(${result.drift.previousScannedAt?.slice(0, 10)})`)}`);
    out.push(`  ${gray('Current')}   ${result.fingerprint?.slice(0, 30)}${gray('…')}`);
    if (result.drift.added.length) out.push(`  ${green('+')} added:    ${result.drift.added.join(', ')}`);
    if (result.drift.removed.length) out.push(`  ${red('-')} removed:  ${result.drift.removed.join(', ')}`);
    for (const m of result.drift.modified) {
      out.push(`  ${yellow('~')} modified: ${m.name} (${m.field})`);
    }
  } else if (result.drift?.firstSeen && result.tools.length) {
    out.push('');
    out.push(`  ${gray('First scan of this server — baseline recorded for future drift checks.')}`);
  }

  // --------------------------------------------------------- findings ----
  const real = result.findings.filter((f) => f.severity !== 'info' || opts.showInfo);
  const counts = /** @type {Record<string, number>} */ (result.stats?.severityCounts || {});

  out.push('');
  out.push(rule());
  out.push(
    `  ${bold('Findings')}  ` +
      [
        counts.critical ? bgRed(` ${counts.critical} critical `) : '',
        counts.high ? red(`${counts.high} high`) : '',
        counts.medium ? yellow(`${counts.medium} medium`) : '',
        counts.low ? blue(`${counts.low} low`) : '',
        counts.info ? gray(`${counts.info} info`) : '',
      ]
        .filter(Boolean)
        .join(gray(' · ')),
  );

  if (!real.length) {
    out.push('');
    out.push(`  ${green('No findings above info level.')}`);
  }

  let shown = 0;
  for (const f of real) {
    if (shown >= maxFindings) {
      out.push('');
      out.push(gray(`  … and ${real.length - shown} more. Use --json for the full list.`));
      break;
    }
    shown++;

    out.push('');
    out.push(`  ${sevLabel(f.severity)} ${gray(f.id)}  ${bold(f.title)}`);

    if (f.file) {
      out.push(`           ${cyan(f.file + (f.line ? ':' + f.line : ''))}`);
    }
    if (f.evidence) {
      // A merged finding carries one snippet per indicator, newline separated.
      // Each continuation line needs the same gutter, or the block loses its
      // left edge and reads as if it had escaped the report.
      for (const evLine of String(f.evidence).split('\n')) {
        out.push(`           ${gray('│')} ${dim(evLine)}`);
      }
    }
    if (f.detail && (opts.verbose || f.severity === 'critical' || f.severity === 'high')) {
      for (const line of wrap(f.detail, W - 13, '           ')) out.push(gray(line));
    }
    if (f.recommendation) {
      for (const line of wrap('➜ ' + f.recommendation, W - 13, '           ')) out.push(line);
    }
    if (opts.verbose) {
      out.push(gray(`           confidence ${(f.confidence * 100).toFixed(0)}%${f.instantBlock ? ', disqualifying' : ''}`));
    }
  }

  // ----------------------------------------------------------- policy ----
  const policy = /** @type {{suppressedRules: string[], skippedPaths: string[], refused: string[]} | undefined} */ (
    result.stats?.policy
  );
  if (policy && (policy.suppressedRules.length || policy.skippedPaths.length || policy.refused.length)) {
    out.push('');
    out.push(rule());
    out.push(`  ${bold('Project policy applied')} ${gray('(trustscan.config.json)')}`);
    if (policy.suppressedRules.length) {
      out.push(gray(`  ${policy.suppressedRules.length} finding(s) waived to info: ${[...new Set(policy.suppressedRules)].join(', ')}`));
    }
    if (policy.skippedPaths.length) {
      out.push(gray(`  ${policy.skippedPaths.length} finding(s) dropped by path allowlist`));
    }
    if (policy.refused.length) {
      out.push(red(`  ${policy.refused.length} waiver(s) REFUSED: a disqualifying finding cannot be suppressed`));
      out.push(gray(`  ${[...new Set(policy.refused)].join(', ')}`));
    }
  }

  // ------------------------------------------------------------ notes ----
  if (result.target.notes.length) {
    out.push('');
    out.push(rule());
    out.push(`  ${bold('Scan notes')}`);
    for (const note of result.target.notes) {
      out.push('');
      for (const line of wrap('• ' + note, W - 4, '  ')) out.push(gray(line));
    }
  }

  // ----------------------------------------------------------- footer ----
  out.push('');
  out.push(rule('═'));
  out.push(`  ${verdictBadge(result.verdict)}  ${bold(nextStep(result))}`);
  out.push('');

  return out.join('\n');
}

/**
 * @param {string | undefined} confidence
 */
function confidenceWord(confidence) {
  if (confidence === 'high') return green('high — every category was checked');
  if (confidence === 'medium') return yellow('medium — some categories were not checked');
  return red('low — most categories could not be checked');
}

/**
 * @param {import('../types.js').ScanResult} result
 */
function nextStep(result) {
  if (result.verdict === 'BLOCK') {
    return 'Do not install. Read the critical findings above.';
  }
  if (result.verdict === 'CAUTION') {
    return 'Read the findings before installing. Restrict what this server can reach.';
  }
  if (result.coverage === 'limited') {
    return 'Acceptable on the checks that ran — but several checks did not run.';
  }
  return 'Safe to install on the evidence available. Re-scan on every update.';
}

/**
 * Pack a list of names into lines of a given width.
 * @param {string[]} items
 * @param {number} width
 */
function chunkList(items, width) {
  /** @type {string[]} */
  const lines = [];
  let line = '';
  for (const item of items) {
    const next = line ? `${line} · ${item}` : item;
    if (next.length > width) {
      lines.push(line);
      line = item;
    } else {
      line = next;
    }
  }
  if (line) lines.push(line);
  return lines;
}

/**
 * Compact one-line summary, for `audit-config` tables and CI logs.
 *
 * The label is passed in rather than taken from the result, because a config
 * audit wants the name the user gave the server in their config, not the
 * package name. Substituting it afterwards would break the column widths.
 *
 * @param {import('../types.js').ScanResult} result
 * @param {string} [label]
 */
export function renderOneLine(result, label) {
  const sc = scoreColor(result.score);
  const badge =
    result.verdict === 'TRUSTED' ? green('TRUSTED') : result.verdict === 'CAUTION' ? yellow('CAUTION') : red(' BLOCK ');

  const name = label || result.target.name || result.target.raw;

  // Fall back through severities so the column is never blank: "no critical
  // finding" is not the same as "nothing to say".
  const top =
    result.findings.find((f) => f.severity === 'critical') ||
    result.findings.find((f) => f.severity === 'high') ||
    result.findings.find((f) => f.severity === 'medium') ||
    result.findings.find((f) => f.severity === 'low');

  /** @type {string} */
  let note;
  if (top) {
    note = top.title.replace(/\s*—\s*in .*$/, '').slice(0, 42);
  } else if (result.coverage === 'limited') {
    note = 'limited scan — source unavailable';
  } else {
    note = 'no findings';
  }

  const flag = result.coverage === 'limited' && top ? yellow(' !') : '  ';

  return `${padStart(sc(String(result.score)), 5)} ${badge}${flag} ${pad(truncate(name, 26), 26)} ${gray(note)}`;
}

/**
 * @param {string} s
 * @param {number} n
 */
function truncate(s, n) {
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}
