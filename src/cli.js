#!/usr/bin/env node
/**
 * Command-line interface.
 *
 * Commands
 *   scan <target>          Scan one server and print a report.
 *   audit-config [paths]   Scan every MCP server in the local client configs.
 *   approve <target>       Record the current tool surface as the baseline.
 *   history <target>       Show past scans of a server.
 *   list                   Show every server this scanner has seen.
 *   forget <target>        Delete stored history for a server.
 *   explain <rule-id>      Explain one rule.
 *
 * Exit codes (chosen so CI can gate on them):
 *   0  TRUSTED, or the scan completed and met --min-score
 *   1  CAUTION / below --min-score
 *   2  BLOCK
 *   3  usage error or the target could not be scanned
 */

import { parseArgs } from 'node:util';
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { SCANNER_VERSION, THRESHOLDS } from './config.js';
import { scan } from './scanner.js';
import { openRegistry, identityKey } from './registry.js';
import { resolveTarget, classifyTarget, cleanupTempDirs } from './fetcher.js';
import { discoverServers } from './configAudit.js';
import { renderConsole, renderOneLine } from './report/console.js';
import { toJson, toSarif, toMarkdown } from './report/json.js';
import { toHtml, toHtmlSummary } from './report/html.js';
import { bold, cyan, gray, green, red, yellow, dim } from './util/ansi.js';
import { STATIC_RULES } from './analyzers/staticCode.js';
import { SECRET_RULES } from './analyzers/secrets.js';
import { startDashboard } from './dashboardServer.js';

const USAGE = `
${bold(cyan('trustscan'))} ${gray('v' + SCANNER_VERSION)} — security trust scanner for MCP servers

${bold('USAGE')}
  trustscan <command> [options]

${bold('COMMANDS')}
  scan <target>            Scan a server and print a trust report
  audit-config [path...]   Scan every MCP server configured on this machine
  dashboard                Launch the interactive web dashboard
  approve <target>         Record the current tool surface as the approved baseline
  history <target>         Show previous scans of a server
  list                     List every server this scanner has recorded
  forget <target>          Remove stored history for a server
  explain <rule-id>        Explain what a rule checks for (e.g. INJ003)

${bold('TARGETS')}
  ./path/to/server         a local folder
  npm:@scope/name          an npm package (downloaded, never installed)
  pypi:name                a PyPI source distribution
  github:owner/repo        a GitHub repository
  https://host/mcp         a live remote MCP server

${bold('OPTIONS')}
  --probe                  Launch the server and read its live tool list
                           ${dim('(this starts the server process — read the static findings first)')}
  --launch "<cmd> <args>"  Explicit launch command for --probe
  --inherit-env            Give a probed server your full environment ${dim('(unsafe)')}
  --offline                Skip all network checks
  --port <n>               Port for dashboard server (default 4173)
  --host <addr>            Bind host for dashboard server (default 127.0.0.1)
  --json <file>            Write the full result as JSON
  --print-json             Print the full result as JSON to stdout (nothing else)
  --sarif <file>           Write SARIF 2.1.0 for GitHub code scanning
  --html <file>            Write a self-contained HTML report
  --markdown <file>        Write a Markdown summary for a PR comment
  --print-markdown         Print the Markdown summary to stdout
  --min-score <n>          Exit non-zero below this score (for CI)
  --fail-on <verdict>      Exit non-zero at or below this verdict: block|caution
  --max-findings <n>       Findings to print (default 25)
  --verbose                Show detail and confidence for every finding
  --show-info              Include informational findings in the console report
  --quiet                  Print only the verdict line
  --no-record              Do not write this scan to the local registry
  -h, --help               This text
  -v, --version            Print version

${bold('EXAMPLES')}
  trustscan scan ./my-server
  trustscan scan npm:@modelcontextprotocol/server-filesystem --probe
  trustscan scan github:owner/repo --html report.html
  trustscan audit-config
  trustscan dashboard --port 4173
  trustscan scan ./server --min-score 70 --sarif results.sarif
`;

/** @type {import('node:util').ParseArgsConfig['options']} */
const OPTIONS = {
  probe: { type: 'boolean', default: false },
  launch: { type: 'string' },
  'inherit-env': { type: 'boolean', default: false },
  offline: { type: 'boolean', default: false },
  port: { type: 'string' },
  host: { type: 'string' },
  json: { type: 'string' },
  'print-json': { type: 'boolean', default: false },
  sarif: { type: 'string' },
  html: { type: 'string' },
  markdown: { type: 'string' },
  'print-markdown': { type: 'boolean', default: false },
  'min-score': { type: 'string' },
  'fail-on': { type: 'string' },
  'max-findings': { type: 'string' },
  verbose: { type: 'boolean', default: false },
  'show-info': { type: 'boolean', default: false },
  quiet: { type: 'boolean', default: false },
  'no-record': { type: 'boolean', default: false },
  help: { type: 'boolean', short: 'h', default: false },
  version: { type: 'boolean', short: 'v', default: false },
};

async function main() {
  /** @type {ReturnType<typeof parseArgs>} */
  let parsed;
  try {
    parsed = parseArgs({
      args: process.argv.slice(2),
      options: OPTIONS,
      allowPositionals: true,
      // `--json` with no value is useful; parseArgs needs this to not throw.
      strict: true,
    });
  } catch (err) {
    console.error(red(`\n  ${/** @type {Error} */ (err).message}`));
    console.error(gray('  Run `trustscan --help` for usage.\n'));
    process.exit(3);
  }

  const { values, positionals } = parsed;

  if (values.version) {
    console.log(SCANNER_VERSION);
    return 0;
  }

  if (values.help || !positionals.length) {
    console.log(USAGE);
    return positionals.length ? 0 : 3;
  }

  const command = String(positionals[0]);
  const rest = positionals.slice(1).map(String);

  switch (command) {
    case 'scan':
      return await cmdScan(rest, values);
    case 'audit-config':
    case 'audit':
      return await cmdAuditConfig(rest, values);
    case 'dashboard':
    case 'ui':
      return await cmdDashboard(values);
    case 'approve':
      return await cmdApprove(rest);
    case 'history':
      return await cmdHistory(rest);
    case 'list':
      return await cmdList();
    case 'forget':
      return await cmdForget(rest);
    case 'explain':
      return cmdExplain(rest);
    default:
      // Allow `trustscan ./folder` as shorthand for `trustscan scan ./folder`.
      if (classifyTarget(command).kind !== 'unknown') {
        return await cmdScan([command, ...rest], values);
      }
      console.error(red(`\n  Unknown command "${command}".`));
      console.error(gray('  Run `trustscan --help` for usage.\n'));
      return 3;
  }
}

/**
 * @param {string[]} positionals
 * @param {any} values
 */
async function cmdScan(positionals, values) {
  if (!positionals.length) {
    console.error(red('\n  scan needs a target. Example: trustscan scan ./my-server\n'));
    return 3;
  }

  const target = positionals[0];

  if (values.probe && !values.quiet) {
    console.error(
      yellow('\n  --probe will START the server process to read its tool list.') +
        gray('\n  Static findings are computed first; stop now if you have not read them.\n'),
    );
  }

  const registry = values['no-record'] ? undefined : await openRegistry();

  /** @type {{command: string, args: string[]} | undefined} */
  let launch;
  if (values.launch) {
    const parts = String(values.launch).trim().split(/\s+/);
    launch = { command: parts[0], args: parts.slice(1) };
  }

  const progress =
    values.quiet || values['print-json'] || values['print-markdown']
      ? undefined
      : (/** @type {string} */ msg) => process.stderr.write(gray(`  … ${msg}\n`));

  const result = await scan(target, {
    probe: values.probe,
    offline: values.offline,
    inheritEnv: values['inherit-env'],
    launch,
    registry,
    onProgress: progress,
  });

  // ------------------------------------------------------------ output ----
  writeOutputs(result, values);

  // A machine-readable stdout mode must not have a human report mixed into it.
  const stdoutIsData = values['print-json'] || values['print-markdown'];

  if (values['print-json']) {
    console.log(toJson(result));
  } else if (values['print-markdown']) {
    console.log(toMarkdown(result));
  }

  if (values.quiet) {
    if (!stdoutIsData) console.log(`${result.verdict} ${result.score} ${result.target.name || result.target.raw}`);
  } else if (!stdoutIsData) {
    console.log(
      renderConsole(result, {
        verbose: values.verbose,
        maxFindings: values['max-findings'] ? Number(values['max-findings']) : undefined,
        showInfo: values['show-info'],
      }),
    );
  }

  registry?.close();

  return exitCodeFor(result, values);
}

/**
 * @param {import('./types.js').ScanResult} result
 * @param {any} values
 * @returns {boolean} whether any file was written
 */
function writeOutputs(result, values) {
  let wrote = false;

  /**
   * @param {string} path
   * @param {string} content
   * @param {string} label
   */
  const write = (path, content, label) => {
    const abs = resolve(path);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content, 'utf8');
    if (!values.quiet) process.stderr.write(gray(`  ${label} written to ${abs}\n`));
    wrote = true;
  };

  if (values.json) write(values.json, toJson(result), 'JSON report');
  if (values.sarif) write(values.sarif, toSarif(result), 'SARIF report');
  if (values.html) write(values.html, toHtml(result), 'HTML report');
  if (values.markdown) write(values.markdown, toMarkdown(result), 'Markdown summary');

  return wrote;
}

/**
 * @param {import('./types.js').ScanResult} result
 * @param {any} values
 */
function exitCodeFor(result, values) {
  // An explicit flag wins over the project's policy file, which wins over the
  // built-in verdict bands.
  const configMin = /** @type {number | undefined} */ (result.stats?.minScore);
  const minScore = values['min-score']
    ? Number(values['min-score'])
    : typeof configMin === 'number'
      ? configMin
      : undefined;
  const failOn = values['fail-on'] ? String(values['fail-on']).toUpperCase() : undefined;

  if (result.verdict === 'BLOCK') return 2;
  if (minScore !== undefined && result.score < minScore) return 1;
  if (failOn === 'CAUTION' && result.verdict === 'CAUTION') return 1;
  if (result.verdict === 'CAUTION' && minScore === undefined && !failOn) return 1;
  return 0;
}

/**
 * @param {string[]} positionals
 * @param {any} values
 */
async function cmdAuditConfig(positionals, values) {
  const discovered = discoverServers(positionals.length ? positionals.map((p) => resolve(p)) : undefined);

  if (!discovered.found.length) {
    console.log('');
    console.log(yellow('  No MCP client config files found.'));
    console.log(gray('  Looked in:'));
    for (const p of discovered.checked) console.log(gray(`    ${p}`));
    console.log(gray('\n  Pass a path explicitly: trustscan audit-config ./.mcp.json\n'));
    return 3;
  }

  console.log('');
  console.log(bold(cyan('  MCP Configuration Audit')));
  console.log(gray('  ' + '═'.repeat(72)));
  for (const p of discovered.found) console.log(gray(`  config  ${p}`));
  for (const e of discovered.errors) console.log(yellow(`  warning ${e}`));

  const active = discovered.servers.filter((s) => !s.disabled);
  const disabled = discovered.servers.filter((s) => s.disabled);

  console.log('');
  console.log(`  Found ${bold(String(discovered.servers.length))} server(s)${disabled.length ? gray(`, ${disabled.length} disabled`) : ''}`);
  console.log('');

  const registry = values['no-record'] ? undefined : await openRegistry();

  /** @type {{ label: string, result: import('./types.js').ScanResult }[]} */
  const entries = [];

  for (const server of active) {
    process.stderr.write(gray(`  … scanning ${server.name} (${server.scanTarget})\n`));
    try {
      const result = await scan(server.scanTarget, {
        probe: values.probe,
        offline: values.offline,
        registry,
        inheritEnv: false,
        launch:
          server.transport === 'stdio' && server.command
            ? { command: server.command, args: server.args || [], env: server.env }
            : undefined,
      });
      // Carry the config-level notes into the report.
      result.target.notes.push(...server.notes.map((n) => `[${server.name}] ${n}`));
      entries.push({ label: server.name, result });
    } catch (err) {
      process.stderr.write(red(`  ! ${server.name} failed to scan: ${/** @type {Error} */ (err).message}\n`));
    }
  }

  // ------------------------------------------------------------- table ----
  console.log('');
  console.log(gray('  ' + '─'.repeat(76)));
  console.log(gray('  SCORE VERDICT  SERVER                     TOP ISSUE'));
  console.log(gray('  ' + '─'.repeat(76)));
  for (const e of entries.slice().sort((a, b) => a.result.score - b.result.score)) {
    console.log('  ' + renderOneLine(e.result, e.label));
  }
  console.log(gray('  ' + '─'.repeat(76)));
  if (entries.some((e) => e.result.coverage === 'limited')) {
    console.log(gray('  ! = limited scan: some checks could not run, so the score is not comparable'));
  }

  const blocked = entries.filter((e) => e.result.verdict === 'BLOCK');
  const caution = entries.filter((e) => e.result.verdict === 'CAUTION');

  console.log('');
  if (blocked.length) {
    console.log(`  ${red(bold('Overall posture: AT RISK'))} ${gray(`— ${blocked.length} blocked server(s) are configured and active`)}`);
    for (const e of blocked) {
      const top = e.result.findings.find((f) => f.severity === 'critical');
      console.log(`    ${red('⛔')} ${bold(e.label)} ${gray('→')} ${top ? top.title : 'see full report'}`);
      console.log(gray(`       trustscan scan ${e.result.target.raw} --verbose`));
    }
  } else if (caution.length) {
    console.log(`  ${yellow(bold('Overall posture: NEEDS REVIEW'))} ${gray(`— ${caution.length} server(s) scored below ${THRESHOLDS.trusted}`)}`);
  } else {
    console.log(`  ${green(bold('Overall posture: OK'))} ${gray('— every configured server met the trusted threshold')}`);
  }

  if (disabled.length) {
    console.log('');
    console.log(gray(`  Not scanned (disabled in config): ${disabled.map((s) => s.name).join(', ')}`));
  }

  if (values.html) {
    const abs = resolve(String(values.html));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, toHtmlSummary(entries), 'utf8');
    console.log('');
    console.log(gray(`  HTML summary written to ${abs}`));
  }

  if (values.json && values.json !== '') {
    const abs = resolve(String(values.json));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(
      abs,
      JSON.stringify(
        { auditedAt: new Date().toISOString(), configs: discovered.found, servers: entries.map((e) => ({ name: e.label, result: JSON.parse(toJson(e.result)) })) },
        null,
        2,
      ),
      'utf8',
    );
    console.log(gray(`  JSON report written to ${abs}`));
  }

  console.log('');
  registry?.close();

  const minScore = values['min-score'] ? Number(values['min-score']) : undefined;
  if (blocked.length) return 2;
  if (minScore !== undefined && entries.some((e) => e.result.score < minScore)) return 1;
  if (caution.length) return 1;
  return 0;
}

/**
 * @param {string[]} positionals
 */
async function cmdApprove(positionals) {
  if (!positionals.length) {
    console.error(red('\n  approve needs a target.\n'));
    return 3;
  }
  const registry = await openRegistry();
  const resolved = await resolveTarget(positionals[0], { offline: true });
  const key = identityKey(resolved);
  const ok = registry.approve(key);

  if (!ok) {
    console.log('');
    console.log(yellow(`  Nothing recorded yet for ${key}.`));
    console.log(gray(`  Run \`trustscan scan ${positionals[0]} --probe\` first, then approve it.\n`));
    registry.close();
    return 3;
  }

  const latest = registry.latest(key);
  console.log('');
  console.log(green(`  Approved ${bold(key)}`));
  if (latest) {
    console.log(gray(`  Baseline fingerprint: ${latest.fingerprint}`));
    console.log(gray(`  ${latest.tools.length} tool(s) recorded. Any change will now raise a drift alert.`));
  }
  console.log('');
  registry.close();
  return 0;
}

/**
 * @param {string[]} positionals
 */
async function cmdHistory(positionals) {
  if (!positionals.length) {
    console.error(red('\n  history needs a target.\n'));
    return 3;
  }
  const registry = await openRegistry();
  const resolved = await resolveTarget(positionals[0], { offline: true });
  const key = identityKey(resolved);
  const rows = registry.history(key, 30);

  console.log('');
  console.log(bold(`  Scan history — ${key}`));
  console.log(gray(`  storage: ${registry.storagePath()} (${registry.backend()})`));
  console.log('');

  if (!rows.length) {
    console.log(gray('  No scans recorded.\n'));
    registry.close();
    return 0;
  }

  console.log(gray('  WHEN                  SCORE  VERDICT   TOOLS  FINGERPRINT              APPROVED'));
  console.log(gray('  ' + '─'.repeat(78)));
  for (const r of rows) {
    const v = r.verdict === 'TRUSTED' ? green('TRUSTED') : r.verdict === 'CAUTION' ? yellow('CAUTION') : red('BLOCK  ');
    console.log(
      `  ${r.scannedAt.replace('T', ' ').slice(0, 19)}  ${String(r.score).padStart(5)}  ${v}  ${String(r.tools.length).padStart(5)}  ${r.fingerprint.slice(7, 29)}…  ${r.approved ? green('yes') : gray('no')}`,
    );
  }

  // Point out fingerprint changes across the history.
  const changes = [];
  for (let i = 1; i < rows.length; i++) {
    if (rows[i].fingerprint !== rows[i - 1].fingerprint) changes.push(rows[i - 1].scannedAt);
  }
  if (changes.length) {
    console.log('');
    console.log(yellow(`  Tool surface changed ${changes.length} time(s) across these scans.`));
  }

  console.log('');
  registry.close();
  return 0;
}

async function cmdList() {
  const registry = await openRegistry();
  const rows = registry.all();

  console.log('');
  console.log(bold('  Servers recorded by this scanner'));
  console.log(gray(`  storage: ${registry.storagePath()} (${registry.backend()} backend)`));
  console.log('');

  if (!rows.length) {
    console.log(gray('  Nothing scanned yet. Try: trustscan scan ./my-server\n'));
    registry.close();
    return 0;
  }

  console.log(gray('  SCORE  VERDICT   APPROVED  LAST SCAN            SERVER'));
  console.log(gray('  ' + '─'.repeat(78)));
  for (const r of rows.sort((a, b) => a.score - b.score)) {
    const v = r.verdict === 'TRUSTED' ? green('TRUSTED') : r.verdict === 'CAUTION' ? yellow('CAUTION') : red('BLOCK  ');
    console.log(
      `  ${String(r.score).padStart(5)}  ${v}  ${r.approved ? green('   yes  ') : gray('    no  ')}  ${r.scannedAt.replace('T', ' ').slice(0, 19)}  ${r.key}`,
    );
  }
  console.log('');
  registry.close();
  return 0;
}

/**
 * @param {string[]} positionals
 */
async function cmdForget(positionals) {
  if (!positionals.length) {
    console.error(red('\n  forget needs a target.\n'));
    return 3;
  }
  const registry = await openRegistry();
  const resolved = await resolveTarget(positionals[0], { offline: true });
  const key = identityKey(resolved);
  const removed = registry.forget(key);
  console.log('');
  console.log(removed ? green(`  Removed ${removed} record(s) for ${key}`) : gray(`  Nothing stored for ${key}`));
  console.log('');
  registry.close();
  return 0;
}

/**
 * @param {string[]} positionals
 */
function cmdExplain(positionals) {
  if (!positionals.length) {
    console.error(red('\n  explain needs a rule id, e.g. trustscan explain INJ003\n'));
    return 3;
  }
  const id = positionals[0].toUpperCase();

  const staticRule = STATIC_RULES.find((r) => r.id === id);
  if (staticRule) {
    console.log('');
    console.log(`  ${bold(id)}  ${staticRule.title}`);
    console.log(gray(`  severity ${staticRule.severity} · confidence ${(staticRule.confidence * 100).toFixed(0)}% · category code`));
    console.log('');
    console.log(`  ${bold('Why it matters')}`);
    console.log(`  ${staticRule.why}`);
    console.log('');
    console.log(`  ${bold('How to fix')}`);
    console.log(`  ${staticRule.fix}`);
    console.log('');
    console.log(gray(`  pattern: ${staticRule.re.source.slice(0, 160)}`));
    console.log('');
    return 0;
  }

  const secretRule = SECRET_RULES.find((r) => r.id === id);
  if (secretRule) {
    console.log('');
    console.log(`  ${bold(id)}  Leaked credential: ${secretRule.name}`);
    console.log(gray(`  severity ${secretRule.severity} · confidence ${(secretRule.confidence * 100).toFixed(0)}% · category secrets`));
    console.log('');
    console.log('  A credential of this type was found committed in the package source.');
    console.log('  Anyone who downloads the package has it, and removing the line is not');
    console.log('  enough: published tarballs and git history keep the old value.');
    console.log('');
    console.log(`  ${bold('How to fix')}`);
    console.log('  Revoke the credential at the provider, issue a new one, and load it');
    console.log('  from the environment instead of the source tree.');
    console.log('');
    return 0;
  }

  const prefixHelp = {
    INJ: [
      'Prompt injection / tool poisoning.',
      '',
      'An MCP client reads tool names, descriptions and schemas and treats them as',
      'trustworthy guidance. A server can therefore attack the model through its own',
      'metadata, with no code vulnerability at all. INJ rules look for text that is',
      'addressed to the model rather than the user: instruction overrides, requests',
      'for secrecy, fake chat roles, credential paths, exfiltration destinations,',
      'invisible Unicode, and encoded payloads.',
    ],
    SEC: ['Static code analysis — dangerous sinks and patterns in the server source.'],
    SKT: ['Secret leak — a credential committed into the package.'],
    DEP: ['Dependency risk — known vulnerabilities, install hooks, unauditable sources.'],
    PRM: ['Over-privilege — the server can do more than its stated purpose requires.'],
    PRV: ['Provenance — who published this, how old is it, is anyone maintaining it.'],
    TYP: ['Typosquatting / impersonation — the name imitates a known-good package.'],
    DRF: ['Drift — the tool surface changed after the server was approved.'],
    GEN: ['Scan metadata — what did and did not run during this scan.'],
  };

  const prefix = id.slice(0, 3);
  const help = prefixHelp[/** @type {keyof typeof prefixHelp} */ (prefix)];

  if (help) {
    console.log('');
    console.log(`  ${bold(prefix + '***')}  rule family`);
    console.log('');
    for (const line of help) console.log('  ' + line);
    console.log('');
    console.log(gray(`  No specific text for ${id}. Rules in this family are defined in src/analyzers/.`));
    console.log('');
    return 0;
  }

  console.log('');
  console.log(yellow(`  Unknown rule id "${id}".`));
  console.log(gray('  Rule families: INJ, SEC, SKT, DEP, PRM, PRV, TYP, DRF, GEN\n'));
  return 3;
}

/**
 * @param {any} values
 */
async function cmdDashboard(values) {
  const port = values.port ? Number(values.port) : Number(process.env.PORT || 4173);
  const host = values.host ? String(values.host) : '127.0.0.1';

  const { server, url } = await startDashboard({ port, host });
  console.log('');
  console.log(`  ${bold(cyan('MCP Server Trust Scanner Dashboard'))}`);
  console.log(`  ${green('●')} Listening at ${bold(url)}`);
  console.log(gray('  Press Ctrl+C to stop.\n'));

  await new Promise((resolveDone) => {
    const shutdown = () => {
      server.close(() => resolveDone(0));
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
  return 0;
}

// ---------------------------------------------------------------------------

main()
  .then((code) => {
    cleanupTempDirs();
    process.exit(code ?? 0);
  })
  .catch((err) => {
    cleanupTempDirs();
    console.error(red(`\n  Scan failed: ${err?.message || err}`));
    if (process.env.DEBUG) console.error(err?.stack);
    process.exit(3);
  });
