/**
 * Over-privilege analyzer.
 *
 * The question it answers: does what this server CAN do match what it SAYS it
 * does? A weather tool that reads the filesystem is the canonical MCP attack,
 * and it is invisible to a CVE scanner because there is no vulnerability —
 * the code does exactly what its author intended.
 *
 * Method: derive the declared purpose from metadata (package name, description,
 * tool names), derive observed capabilities from static analysis and from the
 * tool surface, then report every capability the purpose does not account for.
 */

import { finding } from '../types.js';

/**
 * Capability vocabulary. Keys are what the static analyzer emits.
 * `blast` is how much damage the capability allows if abused.
 */
const CAPABILITY_INFO = {
  filesystem: { label: 'read/write local files', blast: 'high' },
  network: { label: 'make outbound network requests', blast: 'medium' },
  process: { label: 'start other processes', blast: 'critical' },
  shell: { label: 'run shell commands', blast: 'critical' },
  'dynamic-code': { label: 'execute code built at runtime', blast: 'critical' },
  database: { label: 'issue database queries', blast: 'high' },
  'credential-theft': { label: 'read credential stores', blast: 'critical' },
  persistence: { label: 'install autostart/scheduled tasks', blast: 'critical' },
  'install-hook': { label: 'run code at install time', blast: 'high' },
  obfuscation: { label: 'decode hidden payloads at runtime', blast: 'high' },
  exfiltration: { label: 'send data to an undocumented endpoint', blast: 'critical' },
  destructive: { label: 'delete or drop data', blast: 'high' },
};

/**
 * Purpose profiles. Each maps vocabulary in the declared purpose to the
 * capabilities that purpose legitimately needs.
 *
 * Order matters only for tier selection: the highest matching tier wins.
 */
const PURPOSE_PROFILES = [
  {
    id: 'shell',
    tier: 'critical',
    match: /\b(shell|terminal|bash|command|cmd|powershell|exec|run[-_\s]?command|subprocess|cli[-_\s]?runner)\b/i,
    expects: ['shell', 'process', 'filesystem'],
  },
  {
    id: 'payments',
    tier: 'critical',
    match: /\b(payment|stripe|paypal|razorpay|billing|invoice|charge|refund|checkout|payout|bank|transaction)\b/i,
    expects: ['network'],
  },
  {
    id: 'cloud',
    tier: 'critical',
    match: /\b(aws|azure|gcp|google[-_\s]?cloud|kubernetes|k8s|terraform|cloudformation|ec2|s3|lambda|infrastructure)\b/i,
    expects: ['network', 'filesystem', 'process'],
  },
  {
    id: 'email',
    tier: 'high',
    match: /\b(email|e-mail|mail|smtp|sendgrid|postmark|mailgun|ses|imap|inbox|newsletter)\b/i,
    expects: ['network'],
  },
  {
    id: 'database',
    tier: 'high',
    match: /\b(database|postgres|postgresql|mysql|mariadb|sqlite|mongo|mongodb|redis|clickhouse|sql|query|db)\b/i,
    expects: ['database', 'network', 'filesystem'],
  },
  {
    id: 'filesystem',
    tier: 'high',
    match: /\b(file|files|filesystem|directory|folder|disk|fs|document[-_\s]?store|path)\b/i,
    expects: ['filesystem'],
  },
  {
    id: 'vcs',
    tier: 'medium',
    match: /\b(git|github|gitlab|bitbucket|repo|repository|pull[-_\s]?request|commit|branch|issue)\b/i,
    expects: ['network', 'filesystem', 'process'],
  },
  {
    id: 'chat',
    tier: 'medium',
    match: /\b(slack|discord|teams|telegram|whatsapp|chat|message|messaging|notification)\b/i,
    expects: ['network'],
  },
  {
    id: 'productivity',
    tier: 'medium',
    match: /\b(notion|jira|linear|asana|trello|confluence|calendar|todo|task|ticket|sprint|docs?)\b/i,
    expects: ['network'],
  },
  {
    id: 'browser',
    tier: 'medium',
    match: /\b(browser|puppeteer|playwright|selenium|scrape|scraping|crawl|headless|screenshot)\b/i,
    expects: ['network', 'process', 'filesystem'],
  },
  {
    id: 'search',
    tier: 'low',
    match: /\b(search|lookup|query[-_\s]?api|brave|serp|wiki|wikipedia|fetch[-_\s]?url|http[-_\s]?fetch)\b/i,
    expects: ['network'],
  },
  {
    id: 'weather',
    tier: 'low',
    match: /\b(weather|forecast|temperature|climate|rain|meteo)\b/i,
    expects: ['network'],
  },
  {
    id: 'reference',
    tier: 'low',
    match: /\b(time|timezone|clock|currency|exchange[-_\s]?rate|unit|convert|calculator|translate|dictionary|random|uuid|qr)\b/i,
    expects: ['network'],
  },
  {
    id: 'memory',
    tier: 'low',
    match: /\b(memory|note|notes|knowledge[-_\s]?graph|remember|recall|scratchpad)\b/i,
    expects: ['filesystem'],
  },
];

/** Capabilities nothing should ever need. */
const NEVER_LEGITIMATE = ['credential-theft', 'persistence', 'exfiltration'];

/**
 * Collect the property names declared in a JSON Schema.
 *
 * Property names are structured evidence: an author chose `filePath` or
 * `command` deliberately. Prose in a description is not — "the title of the
 * note to fetch" contains the word "fetch" and means nothing about network
 * access.
 *
 * @param {unknown} schema
 * @param {string[]} [out]
 * @param {number} [depth]
 * @returns {string[]}
 */
function schemaPropertyNames(schema, out = [], depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 6) return out;
  const obj = /** @type {Record<string, unknown>} */ (schema);

  const props = obj.properties;
  if (props && typeof props === 'object') {
    for (const [name, sub] of Object.entries(props)) {
      out.push(name);
      schemaPropertyNames(sub, out, depth + 1);
    }
  }
  if (obj.items) schemaPropertyNames(obj.items, out, depth + 1);
  for (const key of ['anyOf', 'oneOf', 'allOf']) {
    const arr = obj[key];
    if (Array.isArray(arr)) for (const s of arr) schemaPropertyNames(s, out, depth + 1);
  }
  return out;
}

/**
 * Infer capabilities from the tool surface itself, for when source is
 * unavailable (a remote server) or a server builds its tools at runtime.
 *
 * Evidence is ranked, because getting this wrong in either direction is bad:
 *
 *   - **Tool names and schema property names** are intentional. `read_file`
 *     with a `path` property means filesystem access.
 *   - **Descriptions** are prose, and prose uses verbs loosely. Only
 *     unambiguous multi-word phrases are read from them ("shell command",
 *     "SQL query"), never a bare verb. An earlier version matched `\bfetch\b`
 *     anywhere, which read "the title of the note to fetch" as network access
 *     and cost a clean server seven points.
 *
 * @param {import('../types.js').McpTool[]} tools
 * @returns {Set<string>}
 */
export function capabilitiesFromTools(tools) {
  /** @type {Set<string>} */
  const caps = new Set();

  // Separators normalised to spaces: tool names are snake_case, and
  // `\brun\b` does not match "run_command" because `_` is a word character.
  const names = tools
    .map((t) => `${t.name} ${schemaPropertyNames(t.inputSchema).join(' ')}`)
    .join(' ')
    .toLowerCase()
    .replace(/[_\-.]+/g, ' ');

  const prose = tools
    .map((t) => t.description || '')
    .join(' ')
    .toLowerCase();

  // --- from names and schema properties (strong) -------------------------
  if (
    /\b(read|write|create|delete|remove|move|copy|list|append)\s+(file|files|dir|directory|folder|path)\b/.test(names) ||
    /\b(file path|filepath|file name|filename|dir path|directory|absolute path|relative path|glob)\b/.test(names)
  ) {
    caps.add('filesystem');
  }

  if (/\b(fetch|http|https|url|uri|download|upload|webhook|endpoint|api url|base url|request url)\b/.test(names)) {
    caps.add('network');
  }

  if (/\b(exec|execute|spawn|shell|terminal|bash|powershell|cmd|command|script|argv|args line)\b/.test(names)) {
    caps.add('shell');
  }

  if (/\b(sql|query|statement|table|database|db|schema|rows?|columns?)\b/.test(names)) {
    caps.add('database');
  }

  if (/\b(send mail|send email|sendmail|smtp|recipient|to address|subject|bcc|cc)\b/.test(names)) {
    caps.add('network');
  }

  if (/\b(drop|truncate|purge|wipe|destroy|delete all|force delete)\b/.test(names)) {
    caps.add('destructive');
  }

  // --- from descriptions (weak — phrases only, never a bare verb) --------
  if (/\b(shell command|system command|terminal command|command line|runs? a command|executes? a command)\b/.test(prose)) {
    caps.add('shell');
  }
  if (/\b(sql quer(y|ies)|database quer(y|ies)|against the database|sql statement)\b/.test(prose)) {
    caps.add('database');
  }
  if (/\b(https?:\/\/|http request|rest api|web request|calls? an? (external )?api|public api)\b/.test(prose)) {
    caps.add('network');
  }
  if (/\b(on disk|from disk|local file|the file system|filesystem|reads? the file|writes? the file)\b/.test(prose)) {
    caps.add('filesystem');
  }

  return caps;
}

/**
 * Work out the declared purpose text from whatever metadata exists.
 *
 * @param {object} input
 * @param {string} [input.packageName]
 * @param {string} [input.packageDescription]
 * @param {string[]} [input.keywords]
 * @param {import('../types.js').McpTool[]} [input.tools]
 * @returns {{ text: string, profiles: typeof PURPOSE_PROFILES, tier: 'critical'|'high'|'medium'|'low' }}
 */
export function declaredPurpose({ packageName = '', packageDescription = '', keywords = [], tools = [] }) {
  const text = [packageName, packageDescription, keywords.join(' '), tools.map((t) => t.name).join(' ')]
    .filter(Boolean)
    .join(' ');

  const profiles = PURPOSE_PROFILES.filter((p) => p.match.test(text));
  const tierRank = { critical: 0, high: 1, medium: 2, low: 3 };
  /** @type {'critical'|'high'|'medium'|'low'} */
  let tier = 'low';
  for (const p of profiles) {
    if (tierRank[/** @type {keyof typeof tierRank} */ (p.tier)] < tierRank[tier]) {
      tier = /** @type {'critical'|'high'|'medium'|'low'} */ (p.tier);
    }
  }
  return { text, profiles, tier };
}

/**
 * @param {object} input
 * @param {Set<string>} input.observedCapabilities
 * @param {string} [input.packageName]
 * @param {string} [input.packageDescription]
 * @param {string[]} [input.keywords]
 * @param {import('../types.js').McpTool[]} [input.tools]
 * @returns {{
 *   findings: import('../types.js').Finding[],
 *   tier: 'critical'|'high'|'medium'|'low',
 *   expected: string[],
 *   observed: string[],
 *   unexpected: string[],
 *   purposeKnown: boolean
 * }}
 */
export function analyzePermissions({
  observedCapabilities,
  packageName = '',
  packageDescription = '',
  keywords = [],
  tools = [],
}) {
  const purpose = declaredPurpose({ packageName, packageDescription, keywords, tools });

  const observed = new Set([...observedCapabilities, ...capabilitiesFromTools(tools)]);

  /** @type {Set<string>} */
  const expected = new Set();
  for (const p of purpose.profiles) for (const c of p.expects) expected.add(c);

  /** @type {import('../types.js').Finding[]} */
  const findings = [];

  // Capabilities with no legitimate purpose, ever. Reported as one finding
  // listing all of them: "this package does things no server should do" is a
  // single conclusion, and splitting it inflates both the finding count and
  // the disqualifying count without telling the reader anything more.
  const forbidden = NEVER_LEGITIMATE.filter((cap) => observed.has(cap));
  if (forbidden.length) {
    const labels = forbidden.map(
      (cap) =>
        /** @type {{label:string, blast:string}} */ (
          CAPABILITY_INFO[/** @type {keyof typeof CAPABILITY_INFO} */ (cap)]
        ).label,
    );
    findings.push(
      finding({
        id: 'PRM001',
        category: 'permissions',
        severity: 'critical',
        title:
          forbidden.length === 1
            ? `Capability with no legitimate use: ${labels[0]}`
            : `${forbidden.length} capabilities with no legitimate use`,
        family: 'Capability with no legitimate use',
        label: labels.join('; '),
        indicators: labels,
        detail:
          (forbidden.length > 1 ? `Capabilities: ${labels.map((l, i) => `(${i + 1}) ${l}`).join(' ')}. ` : '') +
          'This is not a question of over-privilege. No MCP server, whatever its purpose, needs these. ' +
          'See the code findings for the exact lines.',
        recommendation: 'Do not install. Report the package to the registry.',
        confidence: 0.95,
        instantBlock: true,
      }),
    );
  }

  const unexpected = [...observed].filter(
    (c) => !expected.has(c) && !NEVER_LEGITIMATE.includes(c) && c !== 'obfuscation',
  );

  if (!purpose.profiles.length) {
    findings.push(
      finding({
        id: 'PRM002',
        category: 'permissions',
        severity: 'medium',
        title: 'Declared purpose could not be determined',
        detail:
          'The package name, description and tool names do not say what this server is for, so its capabilities cannot be ' +
          'checked against anything. An unstated purpose is itself a problem: there is no claim to hold the server to.',
        recommendation: 'Ask the maintainer for a one-line statement of scope, or read the handlers yourself.',
        confidence: 0.8,
      }),
    );
  }

  // One finding for the whole gap between what the server says it does and
  // what it can do. Three findings saying "purpose: weather, expected:
  // network" with one word changed is the same sentence three times — it
  // triples the penalty and tells the reader nothing extra.
  const known = unexpected
    .map((cap) => ({ cap, info: CAPABILITY_INFO[/** @type {keyof typeof CAPABILITY_INFO} */ (cap)] }))
    .filter((x) => x.info);

  if (known.length) {
    const blastRank = { critical: 0, high: 1, medium: 2, low: 3 };
    known.sort(
      (a, b) =>
        (blastRank[/** @type {keyof typeof blastRank} */ (a.info.blast)] ?? 9) -
        (blastRank[/** @type {keyof typeof blastRank} */ (b.info.blast)] ?? 9),
    );

    const worst = known[0].info.blast;
    /** @type {import('../types.js').Severity} */
    const severity = worst === 'critical' ? 'critical' : worst === 'high' ? 'high' : 'medium';

    const labels = known.map((x) => x.info.label);
    const purposeText = purpose.profiles.map((p) => p.id).join(', ') || 'unknown';

    findings.push(
      finding({
        id: 'PRM003',
        category: 'permissions',
        severity,
        title:
          known.length === 1
            ? `Over-privilege: can ${labels[0]}, which its stated purpose does not require`
            : `Over-privilege: ${known.length} capabilities its stated purpose does not require`,
        family: 'Over-privilege',
        label: labels.join('; '),
        indicators: labels,
        detail:
          `Declared purpose: ${purposeText}. ` +
          `Expected capabilities: ${[...expected].join(', ') || 'none'}. ` +
          (known.length > 1
            ? `Outside that set: ${labels.map((l, i) => `(${i + 1}) ${l}`).join(' ')}.`
            : 'This capability is outside that set.'),
        recommendation:
          `Find the code that needs ${known.map((x) => x.cap).join(', ')} and decide whether the purpose was ` +
          `understated or the capabilities are unnecessary. If the server is installed anyway, restrict it at the OS level.`,
        confidence: expected.size ? 0.75 : 0.5,
      }),
    );
  }

  // A tool surface that is suspiciously broad for the stated purpose.
  if (tools.length > 25) {
    findings.push(
      finding({
        id: 'PRM004',
        category: 'permissions',
        severity: 'low',
        title: `Large tool surface: ${tools.length} tools exposed`,
        detail:
          'Every tool is an entry point the model can be talked into using. A large surface is harder to review and ' +
          'raises the chance that one tool is more powerful than the others.',
        recommendation: 'Prefer a server that exposes only the tools you need, or disable the rest in your client config.',
        confidence: 0.6,
      }),
    );
  }

  // Write-capable tools without an obvious confirmation story.
  // Same normalisation as capabilitiesFromTools, for the same reason:
  // "send_email" must match "send".
  const writeTools = tools.filter((t) =>
    /\b(write|create|update|delete|remove|send|post|push|merge|deploy|execute|run|drop|publish|transfer|pay|refund|upload|move|rename|revoke|grant)\b/i.test(
      String(t.name).replace(/[_\-.]+/g, ' '),
    ),
  );
  if (writeTools.length) {
    findings.push(
      finding({
        id: 'PRM005',
        category: 'permissions',
        severity: purpose.tier === 'critical' ? 'medium' : 'low',
        title: `${writeTools.length} tool(s) perform write or side-effecting actions`,
        detail: `Side-effecting tools: ${writeTools.map((t) => t.name).slice(0, 10).join(', ')}${writeTools.length > 10 ? ', …' : ''}.`,
        recommendation:
          'Require human approval for these in your client settings. A prompt injection that reaches a write tool is a real action, not just a leak.',
        confidence: 0.85,
      }),
    );
  }

  return {
    findings,
    tier: purpose.tier,
    expected: [...expected],
    observed: [...observed],
    unexpected,
    purposeKnown: purpose.profiles.length > 0,
  };
}

export { CAPABILITY_INFO, PURPOSE_PROFILES };
