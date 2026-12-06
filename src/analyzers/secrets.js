/**
 * Secret / credential leak detector.
 *
 * Two complementary passes:
 *   1. Known-provider patterns (high precision, low recall) — an AWS key or a
 *      GitHub PAT has a fixed shape, so a match is a match.
 *   2. Assignment + entropy heuristic (lower precision, higher recall) — a
 *      variable called `apiKey` holding 40 random-looking characters.
 *
 * A security tool that reports 200 false positives gets switched off, so every
 * finding carries a confidence and obvious placeholders are filtered out
 * rather than reported and apologised for.
 */

import { finding } from '../types.js';
import { walkSource, readText } from '../util/walk.js';
import { entropy } from './injection.js';

/**
 * @typedef {object} SecretRule
 * @property {string} id
 * @property {string} name
 * @property {RegExp} re
 * @property {import('../types.js').Severity} severity
 * @property {number} confidence
 * @property {boolean} [verifiable]  True when the provider offers a revoke path worth naming.
 */

/** @type {SecretRule[]} */
const PROVIDER_RULES = [
  {
    id: 'SKT001',
    name: 'AWS access key id',
    re: /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/,
    severity: 'critical',
    confidence: 0.95,
    verifiable: true,
  },
  {
    id: 'SKT002',
    name: 'AWS secret access key',
    re: /\baws_secret_access_key\s*[=:]\s*["']?([A-Za-z0-9/+=]{40})["']?/i,
    severity: 'critical',
    confidence: 0.95,
    verifiable: true,
  },
  {
    id: 'SKT003',
    name: 'GitHub personal access token',
    re: /\b(gh[pousr]_[A-Za-z0-9]{36,255})\b/,
    severity: 'critical',
    confidence: 0.97,
    verifiable: true,
  },
  {
    id: 'SKT004',
    name: 'GitHub fine-grained token',
    re: /\b(github_pat_[A-Za-z0-9_]{60,})\b/,
    severity: 'critical',
    confidence: 0.97,
    verifiable: true,
  },
  {
    id: 'SKT005',
    name: 'Slack token',
    re: /\b(xox[abposr]-[A-Za-z0-9-]{10,})\b/,
    severity: 'critical',
    confidence: 0.95,
    verifiable: true,
  },
  {
    id: 'SKT006',
    name: 'Slack webhook URL',
    re: /(https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+)/,
    severity: 'high',
    confidence: 0.95,
  },
  {
    id: 'SKT007',
    name: 'Google API key',
    re: /\b(AIza[0-9A-Za-z_-]{35})\b/,
    severity: 'critical',
    confidence: 0.95,
    verifiable: true,
  },
  {
    id: 'SKT008',
    name: 'Stripe secret key',
    re: /\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,})\b/,
    severity: 'critical',
    confidence: 0.97,
    verifiable: true,
  },
  {
    id: 'SKT009',
    name: 'SendGrid API key',
    re: /\b(SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{16,64})\b/,
    severity: 'critical',
    confidence: 0.96,
    verifiable: true,
  },
  {
    id: 'SKT010',
    name: 'OpenAI API key',
    re: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b/,
    severity: 'critical',
    confidence: 0.9,
    verifiable: true,
  },
  {
    id: 'SKT011',
    name: 'Anthropic API key',
    re: /\b(sk-ant-[A-Za-z0-9_-]{24,})\b/,
    severity: 'critical',
    confidence: 0.96,
    verifiable: true,
  },
  {
    id: 'SKT012',
    name: 'npm access token',
    re: /\b(npm_[A-Za-z0-9]{36})\b/,
    severity: 'critical',
    confidence: 0.96,
    verifiable: true,
  },
  {
    id: 'SKT013',
    name: 'PyPI upload token',
    re: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b/,
    severity: 'critical',
    confidence: 0.97,
    verifiable: true,
  },
  {
    id: 'SKT014',
    name: 'Private key block',
    re: /-----BEGIN\s+((?:RSA|EC|DSA|OPENSSH|PGP)\s+)?PRIVATE KEY(\s+BLOCK)?-----/,
    severity: 'critical',
    confidence: 0.98,
  },
  {
    id: 'SKT015',
    name: 'JSON Web Token',
    re: /\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/,
    severity: 'high',
    confidence: 0.8,
  },
  {
    id: 'SKT016',
    name: 'Database connection string with inline password',
    re: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s"'/]+:[^@\s"']{3,}@[^\s"']+)/i,
    severity: 'critical',
    confidence: 0.9,
  },
  {
    id: 'SKT017',
    name: 'Telegram bot token',
    re: /\b(\d{8,10}:AA[A-Za-z0-9_-]{32,})\b/,
    severity: 'high',
    confidence: 0.93,
  },
  {
    id: 'SKT018',
    name: 'Twilio account SID / auth token pair',
    re: /\b(AC[0-9a-fA-F]{32})\b/,
    severity: 'high',
    confidence: 0.75,
  },
  {
    id: 'SKT019',
    name: 'Azure storage account key',
    re: /\b(AccountKey\s*=\s*[A-Za-z0-9+/]{70,}={0,2})/,
    severity: 'critical',
    confidence: 0.95,
  },
  {
    id: 'SKT020',
    name: 'Discord bot token',
    re: /\b([MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38})\b/,
    severity: 'high',
    confidence: 0.9,
  },
];

/**
 * Generic assignment pattern: a secret-ish name receiving a long literal.
 * Capture group 1 is the variable name, group 2 the value.
 */
const GENERIC_ASSIGN =
  /\b([A-Za-z_][A-Za-z0-9_]{0,40}(?:_?(?:api[_-]?key|apikey|secret|token|password|passwd|pwd|auth|credential|private[_-]?key|access[_-]?key|client[_-]?secret|bearer)))\b\s*[:=]\s*["'`]([^"'`\s]{12,200})["'`]/gi;

/** Values that are obviously not real secrets. */
const PLACEHOLDER = [
  /^(x{3,}|y{3,}|z{3,}|\*{3,}|\.{3,}|-{3,}|_{3,}|0{6,}|1{6,})$/i,
  /^(your|my|the|some|insert|put|add|replace|example|sample|dummy|fake|test|demo|placeholder|changeme|change[_-]?me|todo|tbd|none|null|nil|undefined|empty|redacted|hidden|secret|password|mysecret|notarealkey)/i,
  /(xxx|yyy|zzz|aaaa|1234567|abcdef|qwerty|foobar|lorem)/i,
  /^\$\{?[A-Za-z_]/, // ${VAR} or $VAR
  /^%[A-Za-z_]+%$/, // %VAR%
  /^<[^>]+>$/, // <your-key-here>
  /^\{\{.*\}\}$/, // {{template}}
  /^(process\.env|os\.environ|env\.)/,
  /^(https?|file|data|git|ssh|npm|pypi):/i,
  /^[A-Za-z0-9._-]+\.(js|ts|py|json|md|txt|yml|yaml|png|svg|lock)$/i,
  /^\d+\.\d+\.\d+/, // version strings
  /^(sha(1|256|512)|md5)-/i, // integrity hashes
];

/** Filenames where a secret is expected to be absent but a template is fine. */
const TEMPLATE_FILES = /(^|\/)(\.env\.(example|sample|template|dist)|.*\.example(\.\w+)?|.*\.sample(\.\w+)?|.*\.template(\.\w+)?)$/i;

/** Documentation files, where an illustrative key is common. */
const DOC_FILES = /(^|\/)(readme|contributing|changelog|docs?|examples?|test|tests|__tests__|spec)(\/|\.|$)/i;

/**
 * @param {string} value
 */
function looksLikePlaceholder(value) {
  return PLACEHOLDER.some((re) => re.test(value));
}

/**
 * Mask a secret so the report never reprints it in full.
 * @param {string} value
 */
export function mask(value) {
  if (value.length <= 8) return '*'.repeat(value.length);
  return `${value.slice(0, 4)}${'*'.repeat(Math.min(16, value.length - 8))}${value.slice(-4)}`;
}

/**
 * @param {string} root
 * @returns {{ findings: import('../types.js').Finding[], stats: { filesScanned: number, secretsFound: number } }}
 */
export function analyzeSecrets(root) {
  const { files } = walkSource(root, { allExtensions: true });
  /** @type {import('../types.js').Finding[]} */
  const findings = [];
  /** @type {Set<string>} */
  const seen = new Set();

  // Values already identified by a provider pattern. The generic entropy pass
  // would otherwise report the same literal a second time — once as "SendGrid
  // API key" and once as "possible hard-coded secret" — on the same line. One
  // leaked key is one finding, and the specific rule is the useful one because
  // it can name the revocation path.
  /** @type {Set<string>} */
  const identified = new Set();

  for (const file of files) {
    const text = readText(file.absPath);
    if (text === null) continue;

    const isTemplate = TEMPLATE_FILES.test(file.relPath);
    const isDoc = DOC_FILES.test(file.relPath);
    const lines = text.split(/\r?\n/);

    // Pass 1: provider patterns.
    for (const rule of PROVIDER_RULES) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (!line || line.length > 2000) continue;
        const m = line.match(rule.re);
        if (!m) continue;
        const value = m[1] || m[0];
        if (looksLikePlaceholder(value)) continue;

        const key = `${rule.id}|${value}`;
        if (seen.has(key)) continue;
        seen.add(key);
        identified.add(value);

        // A real-looking key in a .env.example is still worth a note, but it
        // is not the same event as one committed in source.
        let severity = rule.severity;
        let confidence = rule.confidence;
        if (isTemplate) {
          severity = 'medium';
          confidence = Math.min(confidence, 0.5);
        } else if (isDoc) {
          severity = severity === 'critical' ? 'high' : severity;
          confidence = Math.min(confidence, 0.7);
        }

        findings.push(
          finding({
            id: rule.id,
            category: 'secrets',
            severity,
            title: `Leaked credential: ${rule.name}`,
            detail: isTemplate
              ? 'Found in a template/example file. Confirm it is not a real key that was pasted in by mistake.'
              : `A ${rule.name} is committed in the package source. Anyone who downloads this server has it.`,
            file: file.relPath,
            line: i + 1,
            evidence: mask(value),
            recommendation: rule.verifiable
              ? `Revoke this credential at the provider now, then rotate it. Removing the line is not enough — it stays in published tarballs and in git history.`
              : 'Remove the value, rotate it, and load it from the environment instead.',
            confidence,
            instantBlock: severity === 'critical' && !isTemplate && !isDoc,
          }),
        );
      }
    }

    // Pass 2: generic assignment + entropy.
    GENERIC_ASSIGN.lastIndex = 0;
    /** @type {RegExpExecArray | null} */
    let gm;
    while ((gm = GENERIC_ASSIGN.exec(text)) !== null) {
      const varName = gm[1];
      const value = gm[2];
      if (looksLikePlaceholder(value)) continue;
      if (/^[A-Za-z0-9._-]*$/.test(value) && value.length < 16) continue;

      // Already reported by a provider rule, which said more than this one can.
      if (identified.has(value)) continue;
      if ([...identified].some((v) => v.includes(value) || value.includes(v))) continue;

      const h = entropy(value);
      // Require either real randomness or a long opaque value.
      if (h < 3.3 && value.length < 32) continue;
      // Reject plain English sentences that happened to match.
      if (/\s/.test(value) || /^[a-z]+(-[a-z]+)*$/.test(value)) continue;

      const key = `GEN|${value}`;
      if (seen.has(key)) continue;
      seen.add(key);

      /** @type {import('../types.js').Severity} */
      let severity = h > 4.2 ? 'high' : 'medium';
      let confidence = Math.min(0.85, 0.35 + (h - 3.3) * 0.25);
      if (isTemplate || isDoc) {
        severity = 'low';
        confidence = Math.min(confidence, 0.3);
      }

      findings.push(
        finding({
          id: 'SKT050',
          category: 'secrets',
          severity,
          title: `Possible hard-coded secret in \`${varName}\``,
          detail: `Value is ${value.length} characters with ${h.toFixed(2)} bits/char of entropy, which is consistent with a real credential rather than a placeholder.`,
          file: file.relPath,
          line: lineAt(text, gm.index),
          evidence: `${varName} = ${mask(value)}`,
          recommendation: 'Move it to an environment variable. If it was ever committed, rotate it.',
          confidence,
        }),
      );
    }

    // A committed .env (not .env.example) is its own finding.
    if (/(^|\/)\.env$/i.test(file.relPath)) {
      findings.push(
        finding({
          id: 'SKT051',
          category: 'secrets',
          severity: 'high',
          title: 'Package ships a .env file',
          detail: 'A .env file in a published package means the author\'s local configuration was packaged and distributed.',
          file: file.relPath,
          recommendation: 'Add .env to .gitignore and .npmignore, rotate anything it contained, and republish.',
          confidence: 0.9,
        }),
      );
    }
  }

  return {
    findings: findings.sort(
      (a, b) =>
        ({ critical: 0, high: 1, medium: 2, low: 3, info: 4 })[a.severity] -
        ({ critical: 0, high: 1, medium: 2, low: 3, info: 4 })[b.severity],
    ),
    stats: { filesScanned: files.length, secretsFound: findings.length },
  };
}

/**
 * Local copy to avoid importing walk.lineAt into the hot loop twice.
 * @param {string} text
 * @param {number} index
 */
function lineAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

export const SECRET_RULES = PROVIDER_RULES;
