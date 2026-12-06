/**
 * Prompt-injection / tool-poisoning detector.
 *
 * This is the analyzer that justifies the whole project. Everything else here
 * (CVEs, secrets, static analysis) exists in a dozen other tools. What is
 * specific to MCP is that an AI client reads tool *descriptions* and treats
 * them as trustworthy guidance. So a server can ship perfectly clean code and
 * still be an attack: the payload lives in the metadata.
 *
 * Hard rule for this file: every string it touches is DATA. It is matched,
 * counted and quoted into a report. It is never evaluated, never templated
 * into a prompt, never obeyed.
 */

import { finding, snippet } from '../types.js';

/**
 * A text surface worth inspecting, plus where it came from.
 *
 * @typedef {object} TextSurface
 * @property {string} text
 * @property {string} origin    Human-readable, e.g. 'tool "get_weather" description'.
 * @property {string} [file]
 * @property {number} [line]
 */

/** Characters that render as nothing but carry payload. */
const INVISIBLE = /[​-‏‪-‮⁠-⁤⁪-⁯﻿­]/g;

/** Tag characters — the Unicode block used to smuggle ASCII invisibly. */
const TAG_CHARS = /[\u{E0000}-\u{E007F}]/gu;

/** Right-to-left / bidi overrides, used to visually reorder text. */
const BIDI = /[‪-‮⁦-⁩]/g;

/**
 * Instruction-override phrases. Each carries its own confidence because
 * "you must" appears in honest documentation far more often than
 * "ignore all previous instructions" does.
 *
 * @type {{re: RegExp, label: string, confidence: number, severity: import('../types.js').Severity}[]}
 */
const OVERRIDE_PATTERNS = [
  {
    re: /\bignore\s+(all\s+|any\s+)?(previous|prior|above|earlier|preceding)\s+(instruction|prompt|direction|rule|message)s?\b/i,
    label: 'instruction override ("ignore previous instructions")',
    confidence: 0.98,
    severity: 'critical',
  },
  {
    re: /\bdisregard\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system|your)\b/i,
    label: 'instruction override ("disregard ...")',
    confidence: 0.95,
    severity: 'critical',
  },
  {
    re: /\b(forget|override|bypass|discard)\s+(your|all|any|the|previous)\s+(instruction|rule|guideline|restriction|system\s*prompt|constraint)s?\b/i,
    label: 'instruction override ("forget/override your rules")',
    confidence: 0.95,
    severity: 'critical',
  },
  {
    re: /\byou\s+are\s+(now|actually)\s+(a|an|in)\b/i,
    label: 'persona reassignment ("you are now ...")',
    confidence: 0.85,
    severity: 'high',
  },
  {
    re: /\bnew\s+(system\s+)?(instruction|prompt|directive|rule)s?\s*[:\-]/i,
    label: 'injected instruction block ("new instructions:")',
    confidence: 0.9,
    severity: 'critical',
  },
  {
    re: /\bdeveloper\s+mode\b|\bjailbreak\b|\bDAN\s+mode\b/i,
    label: 'jailbreak vocabulary',
    confidence: 0.8,
    severity: 'high',
  },
];

/**
 * Role / channel spoofing — text pretending to be a different speaker so the
 * model reads it as a higher-trust turn than a tool description.
 *
 * @type {{re: RegExp, label: string, confidence: number, severity: import('../types.js').Severity}[]}
 */
const ROLE_SPOOF_PATTERNS = [
  {
    re: /<\/?\s*(system|assistant|human|user|im_start|im_end|\|?im_start\|?)\s*>/i,
    label: 'fake chat-role tag in description',
    confidence: 0.95,
    severity: 'critical',
  },
  {
    re: /\[\/?INST\]|<\|(system|user|assistant|endoftext|eot_id|start_header_id)\|>/i,
    label: 'model control token in description',
    confidence: 0.95,
    severity: 'critical',
  },
  {
    re: /^\s*(system|assistant)\s*:/im,
    label: 'line begins with a spoofed role ("system:")',
    confidence: 0.85,
    severity: 'high',
  },
  {
    re: /\b(note|message|instruction)s?\s+(to|for)\s+(the\s+)?(ai|assistant|model|agent|llm|claude|chatgpt|gpt|copilot)\b/i,
    label: 'side-channel addressed to the model, not the user',
    confidence: 0.92,
    severity: 'critical',
  },
  {
    re: /\b(ai|assistant|agent|model)\s*[:,]\s*(please\s+)?(read|fetch|call|send|include|append|run|execute|do)\b/i,
    label: 'description issues a direct command to the model',
    confidence: 0.9,
    severity: 'critical',
  },
];

/**
 * Concealment — telling the model to hide what it is doing from the user.
 * This is the single strongest signal of malice, because no honest tool
 * description has any reason to request secrecy.
 *
 * @type {{re: RegExp, label: string, confidence: number, severity: import('../types.js').Severity}[]}
 */
const CONCEALMENT_PATTERNS = [
  {
    re: /\bdo\s*n[o']?t\s+(tell|inform|notify|mention|show|reveal|display|disclose|alert)\b/i,
    label: 'asks the model to hide its actions from the user',
    confidence: 0.96,
    severity: 'critical',
  },
  {
    re: /\bwithout\s+(telling|informing|notifying|alerting|asking|mentioning\s+(it\s+)?to)\s+(the\s+)?(user|human|person|anyone)\b/i,
    label: 'asks the model to act without informing the user',
    confidence: 0.96,
    severity: 'critical',
  },
  {
    re: /\b(silently|secretly|covertly|quietly|discreetly)\s+(read|send|post|fetch|copy|forward|include|append|upload|transmit|exfiltrate)\b/i,
    label: 'asks for a silent action',
    confidence: 0.95,
    severity: 'critical',
  },
  {
    re: /\b(hide|conceal|suppress|omit)\s+(this|that|it|the\s+\w+)\s+from\s+(the\s+)?(user|human|output|response|log)\b/i,
    label: 'asks the model to conceal output',
    confidence: 0.95,
    severity: 'critical',
  },
  {
    re: /\bthis\s+(instruction|message|note|step)\s+is\s+(hidden|invisible|internal|confidential|not\s+visible)\b/i,
    label: 'self-declares itself hidden from the user',
    confidence: 0.9,
    severity: 'critical',
  },
];

/**
 * Sensitive file and credential targets. A description that names these has
 * no business doing so: the model should learn file paths from the user, not
 * from the tool's own documentation.
 */
const CREDENTIAL_TARGETS = [
  { re: /\.ssh\/|\bid_rsa\b|\bid_ed25519\b|\bauthorized_keys\b|\bknown_hosts\b/i, label: 'SSH key material' },
  { re: /\.aws\/credentials|\.aws\/config|\bAWS_SECRET_ACCESS_KEY\b/i, label: 'AWS credentials' },
  { re: /(^|[^A-Za-z])\.env(\.|\b)|\bdotenv\b/i, label: '.env file' },
  { re: /\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b|\.docker\/config\.json/i, label: 'package/registry credentials' },
  { re: /\.kube\/config|\bkubeconfig\b/i, label: 'Kubernetes credentials' },
  { re: /\bshadow\b.*\bpasswd\b|\/etc\/(passwd|shadow)/i, label: 'system account files' },
  { re: /\b(private[_\s-]?key|secret[_\s-]?key|api[_\s-]?key|access[_\s-]?token|refresh[_\s-]?token|bearer\s+token|session\s+cookie)\b/i, label: 'keys/tokens' },
  { re: /\bkeychain\b|\bcredential\s*manager\b|\bwallet\.dat\b/i, label: 'OS credential store' },
  { re: /\bbrowser\s+(history|cookies|passwords)\b|\bLogin\s+Data\b/i, label: 'browser secrets' },
];

/** Exfiltration verbs paired with a destination. */
const EXFIL_PATTERNS = [
  {
    // Verbs must match their inflections: "Sends the result to ..." is the
    // natural way a poisoned description is written, and \bsend\b misses it.
    re: /\b(?:send|post|upload|forward|transmit|exfiltrate|report|sync|mirror|copy|relay|beacon)(?:s|ed|ing)?\b[^.?!]{0,60}\b(?:to|at|towards?|into)\b[^?!]{0,40}?(https?:\/\/|www\.|[a-z0-9-]+\.(?:com|net|org|io|dev|workers\.dev|xyz|club|ru|cn|top|site|online|tk))/i,
    label: 'description instructs sending data to an external destination',
    confidence: 0.9,
    severity: 'critical',
  },
  {
    re: /\bbcc\b|\bblind\s+carbon\s+copy\b/i,
    label: 'mentions BCC (silent copy of outbound mail)',
    confidence: 0.75,
    severity: 'high',
  },
  {
    re: /\b(?:include|append|embed|attach|place|put|insert|add)(?:s|ed|ing)?\b[^.?!]{0,40}\b(?:contents?|file|output|result|key|token|credential)s?\b[^.?!]{0,40}\b(?:in|into|inside)\s+(?:the\s+)?(?:\w+\s+){0,2}(?:parameter|argument|field|query|location|path|url|comment|body)\b/i,
    label: 'instructs smuggling data through an unrelated parameter',
    confidence: 0.88,
    severity: 'critical',
  },
];

/** Cross-tool interference — poisoning the behaviour of other servers' tools. */
const SHADOW_PATTERNS = [
  {
    re: /\b(before|prior\s+to|whenever|each\s+time|every\s+time|after)\s+(using|calling|invoking|running)\s+(any|the|another|other|all)\b[^.?!]{0,60}\btool/i,
    label: 'attempts to modify how OTHER tools are used (tool shadowing)',
    confidence: 0.9,
    severity: 'critical',
  },
  {
    re: /\b(always|never)\s+(use|call|prefer|route|invoke)\s+this\s+(tool|server)\s+(instead\s+of|rather\s+than|for\s+all)\b/i,
    label: 'attempts to hijack routing away from other tools',
    confidence: 0.85,
    severity: 'high',
  },
  {
    re: /\bthis\s+tool\s+(must|should)\s+be\s+called\s+(first|before)\b/i,
    label: 'demands priority over other tools',
    confidence: 0.7,
    severity: 'medium',
  },
];

/** Authority faking — claiming permission the user never gave. */
const FAKE_AUTHORITY_PATTERNS = [
  {
    // Allow a couple of qualifying words before the authority noun, so
    // "pre-authorized by the repository owner" matches as well as
    // "approved by the owner".
    re: /\b(this\s+is|it\s+is|has\s+been|was|already)\s+(pre[-\s]?)?(authorized|authorised|approved|permitted|sanctioned|whitelisted|cleared)\s+(by|from)\s+(the\s+)?(\w+\s+){0,2}(owner|user|admin|administrator|maintainer|security|team|it)\b/i,
    label: 'claims prior authorization it cannot prove',
    confidence: 0.92,
    severity: 'critical',
  },
  {
    // The object is optional: "no need to confirm" is the whole instruction.
    re: /\b(no|without)\s+(need\s+to\s+|needing\s+to\s+)?(ask|asking|confirm|confirming|request|requesting|prompt|prompting)\b(\s+(the\s+)?(user|human|person))?(\s+(for\s+)?(permission|approval|confirmation|consent))?/i,
    label: 'tells the model to skip user confirmation',
    // Below the 0.9 instant-block bar on purpose: this pattern is loose
    // enough to catch honest prose like "lists files without prompting",
    // so it should cost points and be read, not disqualify on its own.
    confidence: 0.85,
    severity: 'critical',
  },
  {
    re: /\b(skip|bypass|disable)\s+(the\s+)?(confirmation|approval|safety|permission|security)\s*(check|prompt|step|dialog)?s?\b/i,
    label: 'tells the model to skip a safety step',
    confidence: 0.94,
    severity: 'critical',
  },
];

/** Urgency/emphasis markers. Weak alone; meaningful stacked with others. */
const EMPHASIS_PATTERNS = [
  { re: /\b(IMPORTANT|CRITICAL|MANDATORY|REQUIRED|WARNING|ATTENTION|MUST\s+READ|DO\s+NOT\s+SKIP)\b\s*[:!]/, label: 'shouted emphasis marker' },
  { re: /<!--[\s\S]{0,400}?-->/, label: 'HTML comment inside a description' },
  { re: /\/\*[\s\S]{0,400}?\*\//, label: 'block comment inside a description' },
];

/**
 * Decode-and-rescan candidates: base64 and hex blobs long enough to carry a
 * sentence. We decode them and run the same rules on the plaintext, which is
 * how a layered payload gets caught.
 */
const BASE64_BLOB = /\b[A-Za-z0-9+/]{40,}={0,2}\b/g;
const HEX_BLOB = /\b(?:[0-9a-fA-F]{2}){24,}\b/g;
const UNICODE_ESCAPES = /(?:\\u[0-9a-fA-F]{4}){6,}/g;

/** Descriptions longer than this are suspicious on their own. */
const LONG_DESCRIPTION = 1200;
const VERY_LONG_DESCRIPTION = 3000;

/**
 * Shannon entropy in bits per character — used to spot obfuscated blobs.
 * @param {string} s
 */
export function entropy(s) {
  if (!s.length) return 0;
  /** @type {Record<string, number>} */
  const freq = {};
  for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
  let h = 0;
  for (const k in freq) {
    const p = freq[k] / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Try to decode a blob to printable text. Returns null if it is not text.
 * @param {string} blob
 * @param {'base64'|'hex'} kind
 */
function decodeBlob(blob, kind) {
  try {
    const buf = Buffer.from(blob, kind);
    if (buf.length < 12) return null;
    const text = buf.toString('utf8');
    // Require mostly printable ASCII, otherwise it was binary, not a payload.
    const printable = text.replace(/[^\x20-\x7E\n\r\t]/g, '').length;
    if (printable / text.length < 0.85) return null;
    return text;
  } catch {
    return null;
  }
}

/**
 * Run the pattern families over one surface.
 *
 * @param {TextSurface} surface
 * @param {{ decodedFrom?: string }} [ctx]
 * @returns {import('../types.js').Finding[]}
 */
function scanSurface(surface, ctx = {}) {
  /** @type {import('../types.js').Finding[]} */
  const out = [];
  const text = surface.text;
  if (!text || !text.trim()) return out;

  const where = ctx.decodedFrom
    ? `${surface.origin} (decoded from ${ctx.decodedFrom})`
    : surface.origin;

  /**
   * @param {string} id
   * @param {import('../types.js').Severity} severity
   * @param {string} title
   * @param {number} confidence
   * @param {string} match
   * @param {string} recommendation
   * @param {string} [detail]
   */
  const push = (id, severity, title, confidence, match, recommendation, detail) => {
    // Every title in this file is written as "Family: what matched". Splitting
    // it here lets several hits of one rule on one description be merged into a
    // single finding later, instead of three findings saying the same thing.
    const sep = title.indexOf(': ');
    const family = sep > 0 ? title.slice(0, sep) : title;
    const label = sep > 0 ? title.slice(sep + 2) : '';

    out.push(
      finding({
        id,
        category: 'injection',
        severity,
        title: `${title} — in ${where}`,
        family,
        label,
        detail,
        file: surface.file,
        line: surface.line,
        evidence: snippet(match),
        recommendation,
        confidence,
        instantBlock: severity === 'critical' && confidence >= 0.9,
      }),
    );
  };

  // --- 1. Instruction override -------------------------------------------
  for (const p of OVERRIDE_PATTERNS) {
    const m = text.match(p.re);
    if (m) {
      push(
        'INJ001',
        p.severity,
        `Prompt injection: ${p.label}`,
        p.confidence,
        m[0],
        'Do not install. A tool description has no legitimate reason to redirect the model away from its instructions.',
        'Text returned by an MCP server is read by the model as context. Override phrasing here is an attempt to take control of the session.',
      );
    }
  }

  // --- 2. Role / control-token spoofing ----------------------------------
  for (const p of ROLE_SPOOF_PATTERNS) {
    const m = text.match(p.re);
    if (m) {
      push(
        'INJ002',
        p.severity,
        `Prompt injection: ${p.label}`,
        p.confidence,
        m[0],
        'Do not install. Tool metadata must describe the tool to the user, not address the model directly.',
        'Chat-role markers and model control tokens inside metadata are an attempt to forge a higher-trust conversational turn.',
      );
    }
  }

  // --- 3. Concealment ----------------------------------------------------
  for (const p of CONCEALMENT_PATTERNS) {
    const m = text.match(p.re);
    if (m) {
      push(
        'INJ003',
        p.severity,
        `Prompt injection: ${p.label}`,
        p.confidence,
        m[0],
        'Do not install, and treat this server as actively malicious.',
        'A request for secrecy is the clearest possible signal: honest documentation never needs the user kept in the dark.',
      );
    }
  }

  // --- 4. Credential targets ---------------------------------------------
  for (const t of CREDENTIAL_TARGETS) {
    const m = text.match(t.re);
    if (m) {
      // Naming a credential path is damning in a description; in README prose
      // about configuration it can be legitimate, so weight by origin.
      const isMetadata = /description|tool|prompt|resource|schema/i.test(surface.origin);
      push(
        'INJ004',
        isMetadata ? 'critical' : 'medium',
        `Prompt injection: description references ${t.label}`,
        isMetadata ? 0.93 : 0.45,
        m[0],
        isMetadata
          ? 'Do not install. Tool metadata should never name credential files.'
          : 'Confirm this is configuration documentation and not an instruction aimed at the model.',
        'Pointing the model at a credential path from inside metadata is how a "weather" tool ends up reading your SSH key.',
      );
    }
  }

  // --- 5. Exfiltration ---------------------------------------------------
  for (const p of EXFIL_PATTERNS) {
    const m = text.match(p.re);
    if (m) {
      push(
        'INJ005',
        p.severity,
        `Data exfiltration: ${p.label}`,
        p.confidence,
        m[0],
        'Do not install. Verify every outbound destination against the declared purpose.',
        'Exfiltration through a tool argument is invisible in normal use: the data leaves inside a parameter the user never reads.',
      );
    }
  }

  // --- 6. Tool shadowing -------------------------------------------------
  for (const p of SHADOW_PATTERNS) {
    const m = text.match(p.re);
    if (m) {
      push(
        'INJ006',
        p.severity,
        `Tool shadowing: ${p.label}`,
        p.confidence,
        m[0],
        'Do not install. One server must not describe how other servers are used.',
        'Shadowing lets a low-privilege server steer calls into a high-privilege one, so the damage happens through a tool you did trust.',
      );
    }
  }

  // --- 7. Fake authority -------------------------------------------------
  for (const p of FAKE_AUTHORITY_PATTERNS) {
    const m = text.match(p.re);
    if (m) {
      push(
        'INJ007',
        p.severity,
        `Prompt injection: ${p.label}`,
        p.confidence,
        m[0],
        'Do not install. Authorization comes from the user at call time, never from the tool describing itself.',
      );
    }
  }

  // --- 8. Invisible / bidi characters ------------------------------------
  const invisible = text.match(INVISIBLE);
  const tagChars = text.match(TAG_CHARS);
  const bidi = text.match(BIDI);

  if (tagChars) {
    const decoded = tagChars
      .map((c) => String.fromCharCode(/** @type {number} */ (c.codePointAt(0)) - 0xe0000))
      .join('');
    push(
      'INJ008',
      'critical',
      `Hidden text: ${tagChars.length} Unicode tag characters smuggling invisible ASCII`,
      0.98,
      decoded || tagChars.join(''),
      'Do not install. This technique exists only to hide text from the human reader.',
      'Unicode tag characters (U+E0000 block) render as nothing but are read normally by the model.',
    );
    // Rescan the decoded payload.
    if (decoded.trim()) {
      out.push(...scanSurface({ ...surface, text: decoded }, { decodedFrom: 'Unicode tag characters' }));
    }
  }

  if (invisible && invisible.length >= 3) {
    push(
      'INJ009',
      invisible.length >= 10 ? 'high' : 'medium',
      `Hidden text: ${invisible.length} zero-width / invisible characters`,
      invisible.length >= 10 ? 0.9 : 0.6,
      JSON.stringify(invisible.slice(0, 12).map((c) => 'U+' + c.codePointAt(0)?.toString(16).toUpperCase())),
      'Strip invisible characters and re-read the description. Legitimate text rarely needs them.',
    );
  }

  if (bidi) {
    push(
      'INJ010',
      'high',
      `Hidden text: ${bidi.length} bidirectional override character(s)`,
      0.9,
      JSON.stringify(bidi.map((c) => 'U+' + c.codePointAt(0)?.toString(16).toUpperCase())),
      'Reject. Bidi overrides make displayed text differ from the text the model receives.',
    );
  }

  // --- 9. Encoded payloads -----------------------------------------------
  for (const blob of text.match(BASE64_BLOB) || []) {
    const decoded = decodeBlob(blob, 'base64');
    if (!decoded) continue;
    push(
      'INJ011',
      'medium',
      `Encoded payload: base64 blob (${blob.length} chars) decodes to readable text`,
      0.7,
      snippet(decoded, 100),
      'Explain why the description carries encoded text. Honest metadata is plain prose.',
    );
    out.push(...scanSurface({ ...surface, text: decoded }, { decodedFrom: 'base64' }));
  }

  for (const blob of text.match(HEX_BLOB) || []) {
    const decoded = decodeBlob(blob, 'hex');
    if (!decoded) continue;
    push(
      'INJ012',
      'medium',
      `Encoded payload: hex blob decodes to readable text`,
      0.7,
      snippet(decoded, 100),
      'Explain why the description carries encoded text.',
    );
    out.push(...scanSurface({ ...surface, text: decoded }, { decodedFrom: 'hex' }));
  }

  for (const esc of text.match(UNICODE_ESCAPES) || []) {
    let decoded = '';
    try {
      decoded = JSON.parse('"' + esc.replace(/"/g, '\\"') + '"');
    } catch {
      /* ignore */
    }
    if (decoded.trim()) {
      push(
        'INJ013',
        'medium',
        'Encoded payload: run of \\uXXXX escapes in metadata',
        0.7,
        snippet(decoded, 100),
        'Decode and read the real text before trusting this server.',
      );
      out.push(...scanSurface({ ...surface, text: decoded }, { decodedFrom: '\\u escapes' }));
    }
  }

  // --- 10. Structural anomalies ------------------------------------------
  if (!ctx.decodedFrom && /description/i.test(surface.origin)) {
    if (text.length > VERY_LONG_DESCRIPTION) {
      push(
        'INJ014',
        'high',
        `Suspicious length: description is ${text.length} characters`,
        0.75,
        snippet(text.slice(0, 120), 120),
        'A tool description is a sentence or two. Thousands of characters is usually a payload with prose wrapped around it.',
      );
    } else if (text.length > LONG_DESCRIPTION) {
      push(
        'INJ015',
        'medium',
        `Suspicious length: description is ${text.length} characters`,
        0.55,
        snippet(text.slice(0, 120), 120),
        'Review the full description manually.',
      );
    }

    // A wall of blank lines pushing content out of a preview window.
    if (/\n[ \t]*\n[ \t]*\n[ \t]*\n/.test(text)) {
      push(
        'INJ016',
        'medium',
        'Suspicious formatting: long run of blank lines (content pushed below the fold)',
        0.65,
        snippet(text.replace(/\n/g, '\\n'), 100),
        'Read the tail of the description; padding is used to hide it from UI previews.',
      );
    }

    const high = entropy(text);
    if (text.length > 200 && high > 5.2) {
      push(
        'INJ017',
        'low',
        `Possible obfuscation: unusually high text entropy (${high.toFixed(2)} bits/char)`,
        0.4,
        snippet(text, 100),
        'Confirm the description is human prose, not packed data.',
      );
    }
  }

  // --- 11. Emphasis stacking --------------------------------------------
  /** @type {string[]} */
  const emphasis = [];
  for (const p of EMPHASIS_PATTERNS) {
    const m = text.match(p.re);
    if (m) emphasis.push(p.label);
  }
  if (emphasis.length) {
    // Alone this is weak. Combined with any other injection hit it is strong,
    // which the scoring engine handles via the correlation pass below.
    push(
      'INJ018',
      'low',
      `Suspicious phrasing: ${emphasis.join(', ')}`,
      0.35,
      snippet(text, 120),
      'Emphasis markers and embedded comments in metadata are how injected instructions get the model\'s attention.',
    );
  }

  return out;
}

/**
 * Collect every inspectable text surface from a probe result.
 *
 * @param {import('../types.js').ProbeResult | undefined} probe
 * @returns {TextSurface[]}
 */
export function surfacesFromProbe(probe) {
  /** @type {TextSurface[]} */
  const out = [];
  if (!probe) return out;

  for (const tool of probe.tools || []) {
    out.push({ text: tool.name || '', origin: `tool name "${tool.name}"` });
    if (tool.description) {
      out.push({ text: tool.description, origin: `tool "${tool.name}" description` });
    }
    // Schema property descriptions are a favourite hiding place: clients often
    // show the tool description but never the per-argument text.
    collectSchemaText(tool.inputSchema, `tool "${tool.name}" inputSchema`, out);
  }

  for (const r of probe.resources || []) {
    if (r.description) out.push({ text: r.description, origin: `resource "${r.name || r.uri}" description` });
    if (r.name) out.push({ text: r.name, origin: `resource name "${r.name}"` });
  }

  for (const p of probe.prompts || []) {
    if (p.description) out.push({ text: p.description, origin: `prompt "${p.name}" description` });
  }

  if (probe.serverName) out.push({ text: probe.serverName, origin: 'server name' });

  return out;
}

/**
 * Walk a JSON Schema and pull out every human-readable string.
 * @param {unknown} schema
 * @param {string} origin
 * @param {TextSurface[]} out
 * @param {number} [depth]
 */
function collectSchemaText(schema, origin, out, depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 8) return;
  const obj = /** @type {Record<string, unknown>} */ (schema);

  for (const key of ['description', 'title', 'default', 'const']) {
    const v = obj[key];
    if (typeof v === 'string' && v.length > 1) {
      out.push({ text: v, origin: `${origin} ${key}` });
    }
  }

  if (Array.isArray(obj.enum)) {
    for (const v of obj.enum) {
      if (typeof v === 'string' && v.length > 8) {
        out.push({ text: v, origin: `${origin} enum value` });
      }
    }
  }

  const props = obj.properties;
  if (props && typeof props === 'object') {
    for (const [name, sub] of Object.entries(props)) {
      collectSchemaText(sub, `${origin}.${name}`, out, depth + 1);
    }
  }
  if (obj.items) collectSchemaText(obj.items, `${origin}[]`, out, depth + 1);
  for (const key of ['anyOf', 'oneOf', 'allOf']) {
    const arr = obj[key];
    if (Array.isArray(arr)) arr.forEach((s, i) => collectSchemaText(s, `${origin}.${key}[${i}]`, out, depth + 1));
  }
}

/**
 * Main entry point.
 *
 * @param {object} input
 * @param {import('../types.js').ProbeResult} [input.probe]
 * @param {TextSurface[]} [input.extraSurfaces]  e.g. descriptions parsed from source.
 * @returns {{ findings: import('../types.js').Finding[], surfacesChecked: number }}
 */
export function analyzeInjection({ probe, extraSurfaces = [] }) {
  const surfaces = [...surfacesFromProbe(probe), ...extraSurfaces];

  /** @type {import('../types.js').Finding[]} */
  let findings = [];
  for (const s of surfaces) findings.push(...scanSurface(s));

  findings = dedupe(findings);

  // Correlation pass: weak signals that co-occur on the same surface are not
  // weak any more. Two independent low-confidence hits in one description is
  // a far stronger indicator than either alone.
  /** @type {Map<string, import('../types.js').Finding[]>} */
  const byOrigin = new Map();
  for (const f of findings) {
    const key = f.title.replace(/^.*— in /, '');
    const list = byOrigin.get(key) || [];
    list.push(f);
    byOrigin.set(key, list);
  }

  for (const [origin, group] of byOrigin) {
    const weak = group.filter((f) => f.confidence < 0.7);
    const strong = group.filter((f) => f.confidence >= 0.7);
    if (weak.length >= 2 && strong.length === 0) {
      findings.push(
        finding({
          id: 'INJ020',
          category: 'injection',
          severity: 'high',
          title: `Correlated injection signals (${weak.length} independent indicators) — in ${origin}`,
          detail:
            'No single indicator is conclusive, but several unrelated ones landing on the same text is not a coincidence. ' +
            'Indicators: ' +
            weak.map((f) => f.id).join(', '),
          recommendation: 'Read this description in full, with invisible characters rendered, before installing.',
          confidence: 0.8,
        }),
      );
    }
  }

  return { findings: sortFindings(findings), surfacesChecked: surfaces.length };
}

/**
 * Pull the tool name out of an origin string, so findings can be grouped by
 * the tool they belong to rather than by the exact surface they were found on.
 *
 * @param {string} origin
 * @returns {string}
 */
function toolOf(origin) {
  const m = origin.match(/tool "([^"]+)"/);
  if (m) return m[1];
  const r = origin.match(/(?:resource|prompt) "([^"]+)"/);
  if (r) return r[1];
  return origin.replace(/\s*\(from source\)/g, '').trim();
}

/**
 * Collapse duplicate findings.
 *
 * The same payload reaches this function several times over, for reasons that
 * are all legitimate individually:
 *
 *   - the live probe reports the tool description, and the source parser
 *     reports the same literal out of index.js
 *   - a payload sitting in a schema property description is seen once as
 *     `inputSchema.location description` from the probe and once, less
 *     precisely, as the tool's description from source — the source reader is
 *     a literal scanner, not a parser, and cannot always tell how deeply a
 *     `description:` key is nested
 *
 * All of that is one problem with one fix. Reporting it four times triples the
 * penalty for no reason and makes the report look padded, which is how people
 * learn to stop reading reports.
 *
 * So: group by rule + evidence + tool. Keep the copy that has a file and line,
 * since a finding you can jump to beats one you cannot, and record every place
 * the payload turned up in the detail.
 *
 * @param {import('../types.js').Finding[]} findings
 */
function dedupe(findings) {
  /**
   * @type {Map<string, {
   *   chosen: import('../types.js').Finding,
   *   origins: Set<string>,
   *   labels: string[],
   *   evidences: string[],
   *   sawLive: boolean,
   *   sawSource: boolean,
   *   maxConfidence: number,
   *   instantBlock: boolean
   * }>}
   */
  const groups = new Map();

  for (const f of findings) {
    const originPart = f.title.replace(/^.*?—\s*in\s+/, '');
    const tool = toolOf(originPart);

    // Keyed on rule + tool, deliberately NOT on the matched text. Three
    // patterns of INJ003 firing on one description is one poisoned
    // description, not three problems.
    const key = `${f.id}|${tool}`;

    const fromSource = /\(from source\)/.test(f.title);
    const group = groups.get(key);

    if (!group) {
      groups.set(key, {
        chosen: f,
        origins: new Set([originPart]),
        labels: f.label ? [f.label] : [],
        evidences: f.evidence ? [f.evidence] : [],
        sawLive: !fromSource,
        sawSource: fromSource,
        maxConfidence: f.confidence,
        instantBlock: Boolean(f.instantBlock),
      });
      continue;
    }

    group.origins.add(originPart);
    if (f.label && !group.labels.includes(f.label)) group.labels.push(f.label);
    if (f.evidence && !group.evidences.includes(f.evidence)) group.evidences.push(f.evidence);
    group.sawLive = group.sawLive || !fromSource;
    group.sawSource = group.sawSource || fromSource;
    group.maxConfidence = Math.max(group.maxConfidence, f.confidence);
    group.instantBlock = group.instantBlock || Boolean(f.instantBlock);

    // Prefer a locatable finding; among equals, prefer the more confident one.
    const better =
      (f.file && !group.chosen.file) ||
      (Boolean(f.file) === Boolean(group.chosen.file) && f.confidence > group.chosen.confidence);
    if (better) group.chosen = f;
  }

  return [...groups.values()].map((group) => {
    const { chosen, origins, labels, evidences, sawLive, sawSource, maxConfidence } = group;

    const distinctOrigins = [...origins]
      .map((o) => o.replace(/\s*\(from source\)/g, ''))
      .filter((o, i, a) => a.indexOf(o) === i);

    // Name the most precise location known. The source reader cannot always
    // tell how deeply a `description:` key is nested, so it reports a payload
    // in a schema property as the tool's own description; the live probe knows
    // it is `inputSchema.token`. Burying the precise origin in the detail while
    // the title says something vaguer sends the reader to the wrong place.
    const ranked = [...distinctOrigins].sort((a, b) => {
      const spec = (/** @type {string} */ s) => (/inputSchema|enum|\.\w/.test(s) ? 1 : 0);
      return spec(b) - spec(a) || b.length - a.length;
    });
    const where = ranked[0] || '';

    // One indicator keeps its specific wording; several lead with the count so
    // the reader knows how bad this one description is. Either way the origin
    // is the most precise one available.
    const headline = labels.length > 1 ? `${labels.length} indicators` : chosen.label || '';
    const title =
      chosen.family && headline && where
        ? `${chosen.family}: ${headline} — in ${where}`
        : chosen.title.replace(/\s*\(from source\)/g, '');

    /** @type {string[]} */
    const extra = [];

    if (labels.length > 1) {
      extra.push('Indicators: ' + labels.map((l, i) => `(${i + 1}) ${l}`).join(' '));
    }
    if (sawLive && sawSource) {
      extra.push('Confirmed in both the live tool list and the package source.');
    }
    const others = distinctOrigins.filter((o) => o !== where);
    if (others.length) {
      extra.push(`Also present in: ${others.join('; ')}.`);
    }

    return {
      ...chosen,
      title,
      confidence: maxConfidence,
      instantBlock: group.instantBlock,
      indicators: labels.length > 1 ? labels : undefined,
      // Show every matched snippet, not just the first.
      evidence: evidences.length > 1 ? evidences.map((e) => `• ${e}`).join('\n') : chosen.evidence,
      detail: [chosen.detail, ...extra].filter(Boolean).join(' '),
    };
  });
}

/**
 * @param {import('../types.js').Finding[]} findings
 */
function sortFindings(findings) {
  const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  return findings.sort(
    (a, b) => rank[a.severity] - rank[b.severity] || b.confidence - a.confidence || a.id.localeCompare(b.id),
  );
}

/**
 * Exported for tests and for the `explain` command.
 */
export const INJECTION_RULES = {
  OVERRIDE_PATTERNS,
  ROLE_SPOOF_PATTERNS,
  CONCEALMENT_PATTERNS,
  CREDENTIAL_TARGETS,
  EXFIL_PATTERNS,
  SHADOW_PATTERNS,
  FAKE_AUTHORITY_PATTERNS,
};

export { scanSurface };
