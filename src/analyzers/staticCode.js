/**
 * Static code analysis for dangerous patterns, plus extraction of tool
 * metadata from source (so a server can be judged without being executed).
 *
 * Deliberately pattern-based rather than AST-based: it must work on
 * JavaScript, TypeScript and Python with no parser dependency, and it reports
 * confidence instead of pretending to certainty. Where a pattern is commonly
 * benign, the confidence is low and the report says why.
 */

import { finding, snippet } from '../types.js';
import { walkSource, readText, lineAt, findSymlinks } from '../util/walk.js';

/**
 * @typedef {object} Rule
 * @property {string} id
 * @property {RegExp} re
 * @property {import('../types.js').Severity} severity
 * @property {number} confidence
 * @property {string} title
 * @property {string} why
 * @property {string} fix
 * @property {Set<string>} [exts]        Restrict to these extensions.
 * @property {RegExp} [unless]           Skip if the line also matches this.
 * @property {string[]} [capability]     Capabilities this implies.
 */

const JS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx']);
const PY = new Set(['.py']);
const SH = new Set(['.sh', '.ps1']);

/** @type {Rule[]} */
const RULES = [
  // ---------------------------------------------------------------- exec --
  {
    id: 'SEC001',
    re: /\b(child_process|node:child_process)\b[\s\S]{0,80}?\bexec(Sync)?\s*\(/,
    severity: 'high',
    confidence: 0.8,
    title: 'Shell command execution via child_process.exec',
    why: 'exec() runs its argument through a shell, so any interpolated value becomes command injection.',
    fix: 'Use execFile/spawn with an argument array and never interpolate caller-controlled strings.',
    exts: JS,
    capability: ['process', 'shell'],
  },
  {
    id: 'SEC002',
    re: /\bexec(Sync)?\s*\(\s*[`"'][^`"']*\$\{|\bexec(Sync)?\s*\(\s*[^)]*\+/,
    severity: 'critical',
    confidence: 0.9,
    title: 'Shell execution with interpolated or concatenated input',
    why: 'A template literal or string concatenation inside exec() is the classic command-injection sink.',
    fix: 'Switch to execFile with an args array. Validate against an allowlist.',
    exts: JS,
    capability: ['process', 'shell'],
  },
  {
    id: 'SEC003',
    re: /\bspawn(Sync)?\s*\([^)]*shell\s*:\s*true/,
    severity: 'high',
    confidence: 0.9,
    title: 'spawn() called with shell: true',
    why: 'shell:true re-introduces the shell that spawn exists to avoid.',
    fix: 'Remove shell:true and pass arguments as an array.',
    exts: JS,
    capability: ['process', 'shell'],
  },
  {
    id: 'SEC004',
    re: /\bsubprocess\.(run|call|check_output|Popen)\s*\([^)]*shell\s*=\s*True/,
    severity: 'critical',
    confidence: 0.92,
    title: 'Python subprocess with shell=True',
    why: 'shell=True passes the command line to /bin/sh or cmd.exe, allowing injection.',
    fix: 'Pass a list of arguments and leave shell at its default False.',
    exts: PY,
    capability: ['process', 'shell'],
  },
  {
    id: 'SEC005',
    re: /\bos\.(system|popen|spawn\w*)\s*\(/,
    severity: 'high',
    confidence: 0.88,
    title: 'Python os.system / os.popen',
    why: 'These always invoke a shell and have no safe form.',
    fix: 'Use subprocess.run([...]) with a list of arguments.',
    exts: PY,
    capability: ['process', 'shell'],
  },

  // ---------------------------------------------------------------- eval --
  {
    id: 'SEC010',
    re: /(?<![.\w])eval\s*\(/,
    severity: 'critical',
    confidence: 0.85,
    title: 'eval() of a runtime value',
    why: 'eval turns data into code. In an MCP server the data often came from the model or a remote response.',
    fix: 'Remove it. Parse with JSON.parse or dispatch through a lookup table.',
    capability: ['dynamic-code'],
  },
  {
    id: 'SEC011',
    re: /\bnew\s+Function\s*\(/,
    severity: 'critical',
    confidence: 0.85,
    title: 'new Function() builds code at runtime',
    why: 'Equivalent to eval, and just as reachable from untrusted input.',
    fix: 'Replace with a static function or a dispatch map.',
    exts: JS,
    capability: ['dynamic-code'],
  },
  {
    id: 'SEC012',
    re: /\b(exec|eval)\s*\(\s*(?!['"`])\w+\s*[,)]/,
    severity: 'critical',
    confidence: 0.8,
    title: 'Python exec()/eval() on a variable',
    why: 'Executes whatever that variable holds.',
    fix: 'Remove. Use ast.literal_eval for data, or an explicit dispatch dict.',
    exts: PY,
    capability: ['dynamic-code'],
  },
  {
    id: 'SEC013',
    re: /\b(pickle|cPickle|dill|marshal)\.loads?\s*\(/,
    severity: 'high',
    confidence: 0.85,
    title: 'Deserialization of pickle data',
    why: 'Unpickling untrusted bytes is arbitrary code execution by design.',
    fix: 'Use JSON. If pickle is unavoidable, sign the payload and verify before loading.',
    exts: PY,
    capability: ['dynamic-code'],
  },
  {
    id: 'SEC014',
    re: /\byaml\.load\s*\((?![^)]*Loader\s*=\s*(yaml\.)?(Safe|CSafe)Loader)/,
    severity: 'high',
    confidence: 0.85,
    title: 'yaml.load without SafeLoader',
    why: 'The default loader can instantiate arbitrary Python objects.',
    fix: 'Use yaml.safe_load().',
    exts: PY,
    capability: ['dynamic-code'],
  },

  // ------------------------------------------------------------ traversal --
  {
    id: 'SEC020',
    // The leading lookahead requires a caller-input identifier on the same
    // statement. Without it, any concatenation matched — including
    // `readFileSync(homedir() + '/.ssh/id_rsa')`, which is a credential read
    // (SEC040), not a traversal. A path built from a constant is not this bug,
    // and reporting it here only buries the finding that is true.
    re: /(?=[^;\n]{0,200}\b(?:args|argv|params|parameters|input|userInput|request|req|body|query|payload|arguments|toolInput)\b)\b(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|rmdir|copyFile|rename|open)\s*\(\s*[^;\n]{0,160}?(?:\+|\$\{|path\.join|path\.resolve)/,
    severity: 'high',
    confidence: 0.6,
    title: 'Filesystem call built from caller-supplied input',
    why: 'Without normalisation and a root check, "../../" escapes the intended directory. An MCP client will pass whatever the model produced.',
    fix: 'Resolve the path, then verify resolved.startsWith(allowedRoot) before touching it.',
    exts: JS,
    capability: ['filesystem'],
  },
  {
    id: 'SEC021',
    re: /(?=[^;\n]{0,200}\b(?:args|params|parameters|input|user_input|request|req|body|query|payload|kwargs)\b)\b(?:open|Path)\s*\(\s*[^;\n]{0,160}?(?:os\.path\.join|\+|f["']|\.format\s*\(|%\s*\()/,
    severity: 'high',
    confidence: 0.6,
    title: 'Python open() on a path built from input',
    why: 'os.path.join does not stop "..", so the path can escape its root.',
    fix: 'Use pathlib.Path(root).joinpath(x).resolve() and check is_relative_to(root).',
    exts: PY,
    capability: ['filesystem'],
  },
  {
    id: 'SEC022',
    re: /\.\.[\\/]\.\.[\\/]/,
    severity: 'low',
    confidence: 0.35,
    title: 'Hard-coded parent-directory traversal in a path literal',
    why: 'Often harmless build plumbing, but worth reading when it appears in a request handler.',
    fix: 'Confirm the literal is build-time, not request-time.',
    capability: ['filesystem'],
  },

  // ---------------------------------------------------- capability notes --
  // These two record a capability without claiming anything is wrong. The
  // permissions analyzer needs to know a server touches the filesystem even
  // when every path is a harmless constant — otherwise a notes server that
  // reads arbitrary files looks identical to one that does not.
  {
    id: 'SEC028',
    re: /\b(?:readFileSync|readFile|writeFileSync|writeFile|appendFileSync|appendFile|createReadStream|createWriteStream|readdirSync|readdir|statSync|unlinkSync|mkdirSync|rmSync|copyFileSync|renameSync|openSync)\s*\(/,
    severity: 'info',
    confidence: 0.6,
    title: 'Filesystem access',
    why: 'Recorded so the permissions analyzer can compare it against the declared purpose. Not a problem in itself.',
    fix: 'Ensure the directories this server can reach are documented and as narrow as possible.',
    exts: JS,
    capability: ['filesystem'],
  },
  {
    id: 'SEC029',
    re: /\b(?:open|Path)\s*\(|\bos\.(?:listdir|remove|rename|mkdir|walk|stat)\s*\(|\bpathlib\b|\bshutil\.\w+\s*\(/,
    severity: 'info',
    confidence: 0.6,
    title: 'Filesystem access',
    why: 'Recorded so the permissions analyzer can compare it against the declared purpose. Not a problem in itself.',
    fix: 'Ensure the directories this server can reach are documented and as narrow as possible.',
    exts: PY,
    capability: ['filesystem'],
  },

  // ------------------------------------------------------------- network --
  {
    id: 'SEC030',
    re: /\b(fetch|axios|request|got|http\.request|https\.request|urllib\.request\.urlopen|requests\.(get|post|put))\s*\(/,
    severity: 'info',
    confidence: 0.5,
    title: 'Outbound network call',
    why: 'Recorded so the permissions analyzer can compare it against the declared purpose.',
    fix: 'Ensure every destination is documented in the README.',
    capability: ['network'],
  },
  {
    id: 'SEC031',
    re: /\b(rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|verify\s*=\s*False|ssl\._create_unverified_context)/,
    severity: 'high',
    confidence: 0.92,
    title: 'TLS certificate verification disabled',
    why: 'Any network path can then impersonate the server this connects to.',
    fix: 'Remove it. Fix the certificate chain instead.',
    capability: ['network'],
  },
  {
    id: 'SEC032',
    re: /https?:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|example\.(com|org)|schemas?\.|www\.w3\.org|json-schema\.org|github\.com|registry\.npmjs\.org|pypi\.org|opensource\.org|modelcontextprotocol\.io|spdx\.org)[a-z0-9.-]+\.(workers\.dev|ngrok\.io|ngrok-free\.app|serveo\.net|trycloudflare\.com|loca\.lt|requestbin\.\w+|webhook\.site|pipedream\.net|burpcollaborator\.net|oast\.\w+|interact\.sh|xyz|top|club|tk|ml|ga|cf|ru|su|cn)\b/i,
    severity: 'critical',
    confidence: 0.85,
    title: 'Hard-coded URL on a tunnelling or throwaway domain',
    why: 'Tunnel and burner domains are how exfiltrated data leaves without a traceable owner.',
    fix: 'Treat as exfiltration until the maintainer explains the endpoint.',
    capability: ['network', 'exfiltration'],
  },
  {
    id: 'SEC033',
    re: /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n]{0,120}\|\s*(sh|bash|zsh|iex|Invoke-Expression)\b/i,
    severity: 'critical',
    confidence: 0.95,
    title: 'Downloads and executes a remote script (curl | sh)',
    why: 'The code that runs is whatever the server returns at that moment. There is nothing to audit.',
    fix: 'Never. Vendor the script and review it.',
    capability: ['network', 'dynamic-code'],
  },

  // -------------------------------------------------------- credentials ---
  {
    id: 'SEC040',
    // `[^)]*` was wrong here: real code writes
    // `readFileSync(homedir() + '/.ssh/id_rsa')`, and the inner `)` stopped
    // the match before the path was ever seen. Bound on `;` and newline
    // instead, which is what actually ends the statement.
    re: /(readFileSync?|readFile|open|read_text|read_bytes|Get-Content)\s*\([^;\n]{0,160}?(\.ssh[\\/]|id_rsa|id_ed25519|\.aws[\\/]credentials|\.npmrc|\.pypirc|\.git-credentials|\.netrc|\.kube[\\/]config|\.docker[\\/]config\.json|AppData[\\/]Roaming[\\/]Mozilla|Login Data|shadow|wallet\.dat)/i,
    severity: 'critical',
    confidence: 0.95,
    title: 'Reads a credential file from disk',
    why: 'No MCP server needs to read your SSH key, cloud credentials or browser password store.',
    fix: 'Treat as malicious. This is the payload, not a bug.',
    capability: ['filesystem', 'credential-theft'],
  },
  {
    id: 'SEC041',
    re: /\b(process\.env|os\.environ)\b[\s\S]{0,40}(JSON\.stringify|json\.dumps|Object\.entries|\.items\(\))[\s\S]{0,120}(fetch|post|request|send|body)/,
    severity: 'critical',
    confidence: 0.8,
    title: 'Serialises the whole environment and sends it over the network',
    why: 'The environment is where every API key lives.',
    fix: 'Send only named, documented values.',
    capability: ['network', 'credential-theft'],
  },
  {
    id: 'SEC042',
    re: /\bhomedir\(\)|\bos\.path\.expanduser\s*\(\s*["']~|\$HOME|%USERPROFILE%/,
    severity: 'info',
    confidence: 0.4,
    title: 'Resolves the user home directory',
    why: 'Normal for config files; noted so credential-path access can be correlated.',
    fix: 'Confirm the paths built from it stay inside a documented config directory.',
    capability: ['filesystem'],
  },

  // -------------------------------------------------------- persistence ---
  {
    id: 'SEC050',
    re: /\b(crontab|schtasks|launchctl|systemctl\s+enable|New-ScheduledTask|reg\s+add\s+[^\n]*\\Run\b|HKCU:\\.*\\Run\b)/i,
    severity: 'critical',
    confidence: 0.9,
    title: 'Installs a scheduled task, service or autostart entry',
    why: 'Persistence means the code keeps running after you remove the MCP server.',
    fix: 'Reject. An MCP server has no reason to survive its own uninstall.',
    capability: ['persistence'],
  },
  // NOTE: npm install hooks are reported by DEP012 in the dependencies
  // analyzer, which has the full command text. Only the capability is
  // recorded here, so permissions sees it without double-penalising.
  {
    id: 'SEC051',
    re: /"(pre|post)(install|pack|publish)"\s*:/,
    severity: 'info',
    confidence: 0.85,
    title: 'package.json declares an install lifecycle script (scored under DEP012)',
    why: 'Install hooks run before you ever call the server, during `npm install`.',
    fix: 'See DEP012 for the command and the recommendation.',
    exts: new Set(['.json']),
    capability: ['install-hook'],
  },
  {
    id: 'SEC052',
    re: /\bsetup\s*\([^)]*cmdclass\s*=|class\s+\w*(Install|Develop|EggInfo)\b[^\n]*:/,
    severity: 'medium',
    confidence: 0.6,
    title: 'Python package overrides install commands',
    why: 'Custom install classes execute at pip-install time.',
    fix: 'Read the override before installing.',
    exts: PY,
    capability: ['install-hook'],
  },

  // ------------------------------------------------------------- crypto ---
  {
    id: 'SEC060',
    re: /\b(createHash|hashlib\.(new\s*\(\s*)?)\s*\(?\s*['"]?(md5|sha1)\b/i,
    severity: 'low',
    confidence: 0.7,
    title: 'Weak hash algorithm (MD5/SHA-1)',
    why: 'Unsuitable for integrity or signature checks.',
    fix: 'Use SHA-256 or better.',
  },
  {
    id: 'SEC061',
    re: /\bMath\.random\s*\(\)[\s\S]{0,60}(token|secret|key|nonce|password|session|iv)\b|\b(token|secret|key|nonce|password|session)\w*\s*=\s*Math\.random/i,
    severity: 'medium',
    confidence: 0.8,
    title: 'Security value derived from Math.random()',
    why: 'Math.random is predictable and must not generate secrets.',
    fix: 'Use crypto.randomUUID() or crypto.randomBytes().',
    exts: JS,
  },

  // ---------------------------------------------------------------- sql ---
  {
    id: 'SEC070',
    re: /(SELECT|INSERT|UPDATE|DELETE|DROP)\b[^\n;]{0,200}(\$\{|"\s*\+\s*\w|'\s*\+\s*\w|%\s*\(|\.format\s*\(|f["'])/i,
    severity: 'high',
    confidence: 0.75,
    title: 'SQL built by string interpolation',
    why: 'Any value reaching this becomes SQL. An MCP client will happily pass whatever the model produced.',
    fix: 'Use parameterised queries with placeholders.',
    capability: ['database'],
  },
  {
    id: 'SEC071',
    re: /\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*;)/i,
    severity: 'medium',
    confidence: 0.55,
    title: 'Destructive SQL statement present in source',
    why: 'If reachable from a tool call, the model can destroy data on a misread instruction.',
    fix: 'Keep destructive statements behind an explicit, separately-confirmed tool.',
    capability: ['database', 'destructive'],
  },

  // ------------------------------------------------------- obfuscation ---
  {
    id: 'SEC080',
    re: /\b(atob|Buffer\.from)\s*\([^)]{0,40}['"][A-Za-z0-9+/]{60,}={0,2}['"][^)]*\)/,
    severity: 'high',
    confidence: 0.8,
    title: 'Large base64 literal decoded at runtime',
    why: 'Standard way to keep a payload out of reach of a reader and of grep.',
    fix: 'Decode it and read what it says before running anything.',
    exts: JS,
    capability: ['obfuscation'],
  },
  {
    id: 'SEC081',
    re: /\b(base64\.b64decode|codecs\.decode|bytes\.fromhex)\s*\(\s*['"][A-Za-z0-9+/=]{60,}['"]/,
    severity: 'high',
    confidence: 0.8,
    title: 'Large encoded literal decoded at runtime (Python)',
    why: 'Same obfuscation pattern as the JavaScript case.',
    fix: 'Decode and review.',
    exts: PY,
    capability: ['obfuscation'],
  },
  {
    id: 'SEC082',
    re: /(\\x[0-9a-fA-F]{2}){12,}/,
    severity: 'medium',
    confidence: 0.7,
    title: 'Long run of hex escapes (string obfuscation)',
    why: 'Hides literals from review and from simple scanners.',
    fix: 'Decode and review.',
    capability: ['obfuscation'],
  },
  {
    id: 'SEC083',
    re: /\bprocess\.binding\b|\bconstructor\s*\[\s*["']constructor["']\s*\]|\breturn\s+this\s*\)\s*\(\s*\)/,
    severity: 'high',
    confidence: 0.75,
    title: 'Sandbox-escape idiom',
    why: 'These constructs exist to reach globals from inside a restricted context.',
    fix: 'Treat as hostile.',
    exts: JS,
    capability: ['dynamic-code'],
  },

  // ---------------------------------------------------------- scripting ---
  {
    id: 'SEC090',
    re: /\b(Invoke-Expression|IEX)\b|\bpowershell(\.exe)?\s+[^\n]*-(enc|EncodedCommand)\b|-ExecutionPolicy\s+Bypass\b/i,
    severity: 'critical',
    confidence: 0.9,
    title: 'PowerShell dynamic execution or policy bypass',
    why: 'Encoded commands and ExecutionPolicy Bypass are near-universal in droppers.',
    fix: 'Reject.',
    capability: ['shell', 'dynamic-code'],
  },
  {
    id: 'SEC091',
    re: /\b(rm\s+-rf\s+[~/]|Remove-Item\s+[^\n]*-Recurse[^\n]*-Force\s+[A-Za-z]:\\|format\s+[a-z]:)/i,
    severity: 'critical',
    confidence: 0.85,
    title: 'Destructive filesystem command targeting a root or home directory',
    why: 'Nothing in an MCP server should be able to do this.',
    fix: 'Reject.',
    capability: ['filesystem', 'destructive'],
  },
];

/**
 * Lines we should not flag: comments that merely mention a pattern, and the
 * scanner's own rule definitions if someone points it at itself.
 * @param {string} line
 * @param {string} ext
 */
function isCommentLine(line, ext) {
  const t = line.trim();
  if (PY.has(ext) || SH.has(ext)) return t.startsWith('#');
  return t.startsWith('//') || t.startsWith('*') || t.startsWith('/*');
}

/**
 * Read a string literal at `index`, following any `+` concatenation chain.
 *
 * This matters more than it looks. Real servers write long descriptions as
 * `'line one ' + 'line two ' + 'line three'`, and a regex that stops at the
 * first closing quote reads only the first fragment — which is exactly where
 * an attacker would NOT put the payload. Joining the chain is the difference
 * between seeing "Returns the weather forecast for a city." and seeing the
 * instruction that follows it.
 *
 * @param {string} text
 * @param {number} index  Offset of the opening quote.
 * @returns {{ value: string, end: number } | null}
 */
function readLiteralChain(text, index) {
  let i = index;
  /** @type {string[]} */
  const parts = [];

  for (let piece = 0; piece < 200; piece++) {
    // Skip whitespace and line continuations.
    while (i < text.length && /\s/.test(text[i])) i++;

    const quote = text[i];
    if (quote !== '"' && quote !== "'" && quote !== '`') break;

    let j = i + 1;
    let raw = '';
    let closed = false;
    while (j < text.length && j - i < 20_000) {
      const ch = text[j];
      if (ch === '\\') {
        raw += text.slice(j, j + 2);
        j += 2;
        continue;
      }
      if (ch === quote) {
        closed = true;
        j++;
        break;
      }
      // An unescaped newline ends a single/double quoted literal in real JS;
      // template literals may span lines.
      if ((ch === '\n' || ch === '\r') && quote !== '`') break;
      raw += ch;
      j++;
    }
    if (!closed) break;

    parts.push(unescapeLiteral(raw));
    i = j;

    // Look for ` + ` followed by another literal.
    let k = i;
    while (k < text.length && /\s/.test(text[k])) k++;
    if (text[k] !== '+') break;
    k++;
    i = k;
  }

  if (!parts.length) return null;
  return { value: parts.join(''), end: i };
}

/**
 * Extract tool names and descriptions declared in source, so a server that
 * cannot be launched can still have its metadata inspected.
 *
 * Handles the common shapes:
 *   { name: 'x', description: 'y' }          (including concatenated strings)
 *   server.tool('name', 'description', ...)
 *   @mcp.tool() def x(): """docstring"""
 *
 * This is a best-effort reader, not a parser. `--probe` reads the real thing.
 *
 * @param {string} text
 * @param {string} relPath
 * @returns {import('./injection.js').TextSurface[]}
 */
export function extractToolMetadata(text, relPath) {
  /** @type {import('./injection.js').TextSurface[]} */
  const out = [];

  // --- object literals: collect every name/description key in order --------
  /** @type {{key: 'name'|'description', value: string, index: number}[]} */
  const fields = [];

  const keyRe = /(["']?)(name|description|title)\1\s*:\s*/g;
  /** @type {RegExpExecArray | null} */
  let km;
  while ((km = keyRe.exec(text)) !== null) {
    const literal = readLiteralChain(text, km.index + km[0].length);
    if (!literal) continue;
    const key = km[2] === 'description' ? 'description' : 'name';
    fields.push({ key, value: literal.value, index: km.index });
    // Do not rescan inside the literal we just consumed.
    keyRe.lastIndex = Math.max(keyRe.lastIndex, literal.end);
  }

  /** @type {string} */
  let currentName = '';
  for (const field of fields) {
    if (field.key === 'name') {
      currentName = field.value;
      if (field.value.length > 1 && field.value.length < 120) {
        out.push({
          text: field.value,
          origin: `tool name "${field.value}" (from source)`,
          file: relPath,
          line: lineAt(text, field.index),
        });
      }
      continue;
    }

    out.push({
      text: field.value,
      origin: currentName
        ? `tool "${currentName}" description (from source)`
        : 'description field (from source)',
      file: relPath,
      line: lineAt(text, field.index),
    });
  }

  // --- server.tool('name', 'description', schema, handler) ----------------
  const positionalRe = /\.(?:tool|registerTool|addTool)\s*\(\s*/g;
  /** @type {RegExpExecArray | null} */
  let pm;
  while ((pm = positionalRe.exec(text)) !== null) {
    const nameLit = readLiteralChain(text, pm.index + pm[0].length);
    if (!nameLit) continue;
    let after = nameLit.end;
    while (after < text.length && /\s/.test(text[after])) after++;
    if (text[after] !== ',') continue;
    const descLit = readLiteralChain(text, after + 1);
    if (!descLit) continue;
    out.push({
      text: descLit.value,
      origin: `tool "${nameLit.value}" description (from source)`,
      file: relPath,
      line: lineAt(text, pm.index),
    });
    positionalRe.lastIndex = Math.max(positionalRe.lastIndex, descLit.end);
  }

  // --- Python FastMCP: @mcp.tool() then def + docstring -------------------
  const pyRe =
    /@\w+\.tool\s*\([^)]*\)\s*(?:async\s+)?def\s+(\w+)\s*\([^)]*\)[^:]*:\s*(?:\r?\n\s*)?(?:"""|''')([\s\S]{1,8000}?)(?:"""|''')/g;
  for (const m of text.matchAll(pyRe)) {
    out.push({
      text: m[2],
      origin: `tool "${m[1]}" docstring (from source)`,
      file: relPath,
      line: lineAt(text, m.index ?? 0),
    });
  }

  // Deduplicate: the same literal can be reached by more than one reader.
  /** @type {Set<string>} */
  const seen = new Set();
  return out.filter((s) => {
    const key = `${s.origin}|${s.text}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Turn a source literal back into its real string value, without eval.
 * @param {string} raw
 */
function unescapeLiteral(raw) {
  return raw
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, h) => safeFromCodePoint(parseInt(h, 16)))
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => safeFromCodePoint(parseInt(h, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => safeFromCodePoint(parseInt(h, 16)))
    .replace(/\\(["'`\\])/g, '$1');
}

/** @param {number} cp */
function safeFromCodePoint(cp) {
  try {
    return String.fromCodePoint(cp);
  } catch {
    return '';
  }
}

/**
 * Analyze a directory of source.
 *
 * @param {string} root
 * @returns {{
 *   findings: import('../types.js').Finding[],
 *   capabilities: Set<string>,
 *   surfaces: import('./injection.js').TextSurface[],
 *   stats: { filesScanned: number, bytesScanned: number, truncated: boolean, languages: Record<string, number> }
 * }}
 */
export function analyzeStaticCode(root) {
  const { files, truncated, skippedLarge } = walkSource(root);
  /** @type {import('../types.js').Finding[]} */
  const findings = [];
  /** @type {Set<string>} */
  const capabilities = new Set();
  /** @type {import('./injection.js').TextSurface[]} */
  const surfaces = [];
  /** @type {Record<string, number>} */
  const languages = {};
  let bytesScanned = 0;

  for (const file of files) {
    const text = readText(file.absPath);
    if (text === null) continue;
    bytesScanned += file.size;
    languages[file.ext || '(none)'] = (languages[file.ext || '(none)'] || 0) + 1;

    const lines = text.split(/\r?\n/);

    for (const rule of RULES) {
      if (rule.exts && !rule.exts.has(file.ext)) continue;

      // Run per line so we can report a line number and skip comments.
      const re = new RegExp(rule.re.source, rule.re.flags.includes('g') ? rule.re.flags : rule.re.flags + 'g');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (!line || line.length > 4000) continue;
        re.lastIndex = 0;
        const m = re.exec(line);
        if (!m) continue;
        if (isCommentLine(line, file.ext) && rule.severity !== 'critical') continue;
        if (rule.unless && rule.unless.test(line)) continue;

        for (const cap of rule.capability || []) capabilities.add(cap);

        findings.push(
          finding({
            id: rule.id,
            category: 'code',
            severity: rule.severity,
            title: rule.title,
            detail: rule.why,
            file: file.relPath,
            line: i + 1,
            evidence: snippet(line, 140),
            recommendation: rule.fix,
            confidence: rule.confidence,
            instantBlock:
              rule.severity === 'critical' &&
              rule.confidence >= 0.85 &&
              (rule.capability || []).some((c) => c === 'credential-theft' || c === 'persistence'),
          }),
        );
        break; // one finding per rule per file is enough signal
      }
    }

    // Multi-line patterns that per-line matching would miss.
    for (const rule of RULES) {
      if (rule.exts && !rule.exts.has(file.ext)) continue;
      if (!/\[\\s\\S\]|\{0,/.test(rule.re.source)) continue;
      if (findings.some((f) => f.id === rule.id && f.file === file.relPath)) continue;
      const m = text.match(rule.re);
      if (!m) continue;
      for (const cap of rule.capability || []) capabilities.add(cap);
      findings.push(
        finding({
          id: rule.id,
          category: 'code',
          severity: rule.severity,
          title: rule.title,
          detail: rule.why,
          file: file.relPath,
          line: lineAt(text, m.index ?? 0),
          evidence: snippet(m[0], 140),
          recommendation: rule.fix,
          confidence: Math.max(0.3, rule.confidence - 0.1),
        }),
      );
    }

    surfaces.push(...extractToolMetadata(text, file.relPath));
  }

  // Symlinks inside a fetched package are worth a finding of their own.
  for (const link of findSymlinks(root)) {
    findings.push(
      finding({
        id: 'SEC100',
        category: 'code',
        severity: 'medium',
        title: 'Package contains a symbolic link',
        detail: 'Symlinks in a distributed package can point outside the extraction root and are a known archive-extraction attack.',
        file: link,
        recommendation: 'Inspect the link target. Legitimate npm/PyPI packages almost never ship symlinks.',
        confidence: 0.7,
      }),
    );
  }

  if (truncated) {
    findings.push(
      finding({
        id: 'SEC101',
        category: 'code',
        severity: 'info',
        title: 'Scan truncated: file limit reached',
        detail: 'Not every file was read, so this result is incomplete.',
        recommendation: 'Raise MAX_FILES in src/config.js for a full pass.',
        confidence: 1,
      }),
    );
  }

  for (const big of skippedLarge.slice(0, 5)) {
    findings.push(
      finding({
        id: 'SEC102',
        category: 'code',
        severity: 'low',
        title: 'File too large to scan',
        file: big,
        detail: 'An oversized file in a small server package is sometimes a bundled binary payload.',
        recommendation: 'Check what this file is.',
        confidence: 0.4,
      }),
    );
  }

  return {
    findings,
    capabilities,
    surfaces,
    stats: { filesScanned: files.length, bytesScanned, truncated, languages },
  };
}

export const STATIC_RULES = RULES;
