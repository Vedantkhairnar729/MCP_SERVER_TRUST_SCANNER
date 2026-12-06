/**
 * Minimal ANSI styling. No dependency, respects NO_COLOR and non-TTY output.
 */

const enabled =
  !process.env.NO_COLOR &&
  process.env.TERM !== 'dumb' &&
  (process.stdout.isTTY || process.env.FORCE_COLOR === '1');

/**
 * @param {string} open
 * @param {string} close
 */
function style(open, close) {
  /** @param {string | number} s */
  return (s) => (enabled ? `${open}${s}${close}` : String(s));
}

export const bold = style('\x1b[1m', '\x1b[22m');
export const dim = style('\x1b[2m', '\x1b[22m');
export const red = style('\x1b[31m', '\x1b[39m');
export const green = style('\x1b[32m', '\x1b[39m');
export const yellow = style('\x1b[33m', '\x1b[39m');
export const blue = style('\x1b[34m', '\x1b[39m');
export const magenta = style('\x1b[35m', '\x1b[39m');
export const cyan = style('\x1b[36m', '\x1b[39m');
export const gray = style('\x1b[90m', '\x1b[39m');
export const bgRed = style('\x1b[41m\x1b[97m', '\x1b[49m\x1b[39m');
export const bgGreen = style('\x1b[42m\x1b[30m', '\x1b[49m\x1b[39m');
export const bgYellow = style('\x1b[43m\x1b[30m', '\x1b[49m\x1b[39m');

export const colorEnabled = enabled;

/**
 * Visible width of a string, ignoring ANSI escapes.
 * @param {string} s
 */
export function width(s) {
  return String(s).replace(/\x1b\[[0-9;]*m/g, '').length;
}

/**
 * Pad to a visible width (ANSI-aware), so tables line up when colored.
 * @param {string} s
 * @param {number} n
 */
export function pad(s, n) {
  const w = width(s);
  return w >= n ? s : s + ' '.repeat(n - w);
}

/**
 * @param {string} s
 * @param {number} n
 */
export function padStart(s, n) {
  const w = width(s);
  return w >= n ? s : ' '.repeat(n - w) + s;
}

/**
 * Colour helper for a severity label.
 * @param {import('../types.js').Severity} sev
 */
export function severityColor(sev) {
  switch (sev) {
    case 'critical':
      return red;
    case 'high':
      return (/** @type {string|number} */ s) => red(String(s));
    case 'medium':
      return yellow;
    case 'low':
      return blue;
    default:
      return gray;
  }
}
