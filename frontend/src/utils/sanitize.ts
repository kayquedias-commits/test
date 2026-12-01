/**
 * Render-boundary text safety and CSV hygiene for string sinks React does NOT
 * protect (clipboard blobs, document.title, concatenated aria-* strings, CSV
 * export cells). Primary XSS defense remains JSX auto-escaping plus the ESLint
 * `no-restricted-syntax` ban on dangerouslySetInnerHTML/innerHTML; this module
 * is the belt-and-braces layer and complements, never replaces, a server-
 * delivered Content-Security-Policy. Consumers treat assertNoHtml() === false
 * as a hard error in production and a console.warn in dev/test.
 */

export const BOM = '\uFEFF';

const EXCEL_CELL_MAX_CHARS = 32767;

// C0 controls except \t (09), \n (0A), \r (0D), plus DEL. Deliberately stops
// at U+007F so legitimate Unicode (umlauts, em-dashes, CJK, RTL text) passes
// through byte-for-byte.
const CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;

// Zero-width fragmenters used to break detection heuristics (<scr\u200Bipt>).
// U+2000-U+200A (typeset spaces) and U+0300-U+036F (combining marks) stay.
const ZERO_WIDTH_RE = /[\u200B-\u200F\u2028\u2029\uFEFF]/g;

const CRLF_RE = /\r\n?/g;
const LINE_TRAILING_WS_RE = /[ \t]+$/gm;
const TRAILING_WS_RE = /\s+$/;

const HTML_ESCAPES: Readonly<Record<string, string>> = Object.freeze({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
});

// Markup patterns run against both raw-normalized and entity-decoded text.
// Opening tags require a letter IMMEDIATELY after '<' — browsers only parse a
// tag in that form, and it keeps prose like "A < B comparison" clean.
const MARKUP_PATTERNS: readonly RegExp[] = Object.freeze([
  /<[a-zA-Z]/,
  /<\/\s{0,10}[a-zA-Z]/,
  /<(?:script|iframe|svg|object|embed|style|link|meta|form)\b/i,
  /\bon[a-z]{2,30}\s{0,10}=/i,
]);

// Scheme probes run against a whitespace-collapsed string, which catches
// intra-word obfuscation ("java script:") with strictly linear regexes.
const SCHEME_PATTERNS: readonly RegExp[] = Object.freeze([
  /javascript\s*:/i,
  /vbscript\s*:/i,
  /data\s*:\s*text\s*\/\s*html/i,
]);

const FORMULA_TRIGGER_CODES: ReadonlySet<number> = Object.freeze(
  new Set([0x3d, 0x2b, 0x2d, 0x40, 0x09, 0x0d]), // = + - @ tab CR
);

function normalizeText(raw: string): string {
  return raw
    .replace(CONTROL_RE, '')
    .replace(CRLF_RE, '\n')
    .replace(ZERO_WIDTH_RE, '')
    .replace(LINE_TRAILING_WS_RE, '')
    .replace(TRAILING_WS_RE, '');
}

function encodeHtmlEntities(s: string): string {
  // Single pass with a lookup map: each character is scanned once, so '&' is
  // never re-encoded after '<'/'>'/quotes are substituted (no double-encoding).
  return s.replace(/[&<>"']/g, (ch) => HTML_ESCAPES[ch]);
}

function decodeEntitiesForProbe(text: string): string {
  return text
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;|&apos;/gi, "'")
    .replace(/&amp;/gi, '&');
}

/**
 * Normalizes a display string: strips C0 control chars (keeps \t\n\r),
 * converts CRLF to LF, removes mid-string zero-width/BOM chars, and trims
 * trailing whitespace. Full UTF-8 is preserved; no transliteration.
 *
 * Default (text) mode is safe for aria-*, textContent, document.title, and
 * clipboard blobs, and is idempotent on already-clean text.
 *
 * With `htmlSafe: true`, additionally maps & < > " ' to HTML entities for the
 * few NON-JSX string-concatenation sinks (legacy toast libraries, clipboard
 * triage blobs). NEVER use htmlSafe mode for aria-label, aria-describedby,
 * title, or any attribute where the browser does not parse HTML entities —
 * screen readers read `&amp;` literally. Do NOT pass the output to innerHTML,
 * outerHTML, dangerouslySetInnerHTML, v-html, or [innerHTML]. This module
 * complements but does not replace a CSP with script-src restrictions.
 */
export function escapeForDisplay(s: string, htmlSafe = false): string {
  const text = normalizeText(String(s ?? ''));
  return htmlSafe ? encodeHtmlEntities(text) : text;
}

/**
 * Text-only variant of escapeForDisplay for building aria-*/title strings:
 * strips control chars, normalizes CRLF, removes zero-width chars, but NEVER
 * entity-encodes (accessible name computation reads entities literally).
 */
export function escapeForAria(s: string): string {
  return normalizeText(String(s ?? ''));
}

/**
 * Validator (never mutates input): returns true when the string contains no
 * markup or executable patterns (<tag, </tag, event-handler attributes,
 * javascript:/vbscript:/data:text/html schemes), case-insensitive and
 * whitespace-tolerant, after control/zero-width stripping and one
 * entity-decoding probe pass. Empty/nullish input returns true — control
 * characters are a data-quality issue, not markup.
 *
 * False is a hard error for production consumers (do not render; degrade to a
 * safe placeholder) and a dev/test warning. Recommended warn format:
 * `sanitize.warn: potential markup in <context>, value: "<first 80 chars>"`.
 * Strict by design: prose containing a bare `<letter` or `on<word>=` may be
 * flagged; callers own the fail-closed decision.
 */
export function assertNoHtml(s: string): boolean {
  const text = normalizeText(String(s ?? ''));
  if (text === '') return true;
  const decoded = decodeEntitiesForProbe(text);
  for (const pattern of MARKUP_PATTERNS) {
    if (pattern.test(text) || pattern.test(decoded)) return false;
  }
  const compact = text.replace(/\s+/g, '');
  for (const pattern of SCHEME_PATTERNS) {
    if (pattern.test(compact)) return false;
  }
  return true;
}

/**
 * Renders one RFC-4180-safe CSV cell. Non-finite numbers become "N/A" (never
 * "NaN"/"Infinity" in a financial report); -0 normalizes to "0". Cells whose
 * FIRST character is = + - @ tab or CR are prefixed with ' to force Excel /
 * Sheets text mode (CSV formula-injection mitigation) — so a negative number
 * like -1234.56 is prefixed, while accounting parentheses "($1,234.56)" are
 * not. Cells containing , " \n \r are quoted with embedded " doubled. Values
 * over Excel's 32,767-char cell limit are truncated to prevent corruption.
 */
export function csvCell(value: string | number): string {
  let text: string;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return 'N/A';
    text = Object.is(value, -0) ? '0' : String(value);
  } else {
    text = String(value ?? '');
  }
  // \t\n\r survive as legitimate cell content (quoted multi-line cells);
  // other C0 controls never belong in a spreadsheet.
  text = text.replace(CONTROL_RE, '');
  if (text.length > 0 && FORMULA_TRIGGER_CODES.has(text.charCodeAt(0))) {
    text = "'" + text;
  }
  if (text.length > EXCEL_CELL_MAX_CHARS) {
    text = text.slice(0, EXCEL_CELL_MAX_CHARS);
  }
  if (
    text.indexOf(',') !== -1 ||
    text.indexOf('"') !== -1 ||
    text.indexOf('\n') !== -1 ||
    text.indexOf('\r') !== -1
  ) {
    return '"' + text.replace(/"/g, '""') + '"';
  }
  return text;
}

/**
 * CSV header cell: strips a leading BOM (the download helper prepends the
 * single file-level BOM externally; stripping here prevents double-BOM
 * corruption) then applies csvCell. Visible label text is never altered,
 * case-changed, or entity-encoded — CSV headers must match on-screen column
 * labels.
 */
export function csvSafeHeader(label: string): string {
  const raw = String(label ?? '');
  return csvCell(raw.startsWith(BOM) ? raw.slice(BOM.length) : raw);
}
