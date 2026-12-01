/**
 * Financial display typesetting: accounting negatives, missing sentinels, and
 * precision-aligned rendering with paired `aria-label`s.
 *
 * INVARIANT: `value` is an exact decimal string produced by the Generation
 * Engine's fixed-point pipeline. Nothing here recomputes, re-rounds, or
 * arithmetically touches it — no `Number()`, `parseFloat`, `toFixed` or
 * `Intl` may ever touch a figure, since IEEE-754 conversion violates the
 * §2.4 determinism invariants at the display boundary. Fraction padding is
 * pure display alignment; digits are never added, removed, or reordered.
 *
 * Separators are the fixed `','` / `'.'` pair, deliberately not locale-aware:
 * on-screen text, CSV, and XLSX must be byte-identical (§6.8 export parity).
 *
 * SECURITY CONTRACT for consumers: `text` and `ariaLabel` are safe to place as
 * React JSX text nodes or `aria-label` attribute values only. Never pass them
 * to `dangerouslySetInnerHTML`, `innerHTML`, `document.write`, a `style` or
 * `href` attribute, or any non-React DOM insertion path. Non-numeric or
 * over-long payloads never reach the DOM: they collapse to the missing
 * sentinel, so only digits, `,`, `.`, `$`, `(`, `)`, `-` and fixed words are
 * ever emitted.
 */

import type { PrecisionMode, TypedCell } from '../types/report';

/** Display-layer alias for the report-bound precision value object. */
export type PrecisionConfig = PrecisionMode;

/** Accounting convention: negatives are conveyed as text, never as colour alone. */
export const NEGATIVE_CONVENTION = 'parentheses' as const;

export const CURRENCY_SYMBOL = '$';

/** Visual missing glyph (screen readers get `ariaLabel`, never the dash). */
export const MISSING_DISPLAY = '—';

/** Missing glyph for export contexts where the em dash may not survive encoding. */
export const MISSING_DISPLAY_ALT = 'N/A';

const MISSING_ARIA = 'no data available';

/** Frozen so no consumer can widen or narrow missing-detection at runtime. */
export const SENTINELS: ReadonlySet<string> = Object.freeze(
  new Set(['', 'MISSING', MISSING_DISPLAY_ALT, MISSING_DISPLAY]),
);

/**
 * Input gate: a bounded numeric string. The digit caps are defense-in-depth —
 * they stop an unexpected backend payload from reaching the DOM as text and
 * bound the grouping regex's cost per call (frame-stall guard in 1,000+ row
 * virtualized tables).
 */
const NUMERIC_PATTERN = /^-?\d{1,25}(\.\d{1,6})?$/;

/** Anchored, single-lookahead, linear-time grouping — not ReDoS-vulnerable. */
const GROUP_PATTERN = /(\d)(?=(\d{3})+$)/g;

/** Fixed lookup — an unexpected `missing_reason` never reaches the aria text. */
const MISSING_ARIA_BY_REASON: Record<'no_data' | 'not_applicable', string> = {
  no_data: MISSING_ARIA,
  not_applicable: 'not applicable',
};

/** Rate precision when the caller has no report-bound precision at hand. */
const RATE_DP_STANDARD = 4;

const MIN_DP = 2;

/** Structured formatting result — consumers never re-parse `text`. */
export interface FormattedCell {
  text: string;
  ariaLabel: string;
  isMissing: boolean;
  isNegative: boolean;
}

function groupDigits(digits: string): string {
  return digits.replace(GROUP_PATTERN, '$1,');
}

function warnContractViolation(detail: string): void {
  if (typeof process !== 'undefined' && process.env?.NODE_ENV === 'development') {
    console.error(`formatting: precision contract violation — ${detail}`);
  }
}

/**
 * Aligns a fraction to `dp` for display only. Short fractions gain trailing
 * zeros; a long fraction is displayed unchanged (digits are never dropped from
 * a backend value) with a development-only console warning.
 */
function alignFraction(frac: string, dp: number, raw: string): string {
  if (frac.length === dp) return frac;
  warnContractViolation(`value '${raw}' carries ${frac.length} dp, report precision is ${dp} dp`);
  return frac.length < dp ? frac.padEnd(dp, '0') : frac;
}

/** Splits a validated decimal string into sign and digit parts. Null = invalid payload. */
function parseDecimal(raw: string): { negative: boolean; int: string; frac: string } | null {
  if (!NUMERIC_PATTERN.test(raw)) return null;
  const negative = raw.startsWith('-');
  const unsigned = negative ? raw.slice(1) : raw;
  const dot = unsigned.indexOf('.');
  return {
    negative,
    int: dot === -1 ? unsigned : unsigned.slice(0, dot),
    frac: dot === -1 ? '' : unsigned.slice(dot + 1),
  };
}

function missingCell(reason?: TypedCell['missing_reason']): FormattedCell {
  return {
    text: MISSING_DISPLAY,
    ariaLabel: reason ? MISSING_ARIA_BY_REASON[reason] ?? MISSING_ARIA : MISSING_ARIA,
    isMissing: true,
    isNegative: false,
  };
}

/** True for nullish, `true` missing flags, and every sentinel spelling. */
export function isMissing(v: string | null | undefined | boolean): boolean {
  if (v === null || v === undefined) return true;
  if (typeof v === 'boolean') return v;
  return SENTINELS.has(v);
}

/**
 * Typesets one typed cell per accounting convention. Never coerces missing to
 * zero: the missing gate runs before any numeric path.
 */
export function formatAmount(cell: TypedCell, precision: PrecisionMode): FormattedCell {
  if (isMissing(cell.value)) return missingCell(cell.missing_reason);

  const parsed = parseDecimal(cell.value as string);
  if (!parsed) return missingCell(cell.missing_reason);

  const raw = cell.value as string;
  const { negative, int } = parsed;
  const grouped = groupDigits(int);
  const showSign = precision.negative_convention === 'sign';
  const wrap = (amount: string): string =>
    negative ? (showSign ? `-${amount}` : `(${amount})`) : amount;

  if (cell.kind === 'rate') {
    const frac = alignFraction(parsed.frac, precision.rate_dp, raw);
    const text = wrap(`${grouped}${frac ? `.${frac}` : ''}`);
    const ariaLabel = `${negative ? 'negative ' : ''}${grouped}${frac ? ` point ${frac}` : ''}`;
    return { text, ariaLabel, isMissing: false, isNegative: negative };
  }

  if (cell.kind === 'integer') {
    const text = wrap(grouped);
    return {
      text,
      ariaLabel: `${negative ? 'negative ' : ''}${grouped}`,
      isMissing: false,
      isNegative: negative,
    };
  }

  const frac = alignFraction(parsed.frac, precision.currency_dp, raw);
  const amount = `${CURRENCY_SYMBOL}${grouped}${frac ? ` dollars ${frac} cents` : ' dollars'}`;
  return {
    text: wrap(`${CURRENCY_SYMBOL}${grouped}${frac ? `.${frac}` : ''}`),
    ariaLabel: `${negative ? 'negative ' : ''}${amount}`,
    isMissing: false,
    isNegative: negative,
  };
}

/**
 * Typesets a rate at the 4 dp standard with trailing zeros preserved and no
 * unit inference beyond the cell contract.
 */
export function formatRate(v: string | null): { text: string; ariaLabel: string } {
  if (isMissing(v)) return { text: MISSING_DISPLAY, ariaLabel: MISSING_ARIA };

  const parsed = parseDecimal(v as string);
  if (!parsed) return { text: MISSING_DISPLAY, ariaLabel: MISSING_ARIA };

  const frac = alignFraction(parsed.frac, RATE_DP_STANDARD, v as string);
  const grouped = groupDigits(parsed.int);
  const body = `${grouped}${frac ? `.${frac}` : ''}`;
  return {
    text: parsed.negative ? `(${body})` : body,
    ariaLabel: `${parsed.negative ? 'negative ' : ''}${grouped}${frac ? ` point ${frac}` : ''}`,
  };
}

/**
 * Signed currency for the footer rounding-variance line. A zero magnitude
 * never renders negative — `'-0.000'` collapses to `'$0.000'`.
 */
export function formatVariance(v: string): string {
  if (isMissing(v)) return MISSING_DISPLAY;

  const parsed = parseDecimal(v);
  if (!parsed) return MISSING_DISPLAY;

  const dp = Math.max(parsed.frac.length, MIN_DP);
  const frac = alignFraction(parsed.frac, dp, v);
  const magnitude = `${CURRENCY_SYMBOL}${groupDigits(parsed.int)}${frac ? `.${frac}` : ''}`;
  const isZero = /^0+$/.test(parsed.int) && (frac === '' || /^0+$/.test(frac));

  if (parsed.negative && !isZero) return `-${magnitude}`;
  return magnitude;
}

/** Footer disclosure line, e.g. `'Rounding variance: $0.03 across 1,204 lines'`. */
export function varianceDisclosure(variance: string, lineCount?: number): string {
  const base = `Rounding variance: ${formatVariance(variance)}`;
  return lineCount === undefined ? base : `${base} across ${groupDigits(String(lineCount))} lines`;
}
