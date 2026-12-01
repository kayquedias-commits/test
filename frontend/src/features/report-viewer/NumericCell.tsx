/**
 * Atomic numeric cell — the single rendering path for every financial figure.
 *
 * `value.value` is the backend's exact pre-rounded decimal string; this
 * component performs zero arithmetic (no `Number()`, `parseFloat`, `toFixed`,
 * `Intl`) and delegates all string assembly to `formatAmount` in
 * `utils/formatting.ts`. Negatives arrive as `(...)` text, so colour is never
 * the sole sign signal; missing values collapse to the em-dash sentinel and
 * are never coerced to zero.
 *
 * SECURITY CONTRACT: every string is rendered as a JSX text node or an
 * `aria-label` attribute value — never `innerHTML` / `dangerouslySetInnerHTML`.
 * No payload string reaches an `href`, `style`, or `data-*` attribute.
 *
 * Visual states (colours, sizes, weights, total border, tooltip show/hide on
 * `:hover` / `:focus-visible`) live in the `report-viewer-numeric-cell*`
 * stylesheet classes owned by the report table; only the typographic
 * invariants below are inlined so the atom renders correctly standalone.
 */

import { memo, useId } from 'react';

import { formatAmount } from '../../utils/formatting';
import type { CellKind, PrecisionMode, TypedCell } from '../../types/report';

const NUMERIC_KINDS: ReadonlySet<CellKind> = new Set(['currency', 'rate', 'integer']);

const MISSING_REASONS: ReadonlySet<string> = new Set(['no_data', 'not_applicable']);

/** Footer anchors are `#missing-data-flag-{flagId}`; unvalidated ids never reach an href. */
const SAFE_ID_TOKEN = /^[A-Za-z0-9_-]{1,64}$/;

/** The engine's aria text must carry the sign in words, never colour alone. */
const TEXTUAL_NEGATIVE = 'negative ';

const TOTAL_ARIA_PREFIX = 'Total: ';

function warnDev(detail: string): void {
  if (typeof process !== 'undefined' && process.env?.NODE_ENV === 'development') {
    console.error(`NumericCell: rejected malformed cell payload — ${detail}`);
  }
}

/**
 * Runtime shape gate: network payloads are untrusted regardless of the
 * compile-time `TypedCell` type, so anything outside the narrow enum/string
 * contract renders as the missing sentinel instead of reaching the DOM.
 */
function isNumericCellPayload(v: unknown): v is TypedCell {
  if (typeof v !== 'object' || v === null) return false;
  const candidate = v as Record<string, unknown>;
  if (typeof candidate.kind !== 'string' || !NUMERIC_KINDS.has(candidate.kind as CellKind)) {
    return false;
  }
  const value = candidate.value;
  if (!(value === null || value === undefined || typeof value === 'boolean' || typeof value === 'string')) {
    return false;
  }
  const reason = candidate.missing_reason;
  if (
    reason !== undefined &&
    reason !== null &&
    !(typeof reason === 'string' && MISSING_REASONS.has(reason))
  ) {
    return false;
  }
  return true;
}

export interface NumericCellProps {
  /** Backend typed cell: decimal string + enum-constrained missing metadata. */
  value: TypedCell;
  /** Report-wide precision value object; carries the negative convention. */
  precision: PrecisionMode;
  /** Typographic emphasis only — digits, alignment, and precision are unchanged. */
  isTotal?: boolean;
  /** Opaque id of this report's missing-data flag; renders the footer anchor link. */
  flagId?: string;
}

function NumericCellBase({ value, precision, isTotal = false, flagId }: NumericCellProps) {
  const safe = isNumericCellPayload(value);
  if (!safe) {
    warnDev('expected { kind, value, missing_reason? } with a numeric kind');
  }
  // A rejected payload falls back to the same sentinel a legitimate missing
  // cell produces — an empty <td> in a financial report is never acceptable.
  const cell = formatAmount(
    safe ? value : { kind: 'currency', value: null, missing_reason: 'no_data' },
    precision,
  );

  const tooltipId = useId();

  let label = cell.ariaLabel;
  if (cell.isNegative && !label.startsWith(TEXTUAL_NEGATIVE)) {
    warnDev('formatter emitted a negative figure without a textual sign');
  }
  if (cell.isMissing && flagId) label += ', see missing-data footnote';
  if (isTotal) label = `${TOTAL_ARIA_PREFIX}${label}`;

  const classes = [
    'report-viewer-numeric-cell',
    isTotal && 'report-viewer-numeric-cell--total',
    cell.isNegative && 'report-viewer-numeric-cell--negative',
    cell.isMissing && 'report-viewer-numeric-cell--missing',
  ]
    .filter(Boolean)
    .join(' ');

  const linkable = flagId !== undefined && SAFE_ID_TOKEN.test(flagId);

  return (
    <td
      className={classes}
      aria-label={label}
      style={{
        textAlign: 'end',
        fontVariantNumeric: 'tabular-nums',
        fontFeatureSettings: "'tnum' 1",
        whiteSpace: 'nowrap',
        contain: 'layout',
      }}
    >
      <span className="report-viewer-numeric-cell__value" aria-hidden="true">
        {cell.text}
      </span>
      {cell.isMissing && (
        <>
          <button
            type="button"
            className="report-viewer-numeric-cell__footnote"
            aria-label="View missing-data footnote"
            aria-describedby={tooltipId}
            style={{ padding: '10px 11px', margin: '-10px -11px', minWidth: 24, minHeight: 24 }}
          >
            <span aria-hidden="true">*</span>
          </button>
          <span className="report-viewer-numeric-cell__tooltip" role="tooltip" id={tooltipId}>
            Value not available. See the missing-data flags in the report footer.
            {linkable && (
              <a
                className="report-viewer-numeric-cell__tooltip-link"
                href={`#missing-data-flag-${flagId}`}
              >
                Missing-data flags
              </a>
            )}
          </span>
        </>
      )}
    </td>
  );
}

function areEqual(prev: NumericCellProps, next: NumericCellProps): boolean {
  return (
    prev.value === next.value &&
    prev.precision === next.precision &&
    prev.isTotal === next.isTotal &&
    prev.flagId === next.flagId
  );
}

/** Memoized so virtualized tables can recycle ~200 leaf cells per frame. */
export const NumericCell = memo(NumericCellBase, areEqual);
