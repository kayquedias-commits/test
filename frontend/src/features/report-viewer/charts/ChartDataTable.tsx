/**
 * Visually-hidden data table paired with a chart figure (WCAG 1.1.1).
 *
 * A `role="img"` chart announces only its label, so every figure carries this
 * table as its text alternative: same figures, same strings, same report-bound
 * precision as `NumericCell`. Cells are the `TypedCell` objects the chart
 * already plots — this component never recomputes, re-rounds, or parses a
 * figure as a float.
 *
 * Hidden with the global `.visually-hidden` clip-path utility. Never swap it
 * for `display: none`, `visibility: hidden`, or `aria-hidden`: those remove the
 * table from the accessibility tree, which is the only reason it exists.
 *
 * SECURITY CONTRACT: every prop string is server- or template-authored and is
 * emitted only as a JSX text node or an `aria-label` value. No `innerHTML`, no
 * `dangerouslySetInnerHTML`, no prop-derived `href`/`src`/`style`.
 */

import { formatAmount, isMissing, MISSING_DISPLAY } from '../../../utils/formatting';
import type { PrecisionMode, TypedCell } from '../../../types/report';

/** Screen-reader budget for a linear table read — beyond this, point to the Report Table. */
const MAX_TABLE_ROWS = 100;

/** One plotted series. `name` is UNTRUSTED server text. */
export interface ChartDataSeries {
  id: string;
  name: string;
}

/** One plotted category. `values` is keyed by `ChartDataSeries.id`. */
export interface ChartDataCategory {
  id: string;
  /** UNTRUSTED server text. */
  label: string;
  values: Record<string, TypedCell>;
}

export interface ChartDataTableProps {
  /** Stable unique chart identifier — the sole input to the DOM id. */
  chartId: string;
  /** Verbatim string used in the parent `<figure aria-label>`; UNTRUSTED. */
  chartLabel: string;
  /** Axis header, e.g. 'Account', 'Period'. UNTRUSTED. */
  categoryAxisLabel: string;
  categories: ChartDataCategory[];
  series: ChartDataSeries[];
  /** The report's precision, identical to the one given to `NumericCell`. */
  precision: PrecisionMode;
}

/** Strips everything that could break out of an attribute context. */
function toSafeIdFragment(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_-]/g, '-').replace(/^-+|-+$/g, '') || 'chart';
}

/**
 * DOM id for a chart's hidden table. The parent figure derives its
 * `aria-describedby` from this, so it must stay deterministic from `chartId`
 * alone — never from a label or entity name. Uniqueness of `chartId` across the
 * page is the caller's responsibility.
 */
export function chartDataTableId(chartId: string): string {
  return `chart-${toSafeIdFragment(chartId)}-datatable`;
}

/** A cell absent from the row map still gets its column: missing, never dropped. */
function missingCellFor(cell: TypedCell | undefined): TypedCell {
  return cell ?? { kind: 'currency', value: null, missing_reason: 'no_data' };
}

/** Renders a cell's value without sending non-numeric kinds through the amount formatter. */
function renderValue(cell: TypedCell, precision: PrecisionMode) {
  if (cell.kind === 'text' || cell.kind === 'boolean') {
    return { text: isMissing(cell.value) ? MISSING_DISPLAY : String(cell.value), ariaLabel: undefined };
  }
  const formatted = formatAmount(cell, precision);
  return { text: formatted.text, ariaLabel: formatted.ariaLabel };
}

/** Accessible text alternative for one chart figure. */
export function ChartDataTable({
  chartId,
  chartLabel,
  categoryAxisLabel,
  categories,
  series,
  precision,
}: ChartDataTableProps) {
  const totalRows = categories.length;
  const isTruncated = totalRows > MAX_TABLE_ROWS;
  const hasData = totalRows > 0 && series.length > 0;
  const visibleCategories = isTruncated ? categories.slice(0, MAX_TABLE_ROWS) : categories;

  // The pointer is plain text: truncation is an AT-ergonomics boundary, not a
  // data-visibility control, and a link target must never be prop-derived.
  let caption = chartLabel;
  if (isTruncated) {
    caption += ` — showing first ${MAX_TABLE_ROWS} of ${totalRows} rows. Full figures are in the Report Table below.`;
  }
  if (!hasData) {
    caption += ' No data for this chart.';
  }

  return (
    <table id={chartDataTableId(chartId)} className="visually-hidden">
      <caption>{caption}</caption>
      <thead>
        <tr>
          <th scope="col">{categoryAxisLabel}</th>
          {series.map((s) => (
            <th key={s.id} scope="col">
              {s.name}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {visibleCategories.map((category) => (
          <tr key={category.id}>
            <th scope="row">{category.label}</th>
            {series.map((s) => {
              const { text, ariaLabel } = renderValue(missingCellFor(category.values[s.id]), precision);
              return (
                <td key={s.id} aria-label={ariaLabel}>
                  {text}
                </td>
              );
            })}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default ChartDataTable;
