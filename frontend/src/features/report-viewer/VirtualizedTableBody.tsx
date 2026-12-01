/**
 * Virtualized row window for the report table body — presentational only.
 *
 * Renders the visible slice (+ overscan) of a cursor-paged row set with
 * TanStack Virtual, keeping the DOM bounded above 1,000 rows while preserving
 * the semantic table contract (`<th scope="row">`, absolute `aria-rowindex`,
 * roving tabindex per the WAI-ARIA grid pattern) and switching to a stacked
 * card-row presentation below the 768px breakpoint. Sort state, paging state,
 * column-visibility filtering, `<caption>`, and the empty-state message are
 * owned by `ReportTable`; this component never sorts, filters, fetches, or
 * formats. Every figure is delegated verbatim to `NumericCell`.
 *
 * SECURITY CONTRACT: row and column strings reach the DOM only as JSX text
 * nodes or React-bound attribute values — no `innerHTML` /
 * `dangerouslySetInnerHTML` on any path. Event delegation reads only the
 * numeric `data-row-index` attribute, never `innerHTML` / `textContent`, and
 * the selectors it builds interpolate an already-clamped integer, so untrusted
 * account codes never reach a CSS selector. `onRowFocus` receives the typed
 * `ReportRow` reference, never a serialized string or DOM node. The missing
 * sentinel is a hard-coded literal, never an API-sourced string.
 *
 * Colours, zebra striping, sticky first column, card chrome, and focus-ring
 * visuals live in the `report-viewer-row*` / `report-viewer-card-row*`
 * stylesheet classes owned by the report table; only layout invariants
 * (heights, offsets, indents, tabular numerals) are inlined here so the body
 * positions correctly standalone. The virtualizer emits inline positioning
 * styles, so the app CSP needs `style-src 'unsafe-inline'` for same-origin
 * content (script-src strictness carries the XSS defence).
 */

import { Fragment, memo, useCallback, useEffect, useRef, useState } from 'react';
import type { FocusEvent, KeyboardEvent } from 'react';

import { useVirtualizer } from '@tanstack/react-virtual';

import { NumericCell } from './NumericCell';
import type { PrecisionMode, ReportColumn, ReportRow, TypedCell } from '../../types/report';

/** Fitts's-law floor and the visual row rhythm; the prop is clamped to this. */
const MIN_ROW_HEIGHT = 44;

/** First-column inset (`--space-3`) plus one indent step (`--space-4`) per level. */
const FIRST_COL_INSET_PX = 12;
const INDENT_STEP_PX = 16;

/** Hierarchy depth ceiling enforced by the wire contract; guards indent math. */
const MAX_LEVEL = 20;

/** Hard-coded sentinel — an API-sourced string must never reach this slot. */
const MISSING_SENTINEL = '—';

const NO_DATA_ARIA_LABEL = 'No data available';

/**
 * Shared fallback for a cell the payload omits entirely. Module-level so the
 * object identity stays stable and the memoized `NumericCell` still short-
 * circuits; its `kind` is irrelevant because the value is missing.
 */
const MISSING_CELL: TypedCell = { kind: 'currency', value: null, missing_reason: 'no_data' };

function warnDev(detail: string): void {
  if (typeof process !== 'undefined' && process.env?.NODE_ENV === 'development') {
    console.error(`VirtualizedTableBody: ${detail}`);
  }
}

/** Reduced-motion users get instant jumps instead of smooth scroll interpolation. */
function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/**
 * Accessible row name: account code em-dash label. Derived once and reused
 * byte-identically by the desktop row header and the mobile card so both
 * presentations announce the same name.
 */
function rowAccessibleName(row: ReportRow): string {
  return [row.account_code, row.label].filter(Boolean).join(' — ');
}

export interface VirtualizedTableBodyProps {
  /** Cursor-paged rows in display order; already sorted/filtered upstream. */
  rows: ReportRow[];
  /** Already visibility-filtered column descriptors, in render order. */
  columns: ReportColumn[];
  /** Report-wide precision value object forwarded to every numeric cell. */
  precision: PrecisionMode;
  /** Fixed row height; clamped to a 44px minimum, may exceed it for mobile cards. */
  rowHeight?: number;
  /** Extra rows rendered above/below the viewport to avoid blank gaps on fast scroll. */
  overscan?: number;
  /** Single breakpoint switch (< 768px) owned by the parent's matchMedia. */
  isMobile: boolean;
  /** Scrolling ancestor rendered by `ReportTable`; may be null before mount. */
  getScrollElement: () => HTMLElement | null;
  /** Notifies the parent of the active row; receives the typed row reference. */
  onRowFocus?: (index: number, row: ReportRow) => void;
}

interface RowViewProps {
  row: ReportRow;
  columns: ReportColumn[];
  precision: PrecisionMode;
  index: number;
  rowCount: number;
  rowHeight: number;
  isActive: boolean;
}

/** Desktop row: semantic `<tr>` led by the row-scope account label cell. */
const TableRow = memo(function TableRow({
  row,
  columns,
  precision,
  index,
  rowCount,
  rowHeight,
  isActive,
}: RowViewProps) {
  const accessibleName = rowAccessibleName(row);
  const indent = FIRST_COL_INSET_PX + Math.min(row.level ?? 0, MAX_LEVEL) * INDENT_STEP_PX;
  const isSubtotal = row.is_subtotal === true;

  const rowClasses = [
    'report-viewer-row',
    index % 2 === 1 && 'report-viewer-row--odd',
    isSubtotal && 'report-viewer-row--subtotal',
    isActive && 'report-viewer-row--active',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <tr
      role="row"
      aria-posinset={index + 1}
      aria-setsize={rowCount}
      // Absolute 1-based position; +1 accounts for the header row per WAI-ARIA.
      aria-rowindex={index + 2}
      data-row-index={index}
      className={rowClasses}
      style={{ height: rowHeight }}
    >
      <th
        scope="row"
        data-row-index={index}
        tabIndex={isActive ? 0 : -1}
        aria-label={accessibleName}
        className="report-viewer-row__account"
        style={{
          textAlign: 'start',
          fontWeight: isSubtotal ? 700 : 500,
          whiteSpace: 'nowrap',
          paddingInlineStart: indent,
          paddingInlineEnd: 16,
          position: 'sticky',
          left: 0,
          zIndex: 1,
          background: 'inherit',
        }}
      >
        {row.account_code && <span className="report-viewer-row__account-code">{row.account_code}</span>}
        {row.account_code && row.label ? ' — ' : ''}
        {row.label && <span className="report-viewer-row__account-label">{row.label}</span>}
      </th>
      {columns.map((column) =>
        column.kind === 'text' || column.kind === 'boolean' ? (
          <TextCell key={column.id} cell={row.cells[column.id] ?? MISSING_CELL} />
        ) : (
          <NumericCell
            key={column.id}
            value={row.cells[column.id] ?? MISSING_CELL}
            precision={precision}
            isTotal={isSubtotal}
          />
        ),
      )}
    </tr>
  );
});

/** Non-numeric column cell: value passed through as text, never reformatted. */
const TextCell = memo(function TextCell({ cell }: { cell: TypedCell }) {
  const missing = cell.value === null || cell.value === undefined;
  return (
    <td
      className={missing ? 'report-viewer-text-cell report-viewer-text-cell--missing' : 'report-viewer-text-cell'}
      aria-label={missing ? NO_DATA_ARIA_LABEL : undefined}
      style={{ textAlign: 'start', whiteSpace: 'nowrap', contain: 'layout' }}
    >
      {missing ? MISSING_SENTINEL : String(cell.value)}
    </td>
  );
});

/** Mobile card row: same data, common-region grouping, identical accessible name. */
const MobileCardRow = memo(function MobileCardRow({
  row,
  columns,
  precision,
  index,
  rowCount,
  rowHeight,
  isActive,
}: RowViewProps) {
  const accessibleName = rowAccessibleName(row);
  const isSubtotal = row.is_subtotal === true;

  return (
    <div
      role="listitem"
      aria-posinset={index + 1}
      aria-setsize={rowCount}
      data-row-index={index}
      tabIndex={isActive ? 0 : -1}
      aria-label={accessibleName}
      className={isSubtotal ? 'report-viewer-card-row report-viewer-card-row--subtotal' : 'report-viewer-card-row'}
      style={{
        height: '100%',
        boxSizing: 'border-box',
        padding: 'var(--space-4)',
        borderRadius: 'var(--radius-lg)',
        background: 'var(--color-surface-raised)',
        boxShadow: 'var(--shadow-sm)',
      }}
    >
      <span className="report-viewer-card-row__label" style={{ display: 'block', fontWeight: isSubtotal ? 700 : 500 }}>
        {accessibleName}
      </span>
      <dl
        className="report-viewer-card-row__facts"
        style={{
          display: 'grid',
          gridTemplateColumns: 'auto 1fr',
          columnGap: 'var(--space-4)',
          rowGap: 'var(--space-2)',
          margin: 0,
          overflowY: 'auto',
        }}
      >
        {columns.map((column) => {
          const cell = row.cells[column.id] ?? MISSING_CELL;
          const numeric = column.kind === 'currency' || column.kind === 'rate' || column.kind === 'integer';
          return (
            <Fragment key={column.id}>
              <dt className="report-viewer-card-row__fact-label">{column.label}</dt>
              {/* Grid display blockifies NumericCell's <td> UA table-cell layout inside card markup. */}
              <dd className="report-viewer-card-row__fact-value" style={{ display: 'grid', margin: 0 }}>
                {numeric ? (
                  <NumericCell value={cell} precision={precision} isTotal={isSubtotal} />
                ) : cell.value === null || cell.value === undefined ? (
                  <span aria-label={NO_DATA_ARIA_LABEL}>{MISSING_SENTINEL}</span>
                ) : (
                  <span>{String(cell.value)}</span>
                )}
              </dd>
            </Fragment>
          );
        })}
      </dl>
    </div>
  );
});

/** Offset row that reserves scrolled-away height inside the table flow (zero CLS). */
function SpacerRow({ height, colSpan }: { height: number; colSpan: number }) {
  return (
    <tr aria-hidden="true" style={{ height }}>
      <td colSpan={colSpan} />
    </tr>
  );
}

function VirtualizedTableBodyBase({
  rows,
  columns,
  precision,
  rowHeight = MIN_ROW_HEIGHT,
  overscan = 5,
  isMobile,
  getScrollElement,
  onRowFocus,
}: VirtualizedTableBodyProps) {
  const effectiveRowHeight = Math.max(MIN_ROW_HEIGHT, rowHeight);
  if (rowHeight !== undefined && rowHeight < MIN_ROW_HEIGHT) {
    warnDev(`rowHeight ${rowHeight}px is below the 44px touch-target floor; using ${MIN_ROW_HEIGHT}px`);
  }

  const containerRef = useRef<HTMLElement | null>(null);
  const attachContainer = useCallback((node: HTMLElement | null) => {
    containerRef.current = node;
  }, []);
  const [activeIndex, setActiveIndex] = useState(0);
  const pendingFocusIndexRef = useRef<number | null>(null);
  const onRowFocusRef = useRef(onRowFocus);
  onRowFocusRef.current = onRowFocus;

  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement,
    estimateSize: useCallback(() => effectiveRowHeight, [effectiveRowHeight]),
    overscan,
    getItemKey: useCallback((index: number) => rows[index]?.id ?? index, [rows]),
  });

  const virtualItems = virtualizer.getVirtualItems();
  const totalSize = virtualizer.getTotalSize();
  const isMeasuring = rows.length > 0 && virtualItems.length === 0;

  // Exactly one tabbable anchor must survive scrolling; when the remembered
  // row leaves the window, hand tab order to the first rendered row.
  const tabbableIndex = virtualItems.some((item) => item.index === activeIndex)
    ? activeIndex
    : virtualItems[0]?.index ?? 0;

  useEffect(() => {
    const pending = pendingFocusIndexRef.current;
    if (pending === null) return;
    const container = containerRef.current;
    if (!container) return;
    // Index is clamped upstream, so the interpolated selector holds no untrusted text.
    const selector = isMobile ? `[data-row-index="${pending}"]` : `th[data-row-index="${pending}"]`;
    const target = container.querySelector<HTMLElement>(selector);
    // An off-window row mounts only after the scrollToIndex-driven re-render;
    // keep the request pending (this effect runs on each commit) until it exists.
    if (!target) return;
    pendingFocusIndexRef.current = null;
    setActiveIndex(pending);
    // preventScroll: the smooth scrollToIndex owns the animation; a second
    // synchronous scroll would fight it and break the reduced-motion branch.
    target.focus({ preventScroll: true });
  });

  const navigateTo = useCallback(
    (index: number, align: 'start' | 'end' | 'center') => {
      if (rows.length === 0) return;
      const clamped = Math.min(Math.max(index, 0), rows.length - 1);
      // Scroll first, focus second: the target must exist in the DOM before
      // focus lands on it, otherwise focus silently falls back to body.
      virtualizer.scrollToIndex(clamped, {
        align,
        behavior: prefersReducedMotion() ? 'auto' : 'smooth',
      });
      pendingFocusIndexRef.current = clamped;
    },
    [rows.length, virtualizer],
  );

  const handleKeyDown = useCallback(
    (event: KeyboardEvent<HTMLElement>) => {
      if (event.altKey || event.ctrlKey || event.metaKey) return;
      const origin = event.target instanceof Element ? event.target.closest('[data-row-index]') : null;
      if (!origin) return;
      const current = Number(origin.getAttribute('data-row-index'));
      if (!Number.isInteger(current)) return;

      let target: number | null = null;
      let align: 'start' | 'end' | 'center' = 'center';
      switch (event.key) {
        case 'ArrowDown':
          target = current + 1;
          align = 'end';
          break;
        case 'ArrowUp':
          target = current - 1;
          align = 'start';
          break;
        case 'Home':
          target = 0;
          align = 'start';
          break;
        case 'End':
          target = rows.length - 1;
          align = 'end';
          break;
        default:
          return;
      }
      event.preventDefault();
      navigateTo(target, align);
    },
    [navigateTo, rows.length],
  );

  const handleFocusIn = useCallback(
    (event: FocusEvent<HTMLElement>) => {
      const origin = event.target instanceof Element ? event.target.closest('[data-row-index]') : null;
      if (!origin) return;
      const index = Number(origin.getAttribute('data-row-index'));
      if (!Number.isInteger(index) || index < 0 || index >= rows.length) return;
      setActiveIndex(index);
      onRowFocusRef.current?.(index, rows[index]);
    },
    [rows],
  );

  const interactionProps = { onKeyDown: handleKeyDown, onFocus: handleFocusIn };
  const colSpan = columns.length + 1;

  if (rows.length === 0) {
    return isMobile ? (
      <div ref={attachContainer} role="rowgroup" aria-busy={false} {...interactionProps} />
    ) : (
      <tbody ref={attachContainer} aria-busy={false} {...interactionProps} />
    );
  }

  const topPad = virtualItems[0]?.start ?? 0;
  const lastItem = virtualItems[virtualItems.length - 1];
  const bottomPad = lastItem ? Math.max(totalSize - lastItem.end, 0) : totalSize;

  if (isMobile) {
    return (
      <div ref={attachContainer} role="rowgroup" aria-busy={isMeasuring} {...interactionProps}>
        <div role="list" aria-label="Report data rows" style={{ position: 'relative', height: totalSize }}>
          {virtualItems.map((item) => (
            <div
              key={item.key}
              style={{
                position: 'absolute',
                top: 0,
                left: 0,
                right: 0,
                height: item.size,
                transform: `translateY(${item.start}px)`,
                willChange: 'transform',
              }}
            >
              <MobileCardRow
                row={rows[item.index]}
                columns={columns}
                precision={precision}
                index={item.index}
                rowCount={rows.length}
                rowHeight={item.size}
                isActive={item.index === tabbableIndex}
              />
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <tbody ref={attachContainer} aria-busy={isMeasuring} {...interactionProps}>
      {topPad > 0 && <SpacerRow height={topPad} colSpan={colSpan} />}
      {virtualItems.map((item) => (
        <TableRow
          key={item.key}
          row={rows[item.index]}
          columns={columns}
          precision={precision}
          index={item.index}
          rowCount={rows.length}
          rowHeight={item.size}
          isActive={item.index === tabbableIndex}
        />
      ))}
      {bottomPad > 0 && <SpacerRow height={bottomPad} colSpan={colSpan} />}
    </tbody>
  );
}

/**
 * Memoized boundary: parent prop identity (stable `rows` / `columns` arrays
 * from normalized state plus a value-object `precision`) must be preserved or
 * 1,000+ rows re-render per scroll frame and INP blows past 200 ms.
 */
export const VirtualizedTableBody = memo(
  VirtualizedTableBodyBase,
  (prev, next) =>
    prev.rows === next.rows &&
    prev.columns === next.columns &&
    prev.precision === next.precision &&
    prev.rowHeight === next.rowHeight &&
    prev.overscan === next.overscan &&
    prev.isMobile === next.isMobile &&
    prev.getScrollElement === next.getScrollElement &&
    prev.onRowFocus === next.onRowFocus,
);

export type { VirtualizedTableBodyProps };
