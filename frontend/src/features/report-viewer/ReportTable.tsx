/**
 * Accessible financial data table — presentational surface for one report section.
 *
 * Renders a single `DataSection` of a report artifact: a `<caption>`ed,
 * scope-annotated table with sticky headers, button-in-`th` sort controls
 * (the parent owns the none → ascending → descending cycle via `onSort`),
 * a 25/50/100 page-size control whose change bubbles to the page for a
 * first-cursor re-fetch, and a body that delegates to `VirtualizedTableBody`
 * above the `VITE_ROW_VIRTUALIZATION_THRESHOLD` (100 visible rows — mandatory
 * above it) with a plain fast-path `<tbody>` below.
 *
 * Determinism: this file performs no summation, rounding, parsing, or
 * reformatting of figures — numeric cells are owned by `NumericCell`.
 * `sort.direction === 'none'` preserves the engine's row order exactly (no
 * implicit client-side sort); an active sort reorders only the loaded page
 * (stable string collation on the canonical cell value, account-code
 * tie-breaker) and the footnote discloses that scope.
 *
 * SECURITY CONTRACT: every server-sourced string (section title, column
 * labels, account labels, empty message) reaches the DOM as a JSX text node
 * or a React-bound attribute value — no `innerHTML` /
 * `dangerouslySetInnerHTML` on any path. Keyboard navigation traverses DOM
 * positions only, so no server string ever reaches a selector; the missing
 * sentinel is a hard-coded literal. No request leaves this component: sort and
 * page-size changes bubble to the API-owning parent, which carries the
 * auth/CSRF surface. Financial values never reach a title, URL, or `data-*`
 * attribute; the opaque row id is the only identifier rendered.
 *
 * Visual states (zebra striping, hover and focus-visible rings, sticky
 * first-column edge shadow, skeleton pulse, sort-column tint, reduced-motion
 * overrides) live in the `report-table*` stylesheet classes; only the layout
 * invariants that must hold standalone — sticky offsets, z-index literals,
 * 44 px touch floors, right-aligned tabular numerals — are inlined here.
 */

import { memo, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, CSSProperties, KeyboardEvent as ReactKeyboardEvent } from 'react';

import { NumericCell } from './NumericCell';
import { VirtualizedTableBody } from './VirtualizedTableBody';
import ColumnVisibilityMenu from './ColumnVisibilityMenu';
import type { CellKind, DataSection, PrecisionMode, ReportColumn, ReportRow, TypedCell } from '../../types/report';

/** Sort direction — the exact `aria-sort` vocabulary, so state maps 1:1 to the DOM. */
export type SortDirection = 'ascending' | 'descending' | 'none';

export interface SortState {
  columnKey: string;
  direction: SortDirection;
}

export interface ReportTableProps {
  /** One tabular block of the artifact; rows arrive in the engine's deterministic order. */
  section: DataSection;
  /** Visibility-resolved column descriptors (presentation_hints ∪ ColumnVisibilityMenu overrides), in render order. */
  columns: ReportColumn[];
  /** Current sort; `direction === 'none'` must never trigger a client-side reorder. */
  sort: SortState;
  /** Notifies the parent to cycle none → ascending → descending for the column. */
  onSort: (columnKey: string) => void;
  /** Cursor-page fetch in flight: skeletons, `aria-busy`, disabled controls. */
  loading?: boolean;
  /** Report-wide precision value object forwarded verbatim to every numeric cell. */
  precision: PrecisionMode;
  /** Label for the account-label column; defaults to "Account". */
  firstColumnHeader?: string;
  /** Pre-formatted period label (e.g. `FY2024 Q3 (Jul 1 – Sep 30, 2024)`); rendered as-is, never re-parsed. */
  periodLabel?: string;
  /** Opaque report id required by `ColumnVisibilityMenu`; the menu is omitted without it. */
  reportId?: string;
  /** Hides column refinement interaction for a locked or non-refinable view. */
  isReadOnly?: boolean;
  emptyMessage?: string;
  /** Current server-cursor page size; the component never slices rows locally. */
  pageSize?: 25 | 50 | 100;
  /** Bubbles the selection so the page re-fetches the first cursor page. */
  onPageSizeChange?: (size: 25 | 50 | 100) => void;
}

/** Fitts's-law floor and the settled row rhythm; skeletons reserve the same height (CLS 0). */
const ROW_HEIGHT = 44;

const DEFAULT_VIRTUALIZATION_THRESHOLD = 100;

const PAGE_SIZE_OPTIONS: readonly (25 | 50 | 100)[] = [25, 50, 100];
const DEFAULT_PAGE_SIZE: 25 | 50 | 100 = 25;

const SKELETON_ROW_COUNT = 3;

/** First-column inset (`--space-3`) plus one indent step (`--space-4`) per hierarchy level. */
const FIRST_COL_INSET_PX = 12;
const INDENT_STEP_PX = 16;
const MAX_LEVEL = 20;

/** Hard-coded sentinel — an API-sourced string must never reach this slot. */
const MISSING_SENTINEL = '—';
const NO_DATA_ARIA_LABEL = 'No data available';

/** Stable fallback so a missing cell does not break `NumericCell`'s memo identity. */
const MISSING_CELL: TypedCell = { kind: 'currency', value: null, missing_reason: 'no_data' };

const NUMERIC_KINDS: ReadonlySet<CellKind> = new Set(['currency', 'rate', 'integer']);

const DEFAULT_EMPTY_MESSAGE =
  'No records match the selected filters — the report artifact contains zero-value rows';

const DEFAULT_FIRST_COLUMN_HEADER = 'Account';

/** Ascending is the icon's upright state; descending rotates 180° via transform only. */
const SORT_ICON_ROTATION: Record<SortDirection, number> = {
  none: 0,
  ascending: 0,
  descending: 180,
};

/** Z-index ladder: body 0 < sticky column 2 < sticky header 3 < corner intersection 4. */
const Z_STICKY_COLUMN = 2;
const Z_STICKY_HEADER = 3;
const Z_STICKY_INTERSECTION = 4;

const HEADER_PADDING = 'var(--space-2, 8px) var(--space-3, 12px)';

/**
 * Reads the build-time virtualization threshold; a missing, non-numeric, or
 * sub-1 value falls back to the 100-row mandate rather than disabling it.
 */
function resolveVirtualizationThreshold(): number {
  const env = (import.meta as unknown as { env?: Record<string, unknown> }).env;
  const raw = env?.VITE_ROW_VIRTUALIZATION_THRESHOLD;
  const parsed = typeof raw === 'number' ? raw : typeof raw === 'string' ? Number.parseInt(raw, 10) : NaN;
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : DEFAULT_VIRTUALIZATION_THRESHOLD;
}

const VIRTUALIZATION_THRESHOLD = resolveVirtualizationThreshold();

function safeMatches(query: string): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia(query).matches;
  } catch {
    return false;
  }
}

/** Single < 768px switch forwarded to the virtualized body's card-row mode. */
function useIsMobile(): boolean {
  const [matches, setMatches] = useState<boolean>(() => safeMatches('(max-width: 767px)'));

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    let list: MediaQueryList;
    try {
      list = window.matchMedia('(max-width: 767px)');
    } catch {
      return;
    }
    const onChange = (event: MediaQueryListEvent) => setMatches(event.matches);
    setMatches(list.matches);
    if (typeof list.addEventListener === 'function') {
      list.addEventListener('change', onChange);
      return () => list.removeEventListener('change', onChange);
    }
    // Safari < 14 only exposes the deprecated listener pair.
    list.addListener(onChange);
    return () => list.removeListener(onChange);
  }, []);

  return matches;
}

/**
 * Canonical collation key: the exact decimal string the engine produced, or
 * empty for a missing cell. Never parsed — collation is pure string order.
 */
function canonicalSortValue(row: ReportRow, columnKey: string): string {
  const cell = row.cells?.[columnKey];
  if (!cell || cell.value === null || cell.value === undefined) return '';
  return typeof cell.value === 'string' ? cell.value : String(cell.value);
}

/** Deterministic tie-breaker so two identical figures keep a stable order. */
function rowSortIdentity(row: ReportRow): string {
  const code = typeof row.account_code === 'string' && row.account_code !== '' ? row.account_code : row.id;
  return typeof code === 'string' ? code : '';
}

/** Width hints are server-supplied; clamp into a safe px range before any inline style. */
function clampedWidthHint(hint: number | undefined): number | undefined {
  if (typeof hint !== 'number' || !Number.isFinite(hint)) return undefined;
  return Math.min(400, Math.max(40, Math.round(hint)));
}

interface PlainRowProps {
  row: ReportRow;
  columns: ReportColumn[];
  precision: PrecisionMode;
  rowIndex: number;
  isActive: boolean;
}

/** Non-numeric column cell: value passed through as text, never reformatted. */
const PlainTextCell = memo(function PlainTextCell({ cell }: { cell: TypedCell }) {
  const missing = cell.value === null || cell.value === undefined;
  return (
    <td
      aria-label={missing ? NO_DATA_ARIA_LABEL : undefined}
      className={missing ? 'report-table__td report-table__td--missing' : 'report-table__td'}
      style={{ textAlign: 'start', whiteSpace: 'nowrap', contain: 'layout' }}
    >
      {missing ? MISSING_SENTINEL : String(cell.value)}
    </td>
  );
});

/** Fast-path row: semantic `<tr>` led by the scope=row account-label cell. */
const PlainRow = memo(function PlainRow({ row, columns, precision, rowIndex, isActive }: PlainRowProps) {
  const accessibleName = [row.account_code, row.label].filter(Boolean).join(' — ');
  const indent = FIRST_COL_INSET_PX + Math.min(Math.max(row.level ?? 0, 0), MAX_LEVEL) * INDENT_STEP_PX;
  const isSubtotal = row.is_subtotal === true;

  const rowClasses = [
    'report-table__tr',
    rowIndex % 2 === 1 && 'report-table__tr--odd',
    isSubtotal && 'report-table__tr--subtotal',
    isActive && 'report-table__tr--active',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <tr className={rowClasses} role="row" style={{ height: ROW_HEIGHT }}>
      <th
        aria-label={accessibleName}
        className="report-table__th-row"
        scope="row"
        style={{
          textAlign: 'start',
          fontWeight: isSubtotal ? 700 : 500,
          whiteSpace: 'nowrap',
          paddingInlineStart: indent,
          paddingInlineEnd: 16,
          position: 'sticky',
          left: 0,
          zIndex: Z_STICKY_COLUMN,
          background: 'inherit',
        }}
      >
        {row.account_code && <span className="report-table__th-row-code">{row.account_code}</span>}
        {row.account_code && row.label ? ' — ' : ''}
        {row.label && <span className="report-table__th-row-label">{row.label}</span>}
      </th>
      {columns.map((column) => {
        const cell = row.cells?.[column.id] ?? MISSING_CELL;
        // Unknown kinds fall through to text-node rendering — never HTML interpretation.
        return NUMERIC_KINDS.has(column.kind) ? (
          <NumericCell key={column.id} isTotal={isSubtotal} precision={precision} value={cell} />
        ) : (
          <PlainTextCell key={column.id} cell={cell} />
        );
      })}
    </tr>
  );
});

const CONTAINER_STYLE: CSSProperties = {
  background: 'var(--color-surface, #FFFFFF)',
  border: '1px solid var(--color-border, #E5E7EB)',
  borderRadius: 'var(--radius-md, 8px)',
  boxShadow: 'var(--shadow-md)',
  boxSizing: 'border-box',
  maxHeight: 'var(--report-table-max-height, 70vh)',
  overflow: 'auto',
  position: 'relative',
};

/** Scrolls with the region: a sticky toolbar would collide with the sticky `top: 0` header. */
const TOOLBAR_STYLE: CSSProperties = {
  alignItems: 'center',
  borderBottom: '1px solid var(--color-border-subtle, #E5E7EB)',
  background: 'var(--color-surface, #FFFFFF)',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
  justifyContent: 'space-between',
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
  position: 'relative',
  zIndex: 5,
};

const CAPTION_STYLE: CSSProperties = {
  captionSide: 'top',
  color: 'var(--color-ink, #111827)',
  fontSize: 'var(--text-lg, 18px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
  textAlign: 'start',
};

const TH_BASE_STYLE: CSSProperties = {
  background: 'var(--report-table-header-bg, var(--color-surface-secondary, #F3F4F6))',
  borderBottom: '2px solid var(--color-border-strong, #D1D5DB)',
  color: 'var(--color-ink-muted, #374151)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-semibold, 600)',
  letterSpacing: '0.02em',
  lineHeight: 'var(--leading-normal, 1.5)',
  padding: 0,
  position: 'sticky',
  textTransform: 'uppercase',
  top: 0,
  whiteSpace: 'nowrap',
  zIndex: Z_STICKY_HEADER,
};

const TH_LABEL_STYLE: CSSProperties = {
  display: 'inline-block',
  padding: HEADER_PADDING,
};

const SORT_BUTTON_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'none',
  border: 'none',
  color: 'inherit',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'inherit',
  fontSize: 'inherit',
  fontWeight: 'inherit',
  gap: 'var(--space-1, 4px)',
  letterSpacing: 'inherit',
  lineHeight: 'inherit',
  minHeight: '44px',
  minWidth: '44px',
  padding: HEADER_PADDING,
  textTransform: 'inherit',
  transition: 'background-color 150ms ease-out, color 150ms ease-out',
  width: '100%',
};

const SORT_ICON_STYLE: CSSProperties = {
  color: 'var(--color-primary, #2563EB)',
  flexShrink: 0,
  transition: 'transform 200ms ease-out, opacity 150ms ease-out',
};

const EMPTY_CELL_STYLE: CSSProperties = {
  color: 'var(--color-ink, #111827)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  padding: 'var(--space-12, 48px) var(--space-4, 16px)',
  textAlign: 'center',
};

const SKELETON_BLOCK_STYLE: CSSProperties = {
  background: 'var(--color-surface-secondary, #F3F4F6)',
  borderRadius: 'var(--radius-sm, 4px)',
  display: 'block',
  height: 'calc(100% - var(--space-2, 8px))',
};

export function ReportTable({
  section,
  columns,
  sort,
  onSort,
  loading = false,
  precision,
  firstColumnHeader,
  periodLabel,
  reportId,
  isReadOnly,
  emptyMessage,
  pageSize,
  onPageSizeChange,
}: ReportTableProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const captionId = useId();
  const pageSizeSelectId = useId();
  const isMobile = useIsMobile();

  // Stable identity: VirtualizedTableBody's memo short-circuits on it.
  const getScrollElement = useCallback(() => containerRef.current, []);

  // Engine order is the default state; an unknown, stale, or non-sortable key
  // no-ops rather than reordering on a column that does not exist.
  const sortedRows = useMemo(() => {
    if (sort.direction === 'none') return section.rows;
    const active = columns.find((column) => column.id === sort.columnKey);
    if (!active || !active.sortable) return section.rows;
    const collator = new Intl.Collator();
    const sign = sort.direction === 'ascending' ? 1 : -1;
    return [...section.rows].sort((a, b) => {
      const primary = collator.compare(
        canonicalSortValue(a, sort.columnKey),
        canonicalSortValue(b, sort.columnKey),
      );
      if (primary !== 0) return primary * sign;
      return collator.compare(rowSortIdentity(a), rowSortIdentity(b));
    });
  }, [section.rows, columns, sort]);

  const bodyMode: 'loading' | 'empty' | 'virtualized' | 'plain' = loading
    ? 'loading'
    : sortedRows.length === 0
      ? 'empty'
      : sortedRows.length > VIRTUALIZATION_THRESHOLD
        ? 'virtualized'
        : 'plain';

  // Roving tabindex seed for the fast path. Written imperatively because
  // NumericCell forwards no DOM props; traversal is by element position, so no
  // server string is ever interpolated into a selector. Re-seeded whenever the
  // rendered row set changes, leaving exactly one tab stop in the region.
  useEffect(() => {
    if (bodyMode !== 'plain') return;
    const container = containerRef.current;
    if (!container) return;
    const cells = container.querySelectorAll<HTMLElement>('tbody > tr > td, tbody > tr > th');
    cells.forEach((element) => element.setAttribute('tabindex', '-1'));
    cells[0]?.setAttribute('tabindex', '0');
  }, [bodyMode, sortedRows, columns]);

  // Arrow-key cell movement (WAI-ARIA grid roving pattern) for the fast path
  // only — VirtualizedTableBody owns navigation inside its own window.
  const handleGridKeyDown = useCallback((event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.altKey || event.metaKey) return;
    const isHomeOrEnd = event.key === 'Home' || event.key === 'End';
    if (event.ctrlKey && !isHomeOrEnd) return;

    if (!(event.target instanceof Element)) return;
    const cell = event.target.closest('td, th');
    if (!(cell instanceof HTMLElement)) return;
    const row = cell.parentElement;
    const body = row?.parentElement;
    if (!row || !body || body.tagName !== 'TBODY') return;

    const rowIndex = Array.prototype.indexOf.call(body.children, row);
    const colIndex = Array.prototype.indexOf.call(row.children, cell);
    if (rowIndex < 0 || colIndex < 0) return;

    const lastCol = row.children.length - 1;
    let nextRow = rowIndex;
    let nextCol = colIndex;
    switch (event.key) {
      case 'ArrowRight':
        nextCol = Math.min(colIndex + 1, lastCol);
        break;
      case 'ArrowLeft':
        // Never wraps out of the row-header anchor into the previous row.
        nextCol = Math.max(colIndex - 1, 0);
        break;
      case 'ArrowDown':
        nextRow = Math.min(rowIndex + 1, body.children.length - 1);
        break;
      case 'ArrowUp':
        nextRow = Math.max(rowIndex - 1, 0);
        break;
      case 'Home':
        nextCol = 0;
        if (event.ctrlKey) nextRow = 0;
        break;
      case 'End':
        nextCol = lastCol;
        if (event.ctrlKey) nextRow = body.children.length - 1;
        break;
      default:
        return;
    }

    event.preventDefault();
    const targetCell = body.children.item(nextRow)?.children.item(nextCol);
    if (targetCell instanceof HTMLElement) {
      cell.setAttribute('tabindex', '-1');
      targetCell.setAttribute('tabindex', '0');
      targetCell.focus();
    }
  }, []);

  const handlePageSizeChange = useCallback(
    (event: ChangeEvent<HTMLSelectElement>) => {
      const size = Number(event.target.value);
      // Closed numeric set: an unexpected value never bubbles to the parent.
      if (size === 25 || size === 50 || size === 100) onPageSizeChange?.(size);
    },
    [onPageSizeChange],
  );

  const colSpan = columns.length + 1;

  return (
    <div
      aria-busy={loading || undefined}
      aria-labelledby={captionId}
      className="report-table"
      onKeyDown={bodyMode === 'plain' ? handleGridKeyDown : undefined}
      ref={containerRef}
      role="region"
      style={CONTAINER_STYLE}
      tabIndex={0}
    >
      <div className="report-table__toolbar" style={TOOLBAR_STYLE}>
        {reportId ? (
          <ColumnVisibilityMenu isReadOnly={isReadOnly} reportId={reportId} sectionId={section.id} />
        ) : null}
        {onPageSizeChange ? (
          <div
            className="report-table__pagination"
            style={{ alignItems: 'center', display: 'flex', gap: 'var(--space-2, 8px)' }}
          >
            <label
              className="report-table__page-size-label"
              htmlFor={pageSizeSelectId}
              style={{
                color: 'var(--color-ink-muted, #374151)',
                fontSize: 'var(--text-sm, 14px)',
                fontWeight: 'var(--font-medium, 500)',
              }}
            >
              Rows per page
            </label>
            <select
              aria-busy={loading || undefined}
              className="report-table__page-size-select"
              disabled={loading}
              id={pageSizeSelectId}
              onChange={handlePageSizeChange}
              style={{
                background: 'var(--color-surface, #FFFFFF)',
                border: '1px solid var(--color-border, #D1D5DB)',
                borderRadius: 'var(--radius-sm, 4px)',
                color: 'var(--color-ink, #111827)',
                fontFamily: 'inherit',
                fontSize: 'var(--text-sm, 14px)',
                minHeight: '44px',
                minWidth: '44px',
                padding: '0 var(--space-3, 12px)',
              }}
              value={pageSize ?? DEFAULT_PAGE_SIZE}
            >
              {PAGE_SIZE_OPTIONS.map((size) => (
                <option key={size} value={size}>
                  {size}
                </option>
              ))}
            </select>
          </div>
        ) : null}
      </div>

      <table
        className="report-table__table"
        style={{ borderCollapse: 'separate', borderSpacing: 0, width: 'max-content' }}
      >
        <caption className="report-table__caption" id={captionId} style={CAPTION_STYLE}>
          <span className="report-table__caption-title">{section.title}</span>
          {periodLabel ? (
            <>
              {' — '}
              <span
                className="report-table__caption-period"
                style={{
                  color: 'var(--color-ink-muted, #374151)',
                  fontSize: 'var(--text-sm, 14px)',
                  fontWeight: 'var(--font-normal, 400)',
                }}
              >
                {periodLabel}
              </span>
            </>
          ) : null}
        </caption>

        <thead className="report-table__thead">
          <tr>
            <th
              className="report-table__th report-table__th--sticky-column"
              scope="col"
              style={{ ...TH_BASE_STYLE, left: 0, textAlign: 'start', zIndex: Z_STICKY_INTERSECTION }}
            >
              <span style={TH_LABEL_STYLE}>{firstColumnHeader ?? DEFAULT_FIRST_COLUMN_HEADER}</span>
            </th>
            {columns.map((column) => {
              const numeric = NUMERIC_KINDS.has(column.kind);
              const hint = clampedWidthHint(column.width_hint);
              const active = column.sortable && sort.columnKey === column.id;
              const direction: SortDirection = active ? sort.direction : 'none';

              const thStyle: CSSProperties = {
                ...TH_BASE_STYLE,
                textAlign: numeric ? 'end' : 'start',
                ...(hint !== undefined ? { minWidth: hint, maxWidth: hint } : null),
                ...(active ? { background: 'var(--report-table-sort-active-bg, #EFF6FF)' } : null),
              };

              if (!column.sortable) {
                // No dead sort control: a non-sortable column is plain header text.
                return (
                  <th className="report-table__th" key={column.id} scope="col" style={thStyle}>
                    <span style={TH_LABEL_STYLE}>{column.label}</span>
                  </th>
                );
              }

              return (
                <th
                  aria-sort={direction}
                  className="report-table__th report-table__th--sortable"
                  data-sort-active={active || undefined}
                  key={column.id}
                  scope="col"
                  style={thStyle}
                >
                  <button
                    aria-label={`Sort by ${column.label}`}
                    className="report-table__th-sort"
                    disabled={loading}
                    onClick={() => onSort(column.id)}
                    style={{ ...SORT_BUTTON_STYLE, justifyContent: numeric ? 'flex-end' : 'flex-start' }}
                    type="button"
                  >
                    <span className="report-table__th-sort-label">{column.label}</span>
                    <svg
                      aria-hidden="true"
                      fill="currentColor"
                      focusable="false"
                      height="16"
                      viewBox="0 0 16 16"
                      width="16"
                      style={{ ...SORT_ICON_STYLE, opacity: active ? 1 : 0.5, transform: `rotate(${SORT_ICON_ROTATION[direction]}deg)` }}
                    >
                      <path d="M8 4 12.5 11h-9L8 4z" />
                    </svg>
                  </button>
                </th>
              );
            })}
          </tr>
        </thead>

        {bodyMode === 'loading' ? (
          <tbody className="report-table__tbody report-table__tbody--loading" data-testid="report-table-body-loading">
            {Array.from({ length: SKELETON_ROW_COUNT }, (_, index) => (
              <tr aria-hidden="true" key={index} style={{ height: ROW_HEIGHT }}>
                <td colSpan={colSpan} style={{ padding: HEADER_PADDING }}>
                  <span className="report-table__skeleton-block" style={SKELETON_BLOCK_STYLE} />
                </td>
              </tr>
            ))}
          </tbody>
        ) : null}

        {bodyMode === 'empty' ? (
          <tbody className="report-table__tbody" data-testid="report-table-body-empty">
            <tr>
              <td aria-live="polite" className="report-table__empty" colSpan={colSpan} style={EMPTY_CELL_STYLE}>
                {emptyMessage ?? DEFAULT_EMPTY_MESSAGE}
              </td>
            </tr>
          </tbody>
        ) : null}

        {bodyMode === 'virtualized' ? (
          <VirtualizedTableBody
            columns={columns}
            getScrollElement={getScrollElement}
            isMobile={isMobile}
            precision={precision}
            rowHeight={ROW_HEIGHT}
            rows={sortedRows}
          />
        ) : null}

        {bodyMode === 'plain' ? (
          <tbody className="report-table__tbody" data-testid="report-table-body-plain">
            {sortedRows.map((row, index) => (
              <PlainRow
                columns={columns}
                isActive={index === 0}
                key={row.id}
                precision={precision}
                row={row}
                rowIndex={index}
              />
            ))}
          </tbody>
        ) : null}
      </table>

      {bodyMode === 'loading' ? (
        <p
          aria-live="polite"
          className="report-table__loading-status"
          role="status"
          style={{
            color: 'var(--color-ink-muted, #374151)',
            fontSize: 'var(--text-sm, 14px)',
            padding: 'var(--space-2, 8px) var(--space-4, 16px)',
          }}
        >
          Loading report data…
        </p>
      ) : null}

      {!loading && sort.direction !== 'none' ? (
        <p
          className="report-table__footnote"
          style={{
            borderTop: '1px solid var(--color-border-subtle, #E5E7EB)',
            color: 'var(--color-ink-muted, #5B6370)',
            fontSize: 'var(--text-xs, 12px)',
            lineHeight: 'var(--leading-relaxed, 1.75)',
            padding: 'var(--space-2, 8px) var(--space-4, 16px)',
          }}
        >
          Sorting applies to the loaded page
        </p>
      ) : null}
    </div>
  );
}

export default ReportTable;
