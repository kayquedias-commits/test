/**
 * Canonical cursor-pagination molecule (page-size selector + Back/Next + live
 * position status) shared by ReportHistoryPage, AuditLogPage, ReportViewerPage,
 * ApprovalQueuePage, GenerationLogsPage and UsersPage.
 *
 * Parent integration contracts — the molecule cannot enforce these itself:
 *  1. Fetching stays in the parent: set `loading={true}` synchronously inside
 *     `onCursor`, and clear it after success OR failure; never leave the
 *     control in a stale `loading={false}` state after a failed fetch without
 *     also updating position.
 *  2. After a filter/parameter reset, remount with a new `key` (or change
 *     `pageSize`) so the internal stack cannot navigate into the old query's
 *     cursor space.
 *  3. Pages rendering two paginators MUST pass distinct `label` strings;
 *     otherwise both `<nav>` landmarks announce as "Pagination".
 *  4. Fetch errors are the parent's to present; pass `error` only to surface a
 *     specific failure inside this control's status region.
 *
 * Security: cursors are opaque server-issued tokens — kept in refs and passed
 * to callbacks untouched, never parsed, logged or rendered into the DOM.
 * Page-size values come only from `PAGE_SIZE_OPTIONS`: no free-text entry, no
 * form, no fetch here.
 *
 * Styling follows the Button atom's convention (inline `CSSProperties` built
 * exclusively from `var()` tokens + BEM classes): there is no component-level
 * CSS layer here, and a 480px media query is unreachable via inline styles —
 * the narrow-viewport two-row layout falls out of `flexWrap` plus the
 * controls' intrinsic min-widths instead.
 */

import { useEffect, useId, useRef, useState } from 'react';
import type { ChangeEvent, CSSProperties, ReactElement } from 'react';
import '../../styles/tokens.css';

import { Button } from './Button';
import { PAGE_SIZE_OPTIONS } from '@/utils/pagination';
import type { PageSize } from '@/utils/pagination';

/** Props for the CursorPaginator molecule. Pure presentation: no fetch here. */
export interface CursorPaginatorProps {
  /** Server's `has_more`. `false` (or a missing `nextCursor`) ends the set. */
  hasMore: boolean;
  /** Opaque server token for the next page; passed through untouched. */
  nextCursor: string | null;
  /** Emits the cursor to fetch next, or the `null` primitive for the first page. */
  onCursor: (cursor: string | null) => void;
  /** Current page size — controlled; an external change resets the stack. */
  pageSize: PageSize;
  /** Emits the new page size (always one of 25/50/100). */
  onPageSize: (size: PageSize) => void;
  /** Known total from the API. Never inferred when absent — no fabricated totals. */
  total?: number;
  /** Parent's in-flight fetch flag; blocks every cursor mutation while true. */
  loading?: boolean;
  /** Accessible name for the `<nav>` landmark; defaults to "Pagination". */
  label?: string;
  /** Optional parent-supplied fetch-failure message for the status region. */
  error?: string;
}

const CONTAINER_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md)',
  boxSizing: 'border-box',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2)',
  padding: 'var(--space-3) var(--space-4)',
};

// The list owns the left group and grows, which is what parks the status text
// against the right edge on wide viewports and forces the wrap under ~480px.
const LIST_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flex: '1 1 auto',
  flexWrap: 'wrap',
  gap: 'var(--space-2)',
  listStyle: 'none',
  margin: 0,
  minWidth: 0,
  padding: 0,
};

const ITEM_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  margin: 0,
};

// min-height beats native select collapse (~28-32px on some Firefox/Edge
// configs) so the 44px touch floor holds; border/radius/colors mirror the
// Button atom so the controls read as siblings (Gestalt: similarity).
const SELECT_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised)',
  border: '1px solid var(--color-ink-muted)',
  borderRadius: 'var(--radius-md)',
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-medium)',
  lineHeight: 'var(--leading-tight)',
  minHeight: 'var(--touch-target)',
  padding: '0 var(--space-3)',
};

// flexShrink + minWidth:0 let it ellipsize instead of forcing horizontal
// overflow. tabular-nums stops the digits jittering width on each update.
const STATUS_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  fontVariantNumeric: 'tabular-nums',
  fontWeight: 'var(--font-normal)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  marginInlineStart: 'auto',
  // Reserved one-line box: the "No more results" swap must not shift layout.
  minHeight: 'calc(var(--text-sm) * var(--leading-normal))',
  minWidth: 0,
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  // Opacity-only transition per the animate-transform/opacity-only rule.
  transition: 'opacity var(--transition-base)',
  whiteSpace: 'nowrap',
};

// Statuses other than plain position text (error, size-change notice, empty,
// exhaustion) carry their meaning in words — color is supplementary only.
const ALERT_TEXT_COLOR: CSSProperties = { color: 'var(--color-danger)' };

const VISUALLY_HIDDEN: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

/**
 * Cursor-pagination control over opaque server cursors: a controlled page-size
 * select, a Back button backed by a local ref-held stack of visited cursors, a
 * Next button gated on `hasMore`/`nextCursor`, and an `aria-live="polite"`
 * position status that never fabricates a total. Every cursor emission goes
 * through `onCursor`; the parent stays the source of truth for the current
 * cursor and owns the fetch.
 */
export function CursorPaginator({
  error,
  hasMore,
  label,
  loading = false,
  nextCursor,
  onCursor,
  onPageSize,
  pageSize,
  total,
}: CursorPaginatorProps): ReactElement {
  const selectId = useId();
  const stackRef = useRef<Array<string | null>>([]);
  const currentCursorRef = useRef<string | null>(null);
  const pageSizeRef = useRef<PageSize>(pageSize);
  const statusRef = useRef<HTMLParagraphElement | null>(null);
  const hadFocusInControlRef = useRef(false);
  // Ref mutations do not re-render, so `depth` mirrors stack length purely to
  // drive the position text — never an imperative textContent write.
  const [depth, setDepth] = useState(0);
  const [pending, setPending] = useState<'next' | 'back' | null>(null);
  const [sizeChanged, setSizeChanged] = useState(false);

  // Defensive: has_more=true with no cursor is treated as exhausted rather
  // than leaving a Next button that cannot do anything.
  const exhausted = !hasMore || nextCursor === null;
  // `loading` wins the race when a parent sets it alongside has_more=false:
  // the end-of-set text waits until the in-flight page has landed.
  const showEndOfSet = exhausted && !loading;

  const handleNext = (): void => {
    if (loading || exhausted) return;
    // The stack holds the cursor that REPRODUCES the page being left, so Back
    // re-requests the page already seen (null == the first page).
    stackRef.current.push(currentCursorRef.current);
    currentCursorRef.current = nextCursor;
    setDepth(stackRef.current.length);
    setPending('next');
    setSizeChanged(false);
    hadFocusInControlRef.current = true;
    onCursor(nextCursor);
  };

  const handleBack = (): void => {
    if (loading || stackRef.current.length === 0) return;
    const previous = stackRef.current.pop();
    currentCursorRef.current = previous ?? null;
    setDepth(stackRef.current.length);
    setPending('back');
    setSizeChanged(false);
    hadFocusInControlRef.current = true;
    // The popped entry is null when the page being left was the first page.
    onCursor(previous ?? null);
  };

  const handlePageSizeChange = (event: ChangeEvent<HTMLSelectElement>): void => {
    const size = Number(event.target.value);
    // Only the three allow-listed integers reach the service layer; a native
    // select cannot submit anything else, and this control never offers more.
    if (!(PAGE_SIZE_OPTIONS as readonly number[]).includes(size)) return;
    stackRef.current = [];
    currentCursorRef.current = null;
    setDepth(0);
    setPending(null);
    setSizeChanged(true);
    onPageSize(size as PageSize);
    // Literal null primitive, not '' or 'null': limit changes invalidate every
    // outstanding cursor, so navigation restarts at the first page.
    onCursor(null);
  };

  // Clears the stack on ANY page-size change, internal or parent-driven,
  // without calling back into onPageSize — that asymmetry is what prevents an
  // onPageSize -> re-render -> effect -> reset feedback loop.
  useEffect(() => {
    if (pageSizeRef.current === pageSize) return;
    pageSizeRef.current = pageSize;
    stackRef.current = [];
    currentCursorRef.current = null;
    setDepth(0);
    setSizeChanged(true);
  }, [pageSize]);

  // `pending` only chooses WHICH button spins; spinner/disabled gating itself
  // comes from the `loading` prop, so a parent that never sets `loading` can
  // never wedge the control into a permanently-spinning state.
  useEffect(() => {
    if (!loading) setPending(null);
  }, [loading]);

  // A clicked button can unmount (Back on the last pop) or become disabled
  // (Next on the final page) and drop focus to <body>. Rescue it into the
  // status region so AT keeps announcing position changes instead of losing
  // the thread of navigation.
  useEffect(() => {
    if (!hadFocusInControlRef.current) return;
    const active = typeof document === 'undefined' ? null : document.activeElement;
    if (active === null || active === document.body) {
      statusRef.current?.focus({ preventScroll: true });
      hadFocusInControlRef.current = false;
    }
  }, [depth, exhausted, loading]);

  const pageLength = depth + 1;
  let statusText: string;
  let statusStyle: CSSProperties = STATUS_STYLE;
  if (error) {
    statusText = error;
    statusStyle = { ...STATUS_STYLE, ...ALERT_TEXT_COLOR };
  } else if (total === 0) {
    statusText = 'No results found';
  } else if (showEndOfSet) {
    statusText = 'No more results';
  } else if (sizeChanged) {
    statusText = 'Page size changed — returning to first page';
  } else if (typeof total === 'number') {
    // Upper bound, not a claimed row count: this control cannot know whether
    // the current page is short, and an off-by-one here would sit beside
    // balance-sheet figures.
    statusText = `Showing up to ${Math.min(pageLength * pageSize, total)} of ${total}`;
  } else {
    statusText = `Page ${pageLength}`;
  }

  return (
    <nav
      aria-busy={loading ? true : undefined}
      aria-label={label ?? 'Pagination'}
      className="ui-paginator"
      style={CONTAINER_STYLE}
    >
      {/* role="list" survives the list-style:none reset, which strips list
          semantics in Safari — the grouping must not depend on CSS. */}
      <ul className="ui-paginator__list" role="list" style={LIST_STYLE}>
        <li className="ui-paginator__item ui-paginator__item--size" style={ITEM_STYLE}>
          <label className="ui-paginator__label" htmlFor={selectId} style={VISUALLY_HIDDEN}>
            Rows per page
          </label>
          <select
            aria-disabled={loading ? true : undefined}
            className="ui-paginator__page-size"
            disabled={loading}
            id={selectId}
            style={SELECT_STYLE}
            value={String(pageSize)}
            onChange={handlePageSizeChange}
          >
            {PAGE_SIZE_OPTIONS.map((size) => (
              <option key={size} value={String(size)}>
                {size}
              </option>
            ))}
          </select>
        </li>
        {/* Removed from the DOM rather than hidden when there is nowhere to go
            back to: an empty or inert <li> is noise in a list announcement. */}
        {depth > 0 && (
          <li className="ui-paginator__item ui-paginator__item--back" style={ITEM_STYLE}>
            <Button
              aria-label="Previous page"
              disabled={loading}
              loading={loading && pending === 'back'}
              size="sm"
              variant="ghost"
              onClick={handleBack}
            >
              <span aria-hidden="true">←</span>
              Back
            </Button>
          </li>
        )}
        <li className="ui-paginator__item ui-paginator__item--next" style={ITEM_STYLE}>
          {/* Kept in the DOM and merely disabled when exhausted: seeing the
              dead-end Next button is itself the information (Nielsen #1). */}
          <Button
            aria-label={exhausted ? 'No more results' : 'Next page'}
            disabled={exhausted || loading}
            loading={loading && pending === 'next'}
            size="sm"
            variant="secondary"
            onClick={handleNext}
          >
            Next
            <span aria-hidden="true">→</span>
          </Button>
        </li>
      </ul>
      <p
        aria-live="polite"
        className="ui-paginator__status"
        ref={statusRef}
        role="status"
        style={statusStyle}
        tabIndex={-1}
      >
        {statusText}
      </p>
    </nav>
  );
}
