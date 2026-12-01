/**
 * Column-refinement disclosure for the report canvas (workflow §4.1 step 4).
 *
 * Invariants:
 *  - View preference only. A toggle never mutates the artifact and never leaves
 *    the client: this component performs no request of any kind, and the slice
 *    owns persistence (sessionStorage `colvis:{reportId}`, booleans only, keyed
 *    by the opaque id) so the refinement survives navigation and remount.
 *  - Column families are derived from `ReportColumn.kind` — the only grouping
 *    dimension the wire schema carries — in a fixed order, preserving server
 *    column order within a family. No client re-sorting.
 *  - `ReportColumn.label` is untrusted template text and reaches the DOM only
 *    as a JSX text child (CWE-79); live-region announcements go through
 *    `a11y.announce`, which writes `textContent`. No `dangerouslySetInnerHTML`,
 *    no `innerHTML`, no `insertAdjacentHTML`.
 *  - Focus containment, initial focus and focus return are delegated to
 *    `utils/a11y`; the arrow-key walk uses a static selector and is never built
 *    from a label or column id (CWE-74). Show/hide is store dispatch -> selector
 *    -> render in `ReportTable`; no node is ever removed from the DOM here.
 *  - DOM ids derive from opaque identifiers and list position only, never from
 *    a column label or account name.
 *  - Read-only is the parent's call (`isReadOnly`) — this control hides columns
 *    in the view, it does not edit an artifact, so lifecycle locking stays with
 *    the route/panel that already owns the artifact state.
 *  - At least one column of the section always stays visible: the last checked
 *    box is disabled and explains itself in text, never by colour alone.
 */

import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent as ReactKeyboardEvent, ReactElement } from 'react';

import { selectColumnVisibility, selectReportSummary, useReportStore } from '@/app/store';
import type { CellKind, ReportColumn } from '@/types/report';
import { announce, captureActiveElement, returnFocus, trapFocus } from '@/utils/a11y';

export interface ColumnVisibilityMenuProps {
  /** Opaque report identifier (UUIDv4/ULID); scopes the visibility map. */
  reportId: string;
  /** Opaque section identifier; scopes the column list this control edits. */
  sectionId: string;
  /** Hides all interaction for a locked or non-refinable view. */
  isReadOnly?: boolean;
}

interface ColumnGroup {
  key: string;
  label: string;
  columns: ReportColumn[];
}

interface ColumnOptionProps {
  column: ReportColumn;
  checkboxId: string;
  checked: boolean;
  overridden: boolean;
  lockAsLastVisible: boolean;
  hintId: string;
  initialFocus: boolean;
  onToggle: (column: ReportColumn, next: boolean) => void;
}

// Mirrors the API module's opaque-id guard: an id that cannot be trusted must
// not reach a DOM id, an aria relation, or a store key from this surface.
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

// Family buckets follow the wire enum; order is presentational, never the data
// order (report column order is the DOM and screen-reader order).
const GROUP_ORDER: readonly CellKind[] = ['currency', 'rate', 'integer', 'text', 'boolean'];

const GROUP_LABELS: Record<CellKind, string> = {
  currency: 'Amounts',
  rate: 'Rates & ratios',
  integer: 'Counts',
  text: 'Narrative',
  boolean: 'Flags',
};

// Survives a widened backend enum: an unknown kind is grouped, never dropped.
const FALLBACK_GROUP_LABEL = 'Other columns';

const PANEL_MAX_HEIGHT_PX = 320;
const FILTER_THRESHOLD = 50;
const FILTER_DEBOUNCE_MS = 150;
const ENTER_MS = 200;
const EXIT_MS = 150;

const MOBILE_QUERY = '(max-width: 767px)';
const REDUCED_MOTION_QUERY = '(prefers-reduced-motion: reduce)';

const LEGEND_TEXT = 'Visible columns';
const LAST_COLUMN_HINT = 'At least one column must stay visible. Show another column first.';
const DEFAULTS_HINT = 'Restores the column set this report was generated with.';
const LOADING_HINT = 'Loading columns…';
const UNAVAILABLE_HINT = 'Column list unavailable for this section. Reload the report to try again.';
const READ_ONLY_HINT = 'This report view cannot be modified right now.';
const FILTER_LABEL = 'Filter columns';
const FILTER_HINT = 'Narrow the list by column name';
const EMPTY_FILTER_COPY = 'No columns match your filter.';
const CLEAR_FILTER_LABEL = 'Clear filter';
const RESET_LABEL = 'Reset to defaults';
const RESET_ANNOUNCEMENT = 'Column view reset to defaults.';
const MODIFIED_LABEL = '(customised from defaults)';

const EMPTY_DEFAULT_COLUMNS: readonly string[] = Object.freeze([]);

const VISUALLY_HIDDEN: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

function safeMatches(query: string): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia(query).matches;
  } catch {
    return false;
  }
}

function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState<boolean>(() => safeMatches(query));

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    let list: MediaQueryList;
    try {
      list = window.matchMedia(query);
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
  }, [query]);

  return matches;
}

function triggerIdOf(sectionId: string): string {
  return `colvis-trigger-${sectionId}`;
}

function panelIdOf(sectionId: string): string {
  return `colvis-menu-${sectionId}`;
}

function checkboxIdOf(sectionId: string, columnId: string): string {
  return `colvis-${sectionId}-${columnId}`;
}

function groupHeadingIdOf(sectionId: string, index: number): string {
  return `colvis-group-${sectionId}-${index}`;
}

function filterIdOf(sectionId: string): string {
  return `colvis-filter-${sectionId}`;
}

const LAST_COLUMN_HINT_SUFFIX = '-last-column-hint';
const STATE_HINT_SUFFIX = '-state-hint';
const RESET_HINT_SUFFIX = '-reset-hint';
const FILTER_HINT_SUFFIX = '-hint';

function groupLabelOf(kind: CellKind): string {
  return GROUP_LABELS[kind] ?? FALLBACK_GROUP_LABEL;
}

const WRAPPER_STYLE: CSSProperties = {
  display: 'inline-block',
  position: 'relative',
};

const TRIGGER_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface, #FFFFFF)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-md, 8px)',
  boxSizing: 'border-box',
  color: 'var(--color-ink, #1F2937)',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'inherit',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  gap: 'var(--space-2, 8px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  minHeight: '44px',
  minWidth: '44px',
  padding: '0 var(--space-3, 12px)',
  transition:
    'border-color var(--transition-fast, 150ms ease-out), background var(--transition-fast, 150ms ease-out)',
};

const TRIGGER_OPEN_STYLE: CSSProperties = {
  ...TRIGGER_STYLE,
  background: 'var(--color-primary-50, #EFF6FF)',
  borderColor: 'var(--color-primary, #2563EB)',
  color: 'var(--color-primary-700, #1D4ED8)',
};

const TRIGGER_DISABLED_STYLE: CSSProperties = {
  ...TRIGGER_STYLE,
  color: 'var(--color-text-disabled, #9CA3AF)',
  cursor: 'default',
};

const BACKDROP_STYLE: CSSProperties = {
  background: 'rgba(17, 24, 39, 0.32)',
  inset: 0,
  position: 'fixed',
  zIndex: 'var(--z-sheet-backdrop, 55)',
};

const PANEL_STYLE: CSSProperties = {
  background: 'var(--color-surface, #FFFFFF)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-lg, 12px)',
  boxShadow: 'var(--shadow-md)',
  boxSizing: 'border-box',
  left: 0,
  maxHeight: `${PANEL_MAX_HEIGHT_PX}px`,
  maxWidth: '320px',
  minWidth: '240px',
  overflowY: 'auto',
  padding: 'var(--space-3, 12px)',
  position: 'absolute',
  top: 'calc(100% + 4px)',
  zIndex: 'var(--z-dropdown, 50)',
};

// Mobile: a bottom sheet rather than a floating popover, so the panel can
// never be clipped off-screen at high zoom or on a narrow viewport.
const PANEL_SHEET_STYLE: CSSProperties = {
  ...PANEL_STYLE,
  borderLeft: 'none',
  borderRight: 'none',
  borderRadius: 'var(--radius-xl, 16px) var(--radius-xl, 16px) 0 0',
  bottom: 0,
  left: 0,
  maxHeight: '60vh',
  maxWidth: '100%',
  position: 'fixed',
  right: 0,
  top: 'auto',
  zIndex: 'var(--z-sheet, 60)',
};

const FIELDSET_STYLE: CSSProperties = {
  border: 0,
  margin: 0,
  minHeight: 0,
  padding: 0,
};

const LEGEND_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-xs, 12px)',
  letterSpacing: '0.05em',
  lineHeight: 'var(--leading-normal, 1.5)',
  padding: 0,
  textTransform: 'uppercase',
};

const GROUP_STYLE: CSSProperties = {
  display: 'block',
};

const GROUP_SEPARATED_STYLE: CSSProperties = {
  ...GROUP_STYLE,
  borderTop: '1px solid var(--color-border-subtle, #E5E7EB)',
  marginTop: 'var(--space-3, 12px)',
  paddingTop: 'var(--space-3, 12px)',
};

const GROUP_LABEL_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  display: 'block',
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-semibold, 600)',
  letterSpacing: '0.05em',
  marginBottom: 'var(--space-1, 4px)',
  padding: 'var(--space-2, 8px) var(--space-2, 8px) 0',
  textTransform: 'uppercase',
};

const ITEM_STYLE: CSSProperties = {
  alignItems: 'center',
  borderRadius: 'var(--radius-sm, 4px)',
  cursor: 'pointer',
  display: 'flex',
  gap: 'var(--space-3, 12px)',
  minHeight: '44px',
  padding: 'var(--space-2, 8px)',
};

const ITEM_LOCKED_STYLE: CSSProperties = {
  ...ITEM_STYLE,
  cursor: 'default',
};

const CHECKBOX_STYLE: CSSProperties = {
  accentColor: 'var(--color-primary, #2563EB)',
  flexShrink: 0,
  height: '18px',
  margin: 0,
  width: '18px',
};

const ITEM_LABEL_STYLE: CSSProperties = {
  color: 'var(--color-ink, #1F2937)',
  flex: 1,
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  minWidth: 0,
  overflowWrap: 'anywhere',
  userSelect: 'none',
};

// Muted text supplements the checkbox glyph; it never replaces it (WCAG 1.4.1).
const ITEM_LABEL_OFF_STYLE: CSSProperties = {
  ...ITEM_LABEL_STYLE,
  color: 'var(--color-ink-muted, #6B7280)',
};

const DOT_STYLE: CSSProperties = {
  background: 'var(--color-warning, #F59E0B)',
  borderRadius: 'var(--radius-full, 9999px)',
  flexShrink: 0,
  height: '6px',
  width: '6px',
};

const FILTER_BLOCK_STYLE: CSSProperties = {
  display: 'block',
  marginBottom: 'var(--space-3, 12px)',
};

const FILTER_LABEL_STYLE: CSSProperties = {
  color: 'var(--color-ink, #1F2937)',
  display: 'block',
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-medium, 500)',
  marginBottom: 'var(--space-1, 4px)',
};

const FILTER_INPUT_STYLE: CSSProperties = {
  background: 'var(--color-surface, #FFFFFF)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-md, 8px)',
  boxSizing: 'border-box',
  color: 'var(--color-ink, #1F2937)',
  fontFamily: 'inherit',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  minHeight: '44px',
  padding: '0 var(--space-3, 12px)',
  width: '100%',
};

const PANEL_HINT_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 'var(--space-1, 4px) 0 0',
  maxWidth: '40ch',
};

const EMPTY_STATE_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-2, 8px)',
  padding: 'var(--space-3, 12px) 0',
  textAlign: 'center',
};

const EMPTY_COPY_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
  maxWidth: '40ch',
};

const GHOST_BUTTON_STYLE: CSSProperties = {
  background: 'none',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-primary, #2563EB)',
  cursor: 'pointer',
  fontFamily: 'inherit',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  lineHeight: 'var(--leading-normal, 1.5)',
  minHeight: '44px',
  padding: '0 var(--space-3, 12px)',
};

// Bleeds to the panel's inner edge so the divider and hit area span the full
// row width without touching the panel's own padding.
const RESET_STYLE: CSSProperties = {
  background: 'none',
  border: 'none',
  borderTop: '1px solid var(--color-border-subtle, #E5E7EB)',
  borderRadius: '0 0 var(--radius-lg, 12px) var(--radius-lg, 12px)',
  color: 'var(--color-primary, #2563EB)',
  cursor: 'pointer',
  display: 'block',
  fontFamily: 'inherit',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 'var(--space-3, 12px) calc(-1 * var(--space-3, 12px)) calc(-1 * var(--space-3, 12px))',
  minHeight: '44px',
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
  textAlign: 'center',
  transition: 'background var(--transition-fast, 150ms ease-out)',
  width: 'calc(100% + 2 * var(--space-3, 12px))',
};

function chevronStyle(open: boolean, reducedMotion: boolean): CSSProperties {
  return {
    flexShrink: 0,
    transform: `rotate(${open ? 180 : 0}deg)`,
    transition: reducedMotion ? 'none' : 'transform var(--transition-fast, 150ms ease-out)',
  };
}

/** Resting/entering state is `shown`; only opacity and transform are animated. */
function panelStyle(opts: { sheet: boolean; shown: boolean; reducedMotion: boolean }): CSSProperties {
  const base = opts.sheet ? PANEL_SHEET_STYLE : PANEL_STYLE;
  const shownTransform = opts.sheet ? 'translateY(0)' : 'translateY(0) scale(1)';
  const hiddenTransform = opts.sheet ? 'translateY(100%)' : 'translateY(-4px) scale(0.98)';
  const duration = opts.shown ? ENTER_MS : EXIT_MS;
  const easing = opts.shown ? 'cubic-bezier(0, 0, 0.2, 1)' : 'cubic-bezier(0.4, 0, 1, 1)';
  return {
    ...base,
    opacity: opts.shown ? 1 : 0,
    transform: opts.shown ? shownTransform : hiddenTransform,
    transition: opts.reducedMotion
      ? 'none'
      : `opacity ${duration}ms ${easing}, transform ${duration}ms ${easing}`,
  };
}

/**
 * One row of the list: a native checkbox (so the checked state needs no ARIA
 * re-implementation) whose whole row is the pointer/tap target.
 */
const ColumnOption = memo(function ColumnOption({
  column,
  checkboxId,
  checked,
  overridden,
  lockAsLastVisible,
  hintId,
  initialFocus,
  onToggle,
}: ColumnOptionProps): ReactElement {
  return (
    <label
      className={checked ? 'colvis-menu__item' : 'colvis-menu__item colvis-menu__item--off'}
      data-overridden={overridden ? 'true' : undefined}
      htmlFor={checkboxId}
      style={lockAsLastVisible ? ITEM_LOCKED_STYLE : ITEM_STYLE}
    >
      <input
        id={checkboxId}
        aria-describedby={lockAsLastVisible ? hintId : undefined}
        checked={checked}
        className="colvis-menu__item-input"
        data-autofocus={initialFocus ? '' : undefined}
        disabled={lockAsLastVisible}
        type="checkbox"
        style={CHECKBOX_STYLE}
        onChange={(event) => onToggle(column, event.target.checked)}
      />
      <span
        className={
          checked
            ? 'colvis-menu__item-label'
            : 'colvis-menu__item-label colvis-menu__item-label--off'
        }
        style={checked ? ITEM_LABEL_STYLE : ITEM_LABEL_OFF_STYLE}
      >
        {column.label}
      </span>
      {overridden ? (
        <>
          <span aria-hidden="true" className="colvis-menu__override-dot" style={DOT_STYLE} />
          <span style={VISUALLY_HIDDEN}>{MODIFIED_LABEL}</span>
        </>
      ) : null}
    </label>
  );
});

/**
 * Disclosure control over a section's columns: a trigger button plus a
 * checkbox list grouped by cell kind (max-height bounds visible rows; the rest
 * scrolls) that writes per-column visibility overrides into the report store.
 * Defaults are the backend presentation hints; overrides are the analyst's,
 * reversible in one click, and never reach a request.
 */
export function ColumnVisibilityMenu({
  reportId,
  sectionId,
  isReadOnly = false,
}: ColumnVisibilityMenuProps): ReactElement | null {
  const idsValid =
    typeof reportId === 'string' &&
    typeof sectionId === 'string' &&
    OPAQUE_ID_PATTERN.test(reportId) &&
    OPAQUE_ID_PATTERN.test(sectionId);

  const setColumnVisibility = useReportStore((state) => state.setColumnVisibility);
  const visibility = useReportStore(selectColumnVisibility(reportId));
  const report = useReportStore(selectReportSummary(reportId));
  const section = useReportStore((state) =>
    idsValid ? (state.sectionsById[sectionId] ?? null) : null,
  );
  const status = useReportStore((state) => state.reportStatusById[reportId] ?? 'idle');

  const isMobile = useMediaQuery(MOBILE_QUERY);
  const reducedMotion = useMediaQuery(REDUCED_MOTION_QUERY);

  const [open, setOpen] = useState(false);
  const [closing, setClosing] = useState(false);
  const [entered, setEntered] = useState(false);
  const [filterDraft, setFilterDraft] = useState('');
  const [filter, setFilter] = useState('');

  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);
  const filterRef = useRef<HTMLInputElement | null>(null);
  const returnFocusRef = useRef<HTMLElement | null>(null);
  const openRef = useRef(false);
  const exitTimerRef = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  const columns = section?.columns ?? [];
  const defaultColumns = report?.presentationHints.default_columns ?? EMPTY_DEFAULT_COLUMNS;

  const defaults = useMemo(() => {
    const map: Record<string, boolean> = {};
    const hinted = new Set(defaultColumns);
    for (const column of columns) {
      map[column.id] = column.default_visible || hinted.has(column.id);
    }
    return map;
  }, [columns, defaultColumns]);

  // Checked state = the user override where one exists, else the hint default.
  // The slice resolves the same precedence, but a key absent from the map must
  // never read as "hidden".
  const visibleById = useMemo(() => {
    const map: Record<string, boolean> = {};
    for (const column of columns) {
      const override = visibility[column.id];
      map[column.id] = typeof override === 'boolean' ? override : defaults[column.id] === true;
    }
    return map;
  }, [columns, defaults, visibility]);

  const totalCount = columns.length;
  const visibleCount = useMemo(
    () => columns.reduce((sum, column) => sum + (visibleById[column.id] ? 1 : 0), 0),
    [columns, visibleById],
  );
  const hasOverrides = useMemo(
    () => columns.some((column) => visibleById[column.id] !== defaults[column.id]),
    [columns, defaults, visibleById],
  );

  // Miller's Law is served two ways: grouping + scroll for a wide-but-browsable
  // list, and a debounced text filter once it is too wide to scan at all.
  const showFilter = totalCount > FILTER_THRESHOLD;

  const groups = useMemo(() => {
    const query = filter.trim().toLowerCase();
    const matched =
      query.length === 0
        ? columns
        : columns.filter((column) => column.label.toLowerCase().includes(query));

    const buckets: ColumnGroup[] = [];
    const byKind = new Map<CellKind, ColumnGroup>();
    for (const kind of GROUP_ORDER) {
      const group: ColumnGroup = { key: kind, label: groupLabelOf(kind), columns: [] };
      byKind.set(kind, group);
      buckets.push(group);
    }
    let fallback: ColumnGroup | null = null;

    for (const column of matched) {
      let group = byKind.get(column.kind);
      if (!group) {
        if (!fallback) {
          fallback = { key: 'other', label: FALLBACK_GROUP_LABEL, columns: [] };
          buckets.push(fallback);
        }
        group = fallback;
      }
      group.columns.push(column);
    }

    return buckets.filter((group) => group.columns.length > 0);
  }, [columns, filter]);

  useEffect(() => {
    openRef.current = open;
  }, [open]);

  useEffect(() => {
    if (open) return;
    // A stale filter would silently hide options the next time it opens.
    setFilterDraft('');
    setFilter('');
  }, [open]);

  useEffect(() => {
    const timer = setTimeout(() => setFilter(filterDraft), FILTER_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [filterDraft]);

  const closeMenu = useCallback(() => {
    if (!openRef.current || exitTimerRef.current !== undefined) return;
    openRef.current = false;
    if (reducedMotion) {
      setOpen(false);
      setClosing(false);
      setEntered(false);
      returnFocus(returnFocusRef.current);
      return;
    }
    setClosing(true);
    setEntered(false);
    exitTimerRef.current = setTimeout(() => {
      exitTimerRef.current = undefined;
      setClosing(false);
      setOpen(false);
      returnFocus(returnFocusRef.current);
    }, EXIT_MS);
  }, [reducedMotion]);

  const openMenu = useCallback(() => {
    if (isReadOnly || totalCount === 0 || openRef.current) return;
    returnFocusRef.current = captureActiveElement() ?? triggerRef.current;
    openRef.current = true;
    setOpen(true);
  }, [isReadOnly, totalCount]);

  useEffect(() => {
    if (!open || closing) return;
    const panel = panelRef.current;
    if (!panel) return;
    const releaseTrap = trapFocus(panel);
    // Second frame: layout for the closed-state transform commits, then animates in.
    const rafId = requestAnimationFrame(() => setEntered(true));
    return () => {
      releaseTrap();
      cancelAnimationFrame(rafId);
    };
  }, [open, closing]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: PointerEvent): void => {
      const target = event.target as Node | null;
      if (!target) return;
      if (panelRef.current?.contains(target) || triggerRef.current?.contains(target)) return;
      closeMenu();
    };
    document.addEventListener('pointerdown', onPointerDown, true);
    return () => document.removeEventListener('pointerdown', onPointerDown, true);
  }, [open, closeMenu]);

  useEffect(
    () => () => {
      if (exitTimerRef.current !== undefined) clearTimeout(exitTimerRef.current);
    },
    [],
  );

  const handleToggle = useCallback(
    (column: ReportColumn, next: boolean): void => {
      // Dead-state prevention: an empty table cannot be recovered from inside
      // itself, so the last visible column is never removable.
      if (!next && visibleCount <= 1) {
        announce(LAST_COLUMN_HINT, 'assertive');
        return;
      }
      setColumnVisibility(reportId, { [column.id]: next });
      announce(`${column.label} column ${next ? 'shown' : 'hidden'}.`);
    },
    [reportId, setColumnVisibility, visibleCount],
  );

  const handleReset = useCallback((): void => {
    // The reset control unmounts once defaults are restored: move focus into
    // the still-mounted list first so it is never dropped to <body>.
    panelRef.current?.querySelector<HTMLInputElement>('input[type="checkbox"]')?.focus();
    setColumnVisibility(reportId, defaults);
    announce(RESET_ANNOUNCEMENT);
  }, [defaults, reportId, setColumnVisibility]);

  const handleClearFilter = useCallback((): void => {
    setFilterDraft('');
    setFilter('');
    filterRef.current?.focus();
  }, []);

  const handlePanelKeyDown = useCallback(
    (event: ReactKeyboardEvent<HTMLDivElement>): void => {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeMenu();
        return;
      }
      if (
        event.key !== 'ArrowDown' &&
        event.key !== 'ArrowUp' &&
        event.key !== 'Home' &&
        event.key !== 'End'
      ) {
        return;
      }
      const panel = panelRef.current;
      if (!panel) return;
      // Static selector (CWE-74): never composed from a column id or label.
      const boxes = Array.from(
        panel.querySelectorAll<HTMLInputElement>('input[type="checkbox"]:not([disabled])'),
      );
      if (boxes.length === 0) return;
      event.preventDefault();
      if (event.key === 'Home') {
        boxes[0].focus();
        return;
      }
      if (event.key === 'End') {
        boxes[boxes.length - 1].focus();
        return;
      }
      const step = event.key === 'ArrowDown' ? 1 : -1;
      const activeIndex = boxes.findIndex((box) => box === document.activeElement);
      const from = activeIndex === -1 ? (step === 1 ? -1 : 0) : activeIndex;
      boxes[(from + step + boxes.length) % boxes.length].focus();
    },
    [closeMenu],
  );

  if (!idsValid) return null;

  const triggerId = triggerIdOf(sectionId);
  const panelId = panelIdOf(sectionId);
  const filterId = filterIdOf(sectionId);
  const filterHintId = `${filterId}${FILTER_HINT_SUFFIX}`;
  const lastColumnHintId = `${panelId}${LAST_COLUMN_HINT_SUFFIX}`;
  const stateHintId = `${panelId}${STATE_HINT_SUFFIX}`;
  const resetHintId = `${panelId}${RESET_HINT_SUFFIX}`;

  const loading = totalCount === 0 && (status === 'loading' || status === 'idle');
  const triggerDisabled = isReadOnly || totalCount === 0;

  let triggerCopy: string;
  if (isReadOnly) triggerCopy = 'Columns';
  else if (loading) triggerCopy = 'Columns (loading…)';
  else if (totalCount === 0) triggerCopy = 'Columns (unavailable)';
  else triggerCopy = `Columns (${visibleCount} of ${totalCount} visible)`;

  const stateHintCopy = isReadOnly ? READ_ONLY_HINT : loading ? LOADING_HINT : UNAVAILABLE_HINT;
  const triggerHintId = triggerDisabled ? stateHintId : undefined;
  const firstColumnId = groups[0]?.columns[0]?.id;

  return (
    <section aria-label="Column visibility" className="colvis-menu" style={WRAPPER_STYLE}>
      <button
        id={triggerId}
        ref={triggerRef}
        aria-busy={loading || undefined}
        aria-controls={open ? panelId : undefined}
        aria-describedby={triggerHintId}
        aria-expanded={open}
        aria-haspopup="true"
        className="colvis-menu__trigger"
        disabled={triggerDisabled}
        type="button"
        style={
          open ? TRIGGER_OPEN_STYLE : triggerDisabled ? TRIGGER_DISABLED_STYLE : TRIGGER_STYLE
        }
        onClick={() => (open ? closeMenu() : openMenu())}
      >
        <svg
          aria-hidden="true"
          focusable="false"
          width="14"
          height="14"
          viewBox="0 0 20 20"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          style={chevronStyle(open, reducedMotion)}
        >
          <path d="M5 7.5 10 12.5 15 7.5" />
        </svg>
        <span className="colvis-menu__trigger-label">{triggerCopy}</span>
        {!triggerDisabled && hasOverrides ? (
          <>
            <span aria-hidden="true" className="colvis-menu__trigger-dot" style={DOT_STYLE} />
            <span style={VISUALLY_HIDDEN}>{MODIFIED_LABEL}</span>
          </>
        ) : null}
      </button>

      {triggerDisabled ? (
        <p className="colvis-menu__hint" id={stateHintId} role="status" style={PANEL_HINT_STYLE}>
          {stateHintCopy}
        </p>
      ) : null}

      {open ? (
        <>
          {isMobile ? <div aria-hidden="true" style={BACKDROP_STYLE} onPointerDown={closeMenu} /> : null}
          <div
            id={panelId}
            ref={panelRef}
            aria-labelledby={triggerId}
            className={
              isMobile ? 'colvis-menu__panel colvis-menu__panel--sheet' : 'colvis-menu__panel'
            }
            data-closing={closing || undefined}
            role="group"
            style={panelStyle({ sheet: isMobile, shown: entered && !closing, reducedMotion })}
            onKeyDown={handlePanelKeyDown}
          >
            {showFilter ? (
              <div style={FILTER_BLOCK_STYLE}>
                <label
                  className="colvis-menu__filter-label"
                  htmlFor={filterId}
                  style={FILTER_LABEL_STYLE}
                >
                  {FILTER_LABEL}
                </label>
                <input
                  id={filterId}
                  ref={filterRef}
                  aria-describedby={filterHintId}
                  autoComplete="off"
                  className="colvis-menu__filter-input"
                  data-autofocus=""
                  placeholder={FILTER_HINT}
                  spellCheck={false}
                  type="search"
                  value={filterDraft}
                  style={FILTER_INPUT_STYLE}
                  onChange={(event) => setFilterDraft(event.target.value)}
                />
                <span className="colvis-menu__filter-hint" id={filterHintId} style={VISUALLY_HIDDEN}>
                  {FILTER_HINT}
                </span>
              </div>
            ) : null}

            <fieldset className="colvis-menu__fieldset" style={FIELDSET_STYLE}>
              <legend className="colvis-menu__legend" style={LEGEND_STYLE}>
                {LEGEND_TEXT}
              </legend>

              {groups.length === 0 ? (
                <div className="colvis-menu__empty" style={EMPTY_STATE_STYLE}>
                  <p className="colvis-menu__empty-copy" style={EMPTY_COPY_STYLE}>
                    {EMPTY_FILTER_COPY}
                  </p>
                  <button
                    className="colvis-menu__clear"
                    type="button"
                    style={GHOST_BUTTON_STYLE}
                    onClick={handleClearFilter}
                  >
                    {CLEAR_FILTER_LABEL}
                  </button>
                </div>
              ) : (
                groups.map((group, index) => {
                  const headingId = groupHeadingIdOf(sectionId, index);
                  return (
                    <div
                      key={group.key}
                      aria-labelledby={headingId}
                      className={
                        index === 0
                          ? 'colvis-menu__group'
                          : 'colvis-menu__group colvis-menu__group--separated'
                      }
                      role="group"
                      style={index === 0 ? GROUP_STYLE : GROUP_SEPARATED_STYLE}
                    >
                      <span className="colvis-menu__group-label" id={headingId} style={GROUP_LABEL_STYLE}>
                        {group.label}
                      </span>
                      {group.columns.map((column) => (
                        <ColumnOption
                          key={column.id}
                          checked={visibleById[column.id] === true}
                          checkboxId={checkboxIdOf(sectionId, column.id)}
                          column={column}
                          hintId={lastColumnHintId}
                          initialFocus={!showFilter && column.id === firstColumnId}
                          lockAsLastVisible={visibleById[column.id] === true && visibleCount <= 1}
                          overridden={visibleById[column.id] !== defaults[column.id]}
                          onToggle={handleToggle}
                        />
                      ))}
                    </div>
                  );
                })
              )}
            </fieldset>

            {visibleCount <= 1 ? (
              <p
                className="colvis-menu__hint"
                id={lastColumnHintId}
                role="status"
                style={PANEL_HINT_STYLE}
              >
                {LAST_COLUMN_HINT}
              </p>
            ) : null}

            {hasOverrides ? (
              <button
                className="colvis-menu__reset"
                type="button"
                aria-describedby={resetHintId}
                style={RESET_STYLE}
                onClick={handleReset}
              >
                {RESET_LABEL}
              </button>
            ) : null}
            <span className="colvis-menu__reset-hint" id={resetHintId} style={VISUALLY_HIDDEN}>
              {DEFAULTS_HINT}
            </span>
          </div>
        </>
      ) : null}
    </section>
  );
}

export default ColumnVisibilityMenu;
