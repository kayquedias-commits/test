// Compliance/Auditor audit-log page (capability #7, §4.4 workflow): query the
// append-only trail by user / date range / action / resource, page through
// potentially millions of cursor-paged entries, and export a sealed hash-chained
// trail. Immutability is communicated architecturally: this file contains no
// mutation code path at all — no edit, delete, or "more actions" handler exists
// on any row, and the sealed-export trigger is absent from the DOM (not merely
// hidden) unless the caller's role gate grants it. The client-side check is UX
// convenience only; the API independently enforces the same rule.
//
// Data ownership: QueryBuilder owns the draft, useAuditQueryDraft owns the
// debounced committed (applied) filter set that feeds the query key, and
// useAuditLogQuery owns cursor continuation — opaque tokens flow through
// fetchNextPage untouched and are only ever used as opaque map keys here, never
// parsed or logged. Applied filters mirror into the URL via history.replaceState
// (bookmarkable compliance checks; session-restore after a 401 redirect). The
// cursor itself is deliberately NOT in the URL: the hook can only restart from
// the first page, so a shared link restores the filters, not the scroll position.
//
// SECURITY: every rendered trail value (actor names, resource ids, payload text,
// URL-derived filter values) reaches the DOM as an escaped JSX text node only —
// no dangerouslySetInnerHTML, no innerHTML, no user-derived attribute. Error copy
// is a static per-status string, never raw server detail text (CWE-209). URL
// params are allow-listed and shape-checked before entering state, and unknown
// keys are dropped. Filter/query state lives in React memory only — audit
// context is SOX/GDPR-relevant and never written to browser storage.

import { useCallback, useEffect, useMemo, useState } from 'react';
import type { CSSProperties, KeyboardEvent as ReactKeyboardEvent, MouseEvent as ReactMouseEvent, ReactElement } from 'react';

import '@/styles/tokens.css';

import Breadcrumbs from '@/components/layout/Breadcrumbs';
import { CursorPaginator } from '@/components/ui/CursorPaginator';
import { EmptyState } from '@/components/ui/EmptyState';
import { SkeletonTable } from '@/components/ui/SkeletonScreen';
import {
  auditEntriesFrom,
  useAuditLogQuery,
  useAuditQueryDraft,
  type AppliedAuditFilters,
} from '@/api/hooks/useAuditLogs';
import {
  AUDIT_ACTION_LABELS,
  EMPTY_AUDIT_QUERY,
  QueryBuilder,
  type AuditQueryFilters,
} from './QueryBuilder';
import { AuditTable, type AuditEntry } from './AuditTable';
import { ExportTrailDialog } from './ExportTrailDialog';

type AuditActionValue = AuditQueryFilters['actions'][number];

/** Page-size values CursorPaginator emits (25/50/100); the server caps limit at 200 regardless. */
type AuditPageSize = 25 | 50 | 100;

const DEFAULT_PAGE_SIZE: AuditPageSize = 50;

// One primary task per screen (Nielsen #8): the ≤9-row viewport keeps a
// scannable Miller's-Law group; further rows arrive via explicit paging.
const VISIBLE_ROW_GROUPS = 9;
const SKELETON_ROWS = 8;
const SKELETON_COLS = 8;
const ROW_HEIGHT = 48;
const COPY_NOTICE_MS = 2200;

// Client-side pre-commit guard mirroring the server's audit-query window ceiling.
const MAX_QUERY_WINDOW_DAYS = 730;
const MS_PER_DAY = 86_400;

const WINDOW_TOO_LARGE_COPY =
  'Date range exceeds the 2-year audit query limit. Narrow the range to two years or fewer, or filter by a specific actor to reduce results.';

// Static, per-status copy — raw server error bodies are never rendered (CWE-209).
const ERROR_COPY_RATE_LIMITED =
  'System is processing peak load. The audit service is retrying automatically; if this persists, narrow your date range and search again.';
const ERROR_COPY_SESSION =
  'Your session expired or no longer holds audit-log access. Sign in again — your query filters are preserved in the page address.';
const ERROR_COPY_SERVICE =
  'The audit service is unavailable right now. Your filters are preserved — use Retry to load the trail again, or contact IT Support if this persists.';
const ERROR_COPY_NETWORK =
  'Unable to reach the audit service. Check your connection and Retry, or contact IT Support referencing this page.';

const IMMUTABILITY_HELP =
  'Every entry is cryptographically linked to the previous entry. No record can be altered or removed after creation. This guarantee is enforced at the database layer.';

// Shape gates for URL-derived filter values — data, never markup; anything
// failing these is dropped before it can reach state, chips, or a request.
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const USER_ID = /^[A-Za-z0-9_-]{1,64}$/;
const RESOURCE_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
const URL_FILTER_KEYS = ['userId', 'from', 'to', 'action', 'resourceId'] as const;

const ACTION_LABELS_BY_STRING = AUDIT_ACTION_LABELS as Readonly<Record<string, string>>;

const NO_ENTRIES: AuditEntry[] = [];

function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

/** Validates one URL-sourced action token against the canonical taxonomy; unknown values drop. */
function urlAction(value: string): AuditActionValue | null {
  const token = value.trim();
  return Object.prototype.hasOwnProperty.call(ACTION_LABELS_BY_STRING, token)
    ? (token as AuditActionValue)
    : null;
}

/** Reads the allow-listed audit filter params from the current URL, shape-checking every value. */
function readFiltersFromLocation(): AuditQueryFilters {
  if (typeof window === 'undefined') {
    return EMPTY_AUDIT_QUERY;
  }
  const params = new URLSearchParams(window.location.search);

  const userId = params.get('userId') ?? '';
  const from = params.get('from') ?? '';
  const to = params.get('to') ?? '';
  const resourceId = params.get('resourceId') ?? '';
  const actions = (params.get('action') ?? '')
    .split(',')
    .map(urlAction)
    .filter((entry): entry is AuditActionValue => entry !== null);

  return {
    userId: USER_ID.test(userId) ? userId : '',
    dateFrom: ISO_DATE.test(from) ? from : '',
    dateTo: ISO_DATE.test(to) ? to : '',
    actions,
    resourceId: RESOURCE_ID.test(resourceId) ? resourceId : '',
  };
}

function hasAnyFilter(filters: AuditQueryFilters): boolean {
  return (
    filters.userId !== '' ||
    filters.dateFrom !== '' ||
    filters.dateTo !== '' ||
    filters.actions.length > 0 ||
    filters.resourceId !== ''
  );
}

/**
 * Maps the builder's form shape onto the hook's wire shape. Multiple selected
 * actions travel as one comma-joined `action` value — the same encoding the
 * applied-filter chip decodes, so the wire and the visible label can't disagree.
 */
function toAppliedFilters(q: AuditQueryFilters): AppliedAuditFilters {
  const joined = q.actions.join(',');
  return {
    userId: q.userId || undefined,
    from: q.dateFrom || undefined,
    to: q.dateTo || undefined,
    action: (joined || undefined) as AppliedAuditFilters['action'],
    resourceId: q.resourceId || undefined,
  } as AppliedAuditFilters;
}

/** Full-key replacement patch: absent keys are set to undefined so a re-search can never inherit a stale filter. */
function toReplacementPatch(q: AuditQueryFilters): Partial<AppliedAuditFilters> {
  return {
    userId: undefined,
    from: undefined,
    to: undefined,
    action: undefined,
    resourceType: undefined,
    resourceId: undefined,
    ...toAppliedFilters(q),
  };
}

/**
 * Bridges one loaded page onto the table's row shape. Both sides mirror the same
 * backend DTO, so this is a zero-cost identity at runtime; the cast exists only
 * because the wire type and the presentation type are declared independently.
 */
function toTableRows(items: readonly unknown[]): AuditEntry[] {
  return items as AuditEntry[];
}

/** True when both bounds are present and the UTC-day span exceeds the query ceiling. */
function windowTooWide(from: string, to: string): boolean {
  if (from === '' || to === '') {
    return false;
  }
  const start = Date.parse(`${from}T00:00:00Z`);
  const end = Date.parse(`${to}T00:00:00Z`);
  if (Number.isNaN(start) || Number.isNaN(end)) {
    return false;
  }
  return (end - start) / MS_PER_DAY > MAX_QUERY_WINDOW_DAYS;
}

/** Static copy per failure class; never echoes raw server detail text into the DOM. */
function auditQueryErrorCopy(error: unknown): string {
  const status =
    typeof error === 'object' && error !== null
      ? (error as { status?: unknown }).status
      : undefined;
  if (status === 429) return ERROR_COPY_RATE_LIMITED;
  if (status === 401 || status === 403) return ERROR_COPY_SESSION;
  if (typeof status === 'number' && status >= 500) return ERROR_COPY_SERVICE;
  return ERROR_COPY_NETWORK;
}

function actionChipLabel(actionParam: string): string {
  return actionParam
    .split(',')
    .map((token) => ACTION_LABELS_BY_STRING[token] ?? token)
    .join(', ');
}

type AppliedFilterChipKey = 'range' | 'userId' | 'action' | 'resourceType' | 'resourceId';
type RemovableChipKey = Exclude<AppliedFilterChipKey, 'range'>;

interface AppliedChip {
  key: AppliedFilterChipKey;
  label: string;
}

function buildChips(applied: AppliedAuditFilters): AppliedChip[] {
  const source = applied as Record<string, unknown>;
  const read = (key: string): string =>
    typeof source[key] === 'string' && (source[key] as string).length > 0
      ? (source[key] as string)
      : '';
  const chips: AppliedChip[] = [];
  const from = read('from');
  const to = read('to');
  if (from !== '' || to !== '') {
    chips.push({ key: 'range', label: `Date: ${from || '…'} – ${to || '…'}` });
  }
  const userId = read('userId');
  if (userId !== '') chips.push({ key: 'userId', label: `User: ${userId}` });
  const action = read('action');
  if (action !== '') chips.push({ key: 'action', label: `Action: ${actionChipLabel(action)}` });
  const resourceType = read('resourceType');
  if (resourceType !== '') chips.push({ key: 'resourceType', label: `Resource type: ${resourceType}` });
  const resourceId = read('resourceId');
  if (resourceId !== '') chips.push({ key: 'resourceId', label: `Resource: ${resourceId}` });
  return chips;
}

const PAGE_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4, 16px)',
  marginInline: 'auto',
  maxWidth: '1280px',
  padding: 'var(--space-4, 16px) var(--space-6, 24px)',
};

const HEADER_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
};

const HEADING_GROUP_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flex: '1 1 auto',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
  minWidth: 0,
};

const TITLE_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-2xl, 24px)',
  fontWeight: 'var(--font-bold, 700)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
};

const BADGE_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-full, 9999px)',
  color: 'var(--color-ink)',
  display: 'inline-flex',
  fontSize: 'var(--text-xs)',
  gap: 'var(--space-1, 4px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  padding: '2px var(--space-2, 8px)',
};

// Icon + text, never color alone (WCAG 1.4.1); the 3px table accent is decorative.
const HELP_WRAPPER_STYLE: CSSProperties = { position: 'relative' };

const HELP_BUTTON_STYLE: CSSProperties = {
  background: 'transparent',
  border: '1px solid var(--color-ink-muted)',
  borderRadius: 'var(--radius-full, 9999px)',
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal, 1.5)',
  minHeight: 'var(--touch-target, 44px)',
  minWidth: 'var(--touch-target, 44px)',
  padding: '0 var(--space-3, 12px)',
};

const HELP_POPOVER_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md, 8px)',
  boxShadow: 'var(--shadow-md, 0 4px 6px -1px rgba(0,0,0,0.1))',
  color: 'var(--color-ink)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal, 1.5)',
  maxWidth: 'min(320px, 84vw)',
  padding: 'var(--space-3, 12px)',
  position: 'absolute',
  right: 0,
  top: 'calc(100% + var(--space-1, 4px))',
  zIndex: 11,
};

// Figure above the scrolling table (depth mirrors hierarchy); elevation via box-shadow only.
const QUERY_BAR_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised)',
  boxShadow: 'var(--shadow-md, 0 4px 6px -1px rgba(0,0,0,0.1))',
  position: 'sticky',
  top: 0,
  zIndex: 10,
};

const CHIPS_ROW_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
  listStyle: 'none',
  margin: 0,
  padding: 0,
};

const CHIP_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-full, 9999px)',
  display: 'inline-flex',
  fontSize: 'var(--text-sm)',
  gap: 'var(--space-1, 4px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  padding: '2px var(--space-2, 8px)',
};

// 44px hit area around a 16px glyph via symmetric padding + negative margin.
const CHIP_REMOVE_STYLE: CSSProperties = {
  background: 'transparent',
  border: 0,
  borderRadius: 'var(--radius-full, 9999px)',
  color: 'var(--color-ink)',
  cursor: 'pointer',
  font: 'inherit',
  lineHeight: 1,
  margin: '-13px -8px',
  minHeight: 'var(--touch-target, 44px)',
  minWidth: 'var(--touch-target, 44px)',
  padding: '13px 8px',
};

const ALERT_STYLE: CSSProperties = {
  border: '1px solid var(--color-danger)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-ink)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
  maxWidth: 'var(--line-length, 65ch)',
  padding: 'var(--space-3, 12px)',
};

const STATUS_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  margin: 0,
};

// Sealed-vessel framing for the data plane: full border, single accent top rule.
const TABLE_REGION_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  border: '1px solid var(--color-border)',
  borderTop: '3px solid var(--color-primary)',
  borderRadius: 'var(--radius-lg, 12px)',
  minHeight: `${(VISIBLE_ROW_GROUPS + 1) * ROW_HEIGHT}px`,
};

// ≤9 rows before scroll; the overflow container also gives the sticky header its scrollport.
const TABLE_SCROLL_STYLE: CSSProperties = {
  maxHeight: `${(VISIBLE_ROW_GROUPS + 1) * ROW_HEIGHT}px`,
  overflow: 'auto',
};

// Sole accent-colored CTA on the screen (von Restorff), placed below the data
// plane so it never competes with the rows it attests to.
const EXPORT_BAR_STYLE: CSSProperties = {
  display: 'flex',
  justifyContent: 'flex-end',
};

const EXPORT_BUTTON_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-primary)',
  border: 0,
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-surface-raised)',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-semibold, 600)',
  gap: 'var(--space-2, 8px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  minHeight: '44px',
  padding: 'var(--space-3, 12px) var(--space-6, 24px)',
  transition: 'opacity var(--transition-fast, 150ms ease-out)',
};

// Overlay toast, not layout structure — fixed positioning is intentional here.
const TOAST_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md, 8px)',
  bottom: 'var(--space-6, 24px)',
  color: 'var(--color-ink)',
  fontSize: 'var(--text-sm)',
  left: '50%',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
  position: 'fixed',
  transform: 'translateX(-50%)',
  zIndex: 20,
};

function LockIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      height="12"
      viewBox="0 0 24 24"
      width="12"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <rect x="3" y="11" width="18" height="11" rx="2" />
      <path d="M7 11V7a5 5 0 0 1 10 0v4" />
    </svg>
  );
}

function ExportIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      height="16"
      viewBox="0 0 24 24"
      width="16"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <polyline points="7 10 12 15 17 10" />
      <line x1="12" y1="15" x2="12" y2="3" />
    </svg>
  );
}

export interface AuditLogPageProps {
  /**
   * Sealed-export capability, resolved by the role-gated router from verified
   * JWT claims (Compliance ∪ Admin). False renders no export trigger at all —
   * DOM absence, not disabled — and the API independently enforces the same rule.
   */
  canExportTrail?: boolean;
}

/**
 * Read-only audit-log query page: QueryBuilder draft → debounced committed
 * filters → cursor-paged infinite query, with removable applied-filter chips,
 * URL mirroring, server-owned sorting via the table header, and the role-gated
 * sealed-export dialog. The page owns applied filters, the paging window, error
 * copy selection, and the export trigger; it never mutates log data.
 */
export function AuditLogPage({ canExportTrail = false }: AuditLogPageProps): ReactElement {
  // URL hydration is once-per-mount: later URL writes are replaceState echoes
  // of committed state, never a second entry point into state.
  const [urlSeed] = useState<AuditQueryFilters>(readFiltersFromLocation);
  const [hydrated] = useState<boolean>(() => hasAnyFilter(urlSeed));

  const [windowError, setWindowError] = useState<string | null>(null);
  const [copyNotice, setCopyNotice] = useState<string | null>(null);
  const [exportOpen, setExportOpen] = useState<boolean>(false);
  const [exportTrigger, setExportTrigger] = useState<HTMLElement | null>(null);
  const [helpOpen, setHelpOpen] = useState<boolean>(false);
  const [pageSize, setPageSize] = useState<AuditPageSize>(DEFAULT_PAGE_SIZE);
  const [windowStart, setWindowStart] = useState<number>(0);

  const initialApplied = useMemo(() => toAppliedFilters(urlSeed), [urlSeed]);
  const { committed, isPendingCommit, setDraft, commit, clear } = useAuditQueryDraft(initialApplied);

  const query = useAuditLogQuery(committed, { limit: pageSize });

  // A filter set restored from the URL becomes applied immediately (skipping
  // the keystroke debounce) so bookmarked / post-login-redirected queries run.
  useEffect(() => {
    if (hydrated) {
      commit();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Applied filters mirror into the URL via replaceState: back/forward must not
  // cycle through every chip tweak, and the same link restores a query session.
  useEffect(() => {
    if (typeof window === 'undefined') {
      return;
    }
    const params = new URLSearchParams();
    if (committed !== null) {
      const source = committed as Record<string, unknown>;
      for (const key of URL_FILTER_KEYS) {
        const value = source[key];
        if (typeof value === 'string' && value.length > 0) {
          params.set(key, value);
        }
      }
    }
    const search = params.toString();
    const desired = search === '' ? '' : `?${search}`;
    if (window.location.search !== desired) {
      window.history.replaceState(
        window.history.state,
        '',
        `${window.location.pathname}${desired}`,
      );
    }
  }, [committed]);

  useEffect(() => {
    if (copyNotice === null) {
      return undefined;
    }
    const timer = window.setTimeout(() => setCopyNotice(null), COPY_NOTICE_MS);
    return () => window.clearTimeout(timer);
  }, [copyNotice]);

  // Paging windows restart at the first page whenever the query or page size changes.
  useEffect(() => {
    setWindowStart(0);
  }, [committed, pageSize]);

  const handleApply = useCallback(
    (filters: AuditQueryFilters) => {
      if (windowTooWide(filters.dateFrom, filters.dateTo)) {
        setWindowError(WINDOW_TOO_LARGE_COPY);
        return;
      }
      setWindowError(null);
      setDraft(toReplacementPatch(filters));
    },
    [setDraft],
  );

  const handleRemoveChip = useCallback(
    (key: RemovableChipKey) => {
      const patch: Partial<AppliedAuditFilters> = {};
      patch[key] = undefined;
      setDraft(patch);
    },
    [setDraft],
  );

  const handleRemoveRange = useCallback(() => {
    setDraft({ from: undefined, to: undefined });
  }, [setDraft]);

  const handleClearAll = useCallback(() => {
    setWindowError(null);
    clear();
  }, [clear]);

  // AuditTable fires this only after a successful clipboard write; the
  // correlation id itself is not retained here — only the confirmation matters.
  const handleCopyContext = useCallback(() => {
    setCopyNotice('Copied to clipboard. Reference this Correlation ID in your IT support ticket.');
  }, []);

  const pages = query.data?.pages;
  const pageCount = pages?.length ?? 0;
  const safeWindow = Math.min(windowStart, Math.max(pageCount - 1, 0));
  const currentPage = pageCount > 0 ? pages?.[safeWindow] : undefined;
  const entries = currentPage ? toTableRows(currentPage.items) : NO_ENTRIES;
  const hasMore = currentPage?.has_more ?? false;
  const nextCursor = currentPage?.next_cursor ?? null;

  // Opaque cursor → page index, so Back lands on an already-loaded page from
  // cache and Next only pays for a fetch when the window reaches the tail.
  // Tokens are used as map keys only — never decoded, logged, or rendered.
  const cursorToPage = useMemo(() => {
    const map = new Map<string, number>();
    (pages ?? []).forEach((page, index) => {
      if (page.next_cursor) {
        map.set(page.next_cursor, index + 1);
      }
    });
    return map;
  }, [pages]);

  const handleCursor = useCallback(
    (cursor: string | null) => {
      if (cursor === null) {
        setWindowStart(0);
        return;
      }
      const target = cursorToPage.get(cursor);
      if (target !== undefined && target < pageCount) {
        setWindowStart(target);
        return;
      }
      void query.fetchNextPage().then(
        () => setWindowStart(Math.max(0, pageCount)),
        () => undefined,
      );
    },
    [cursorToPage, pageCount, query],
  );

  const handleLoadMore = useCallback(() => {
    if (nextCursor !== null) {
      handleCursor(nextCursor);
    }
  }, [handleCursor, nextCursor]);

  // The sealed bundle covers exactly the committed window; a count is stated
  // only once every page has landed (no fabricated totals on partial loads).
  const fullyLoaded =
    committed !== null &&
    pageCount > 0 &&
    (pages?.[pageCount - 1].has_more ?? true) === false;
  const entryCountEstimate = fullyLoaded ? auditEntriesFrom(query.data).length : null;

  const errorCopy = query.isError ? auditQueryErrorCopy(query.error) : null;
  const firstPageLoading = committed !== null && query.isLoading;
  const showInitialPrompt = committed === null;
  const showSkeleton = firstPageLoading && !query.isError;
  const showZeroResults =
    !firstPageLoading && !query.isError && committed !== null && entries.length === 0;

  const chips = committed !== null ? buildChips(committed) : [];

  // Remount key for the paginator: its Back stack belongs to one cursor space
  // and must not survive a filter change (documented parent contract).
  const paginatorKey = useMemo(() => JSON.stringify(committed ?? {}), [committed]);

  // Builder seed follows the applied set, so removing a chip re-seeds the form
  // (the builder's documented ownership boundary).
  const builderSeed = useMemo<AuditQueryFilters>(
    () => ({
      userId: committed?.userId ?? '',
      dateFrom: committed?.from ?? '',
      dateTo: committed?.to ?? '',
      actions:
        typeof committed?.action === 'string' && committed.action.length > 0
          ? (committed.action.split(',') as AuditQueryFilters['actions'])
          : [],
      resourceId: committed?.resourceId ?? '',
    }),
    [committed],
  );

  const openExport = useCallback((trigger: HTMLElement | null) => {
    setExportTrigger(trigger);
    setExportOpen(true);
  }, []);

  // Ctrl/⌘+E opens the sealed-export dialog — the efficiency shortcut for this
  // persona's terminal action, disclosed in the button title, not hidden lore.
  useEffect(() => {
    if (!canExportTrail) {
      return undefined;
    }
    const onKeyDown = (event: KeyboardEvent): void => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'e') {
        event.preventDefault();
        if (!exportOpen) {
          openExport(null);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [canExportTrail, exportOpen, openExport]);

  const closeHelpOnEscape = (event: ReactKeyboardEvent<HTMLElement>): void => {
    if (event.key === 'Escape' && helpOpen) {
      setHelpOpen(false);
    }
  };

  return (
    <section
      aria-labelledby="audit-log-heading"
      className="audit-page"
      style={PAGE_STYLE}
      onKeyDown={closeHelpOnEscape}
      onFocusOut={(event) => {
        if (
          helpOpen &&
          event.relatedTarget instanceof Node &&
          !event.currentTarget.contains(event.relatedTarget)
        ) {
          setHelpOpen(false);
        }
      }}
    >
      <Breadcrumbs
        items={[
          { label: 'Home', to: '/' },
          { label: 'Audit & Compliance', to: '/audit' },
          { label: 'Audit Log' },
        ]}
      />

      <header style={HEADER_STYLE}>
        <div style={HEADING_GROUP_STYLE}>
          <h1 id="audit-log-heading" style={TITLE_STYLE}>
            Audit Log
          </h1>
          <span className="audit-page__badge" style={BADGE_STYLE}>
            <LockIcon />
            Append-only · immutable
          </span>
        </div>
        <span style={HELP_WRAPPER_STYLE}>
          <button
            type="button"
            aria-expanded={helpOpen}
            aria-controls="audit-immutability-help"
            aria-label="What does immutable append-only mean?"
            className="audit-page__help-trigger"
            style={HELP_BUTTON_STYLE}
            onClick={() => setHelpOpen((open) => !open)}
          >
            ?
          </button>
          {helpOpen && (
            <span
              className="audit-page__help-popover"
              id="audit-immutability-help"
              role="note"
              style={HELP_POPOVER_STYLE}
            >
              {IMMUTABILITY_HELP}
            </span>
          )}
        </span>
      </header>

      {/* The search region stays mounted with the form: QueryBuilder owns the
          draft, chip edits (i.e. un-applying filters) live here. */}
      <div className="audit-page__query-bar" role="search" aria-label="Audit log query" style={QUERY_BAR_STYLE}>
        <QueryBuilder initial={builderSeed} onApply={handleApply} isSubmitting={query.isFetching} />
        {chips.length > 0 && (
          <ul
            aria-label="Applied filters"
            className="audit-page__chips"
            role="list"
            style={CHIPS_ROW_STYLE}
          >
            {chips.map((chip) => (
              <li
                key={chip.key}
                className={cx('audit-page__chip', `audit-page__chip--${chip.key}`)}
                style={CHIP_STYLE}
              >
                <span>{chip.label}</span>
                <button
                  type="button"
                  aria-label={`Remove filter: ${chip.label}`}
                  style={CHIP_REMOVE_STYLE}
                  onClick={() =>
                    chip.key === 'range' ? handleRemoveRange() : handleRemoveChip(chip.key)
                  }
                >
                  <span aria-hidden="true">×</span>
                </button>
              </li>
            ))}
            <li>
              <button
                type="button"
                className="audit-page__clear-filters"
                onClick={handleClearAll}
              >
                Clear all filters
              </button>
            </li>
          </ul>
        )}
      </div>

      {windowError !== null && (
        <p className="audit-page__window-error" role="alert" style={ALERT_STYLE}>
          {windowError}
        </p>
      )}

      {isPendingCommit && (
        <p className="audit-page__status" role="status" style={STATUS_STYLE}>
          Preparing query…
        </p>
      )}

      <div className="audit-page__table-region" style={TABLE_REGION_STYLE}>
        {showInitialPrompt ? (
          <EmptyState
            title="Query the immutable audit trail"
            description="Set a user, date range, action type, or resource ID and press Search. Entries cannot be modified or deleted — every record is hash-linked to its predecessor."
            action={{ label: 'Show the most recent entries', onClick: () => commit() }}
          />
        ) : showSkeleton ? (
          <div style={{ padding: 'var(--space-4, 16px)' }}>
            <SkeletonTable
              rows={SKELETON_ROWS}
              cols={SKELETON_COLS}
              header
              rowHeight={ROW_HEIGHT}
              srLabel="Loading audit entries"
            />
          </div>
        ) : showZeroResults ? (
          <EmptyState
            title="No entries match the current filters"
            description="Widen the date range, remove a filter, or verify the actor ID and search again."
            action={{ label: 'Clear all filters', onClick: handleClearAll }}
          />
        ) : (
          <div style={TABLE_SCROLL_STYLE}>
            <AuditTable
              entries={entries}
              onCopyContext={handleCopyContext}
              isLoading={false}
              isLoadingMore={query.isFetchingNextPage}
              hasMore={hasMore}
              onLoadMore={nextCursor !== null ? handleLoadMore : undefined}
              error={errorCopy}
              onRetry={() => void query.refetch()}
            />
          </div>
        )}
      </div>

      {committed !== null && !showSkeleton && (
        <CursorPaginator
          key={paginatorKey}
          hasMore={hasMore}
          label="Audit log pagination"
          loading={query.isFetching}
          nextCursor={nextCursor}
          onCursor={handleCursor}
          onPageSize={setPageSize}
          pageSize={pageSize}
          total={entryCountEstimate ?? undefined}
        />
      )}

      {canExportTrail && (
        <div className="audit-page__export-bar" style={EXPORT_BAR_STYLE}>
          <button
            type="button"
            className="audit-page__export"
            style={EXPORT_BUTTON_STYLE}
            title="Export a hash-chain verified trail for the current filters (Ctrl+E / ⌘+E)"
            onClick={(event: ReactMouseEvent<HTMLButtonElement>) => openExport(event.currentTarget)}
          >
            <ExportIcon />
            Export Sealed Trail
          </button>
        </div>
      )}

      {canExportTrail && (
        <ExportTrailDialog
          open={exportOpen}
          filters={committed ?? {}}
          entryCountEstimate={entryCountEstimate}
          returnFocusTo={exportTrigger}
          onClose={() => setExportOpen(false)}
        />
      )}

      {copyNotice !== null && (
        <div aria-live="polite" className="audit-page__toast" role="status" style={TOAST_STYLE}>
          {copyNotice}
        </div>
      )}
    </section>
  );
}

export default AuditLogPage;
