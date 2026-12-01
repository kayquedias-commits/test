/**
 * Report History route page: breadcrumbs + debounced filter bar + cursor-paged
 * generation records with lifecycle badges (Nielsen #6, recognition over
 * recall). Read-only surface — the only I/O is the canonical
 * `useReportSummaries` GET; there is no form submission, mutation, or POST here.
 *
 * Applied filters are the URL's search params and are re-validated against
 * opaque-id/slug/ISO-date allowlists on the way in AND on the way out, so a
 * crafted link can only ever select a filter, never inject markup or leak data.
 * Only opaque ids, type slugs and ISO date boundaries reach a URL — never
 * entity names, period labels or financial values (§6.10).
 *
 * Abort-on-supersede, 429 backoff, freshness fail-closed and session-expiry
 * suppression all belong to the hook; this page only renders that surface and
 * clears its own debounce timer on unmount so a stale token can never be used.
 */

import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, CSSProperties, ReactElement } from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { ReportQueryError, useReportSummaries } from '@/api/hooks/useReportQuery';
import type { ReportSummaryFilters } from '@/api/hooks/useReportQuery';
import Breadcrumbs from '@/components/layout/Breadcrumbs';
import { Badge } from '@/components/ui/Badge';
import { CursorPaginator } from '@/components/ui/CursorPaginator';
import { EmptyState } from '@/components/ui/EmptyState';
import { SkeletonTable } from '@/components/ui/SkeletonScreen';
import { StatusIndicator } from '@/components/ui/StatusIndicator';
import { formatRelativeUTC, formatTimestampUTC } from '@/utils/dates';

type HistoryRow = ReturnType<typeof useReportSummaries>['items'][number];

// Mirrors utils/pagination's allowlist; redeclared because this module's import
// surface excludes that file. Structural equality keeps CursorPaginator's
// `PageSize` prop satisfied.
const PAGE_SIZE_OPTIONS = [25, 50, 100] as const;
type PageSize = (typeof PAGE_SIZE_OPTIONS)[number];
const DEFAULT_PAGE_SIZE: PageSize = 50;

// Same opaque-id shape api/reports and useReportQuery enforce before use.
const OPAQUE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const REPORT_TYPE_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

// §6.6 debounce floor is 150 ms; 200 ms also keeps a fast typist inside the
// 200/min read budget without stacking queries.
const DEBOUNCE_MS = 200;

// Must equal the rendered row height — this is the CLS contract SkeletonTable
// documents for its `rowHeight`.
const ROW_HEIGHT = 56;

/**
 * Only display names seen in fetched rows are ever offered as autocomplete
 * suggestions, so entity text is never free-typed into the URL: an unmatched
 * term selects nothing and is rejected with inline copy instead. Bounded so a
 * long history cannot grow the option list without limit.
 */
const MAX_CATALOG_ENTRIES = 200;

interface HistoryFilters {
  entityId?: string;
  type?: string;
  from?: string;
  to?: string;
}

/** Returns the value only if it matches its allowlist; anything else is dropped, not repaired. */
function sanitizeParam(raw: string | null, pattern: RegExp): string | undefined {
  if (raw === null) return undefined;
  const value = raw.trim();
  return pattern.test(value) ? value : undefined;
}

/** Parses the URL into applied filters, discarding unknown, malformed or inverted values. */
function readHistoryFilters(params: URLSearchParams): HistoryFilters {
  const filters: HistoryFilters = {};
  const entityId = sanitizeParam(params.get('entity'), OPAQUE_ID_RE);
  const type = sanitizeParam(params.get('type'), REPORT_TYPE_RE);
  const from = sanitizeParam(params.get('from'), ISO_DATE_RE);
  const to = sanitizeParam(params.get('to'), ISO_DATE_RE);

  if (entityId !== undefined) filters.entityId = entityId;
  if (type !== undefined) filters.type = type;

  // An inverted pair is a crafted or stale link: drop both bounds rather than
  // forward a range the API must reject.
  if (from !== undefined && to !== undefined && from > to) return filters;
  if (from !== undefined) filters.from = from;
  if (to !== undefined) filters.to = to;
  return filters;
}

/** Serializes applied filters; only allowlisted keys exist, so no untrusted text reaches the URL. */
function filtersToParams(filters: HistoryFilters): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.entityId !== undefined) params.set('entity', filters.entityId);
  if (filters.type !== undefined) params.set('type', filters.type);
  if (filters.from !== undefined) params.set('from', filters.from);
  if (filters.to !== undefined) params.set('to', filters.to);
  return params;
}

function filterKeyOf(filters: HistoryFilters): string {
  return [filters.entityId ?? '', filters.type ?? '', filters.from ?? '', filters.to ?? ''].join('|');
}

/** Builds the detail path only for a well-formed opaque id; never a fallback href. */
function reportHref(reportId: string): string | null {
  return OPAQUE_ID_RE.test(reportId) ? `/reports/${encodeURIComponent(reportId)}` : null;
}

const PAGE_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6, 24px)',
  marginInline: 'auto',
  maxWidth: 'var(--content-max-width, 1280px)',
  padding: 'var(--space-6, 24px) var(--space-4, 16px)',
  width: '100%',
};

const FILTERS_STYLE: CSSProperties = {
  alignItems: 'flex-end',
  border: '1px solid var(--color-border, #e2e8f0)',
  borderRadius: 'var(--radius-md, 8px)',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
  padding: 'var(--space-4, 16px)',
};

const FIELD_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-1, 4px)',
  minWidth: 'min(100%, 220px)',
};

const CONTROL_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised, #fff)',
  border: '1px solid var(--color-ink-muted, #64748b)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-ink, #0f172a)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-tight, 1.25)',
  minHeight: 'var(--touch-target, 44px)',
  padding: '0 var(--space-3, 12px)',
  width: '100%',
};

const LABEL_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #64748b)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  lineHeight: 'var(--leading-tight, 1.25)',
};

const FIELD_ERROR_STYLE: CSSProperties = {
  color: 'var(--color-danger, #b91c1c)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
  width: '100%',
};

const BUTTON_STYLE: CSSProperties = {
  background: 'transparent',
  border: '1px solid var(--color-ink-muted, #64748b)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-ink, #0f172a)',
  cursor: 'pointer',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  minHeight: 'var(--touch-target, 44px)',
  padding: '0 var(--space-4, 16px)',
};

const CTA_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-primary, #2563eb)',
  border: '1px solid transparent',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-on-primary, #fff)',
  display: 'inline-flex',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-semibold, 600)',
  justifyContent: 'center',
  minHeight: 'var(--touch-target, 44px)',
  minWidth: 'var(--touch-target, 44px)',
  padding: '0 var(--space-5, 20px)',
  textDecoration: 'none',
};

const TEXT_LINK_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'var(--color-primary, #2563eb)',
  display: 'inline-flex',
  fontSize: 'var(--text-sm, 14px)',
  justifyContent: 'center',
  minHeight: 'var(--touch-target, 44px)',
};

const CHIPS_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
  listStyle: 'none',
  margin: 0,
  padding: 0,
};

const CHIP_STYLE: CSSProperties = {
  alignItems: 'center',
  alignSelf: 'center',
  background: 'var(--color-info-bg, #eff6ff)',
  border: '1px solid var(--color-border, #e2e8f0)',
  borderRadius: 'var(--radius-full, 9999px)',
  color: 'var(--color-ink, #0f172a)',
  display: 'flex',
  fontSize: 'var(--text-sm, 14px)',
  gap: 'var(--space-1, 4px)',
  lineHeight: 'var(--leading-tight, 1.25)',
  padding: 'var(--space-1, 4px) var(--space-2, 8px)',
};

// The glyph is small; the box itself carries the 44px touch floor while the
// pill stays compact, so the hit area does not depend on the chip's padding.
const CHIP_REMOVE_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'transparent',
  border: 'none',
  color: 'inherit',
  cursor: 'pointer',
  display: 'inline-flex',
  fontSize: 'var(--text-sm, 14px)',
  justifyContent: 'center',
  lineHeight: 1,
  margin: 0,
  minHeight: 'var(--touch-target, 44px)',
  minWidth: 'var(--touch-target, 44px)',
  padding: 0,
};

const STATUS_ROW_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'var(--color-ink-muted, #64748b)',
  display: 'flex',
  flexWrap: 'wrap',
  fontVariantNumeric: 'tabular-nums',
  fontSize: 'var(--text-sm, 14px)',
  gap: 'var(--space-3, 12px)',
  margin: 0,
  // Reserved line: the count ↔ "Filtering…" swap must not shift the list.
  minHeight: 'calc(var(--text-sm, 14px) * var(--leading-normal, 1.5))',
};

const LIST_STYLE: CSSProperties = {
  borderTop: '1px solid var(--color-border, #e2e8f0)',
  listStyle: 'none',
  margin: 0,
  padding: 0,
  transition: 'opacity var(--transition-base, 200ms ease-out)',
};

const ROW_ITEM_STYLE: CSSProperties = {
  borderBottom: '1px solid var(--color-border, #e2e8f0)',
  margin: 0,
};

const ROW_INNER_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'inherit',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
  minHeight: `${ROW_HEIGHT}px`,
  padding: 'var(--space-3, 12px) var(--space-2, 8px)',
  textDecoration: 'none',
};

const ROW_PRIMARY_STYLE: CSSProperties = {
  display: 'grid',
  gap: 'var(--space-1, 4px)',
  minWidth: 0,
};

const ROW_TYPE_STYLE: CSSProperties = {
  fontSize: 'var(--text-base, 16px)',
  fontWeight: 'var(--font-medium, 500)',
  lineHeight: 'var(--leading-normal, 1.5)',
  maxWidth: '45ch',
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
};

const ROW_ENTITY_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #64748b)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-tight, 1.25)',
  maxWidth: '45ch',
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
};

const ROW_META_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  fontVariantNumeric: 'tabular-nums',
  gap: 'var(--space-3, 12px)',
  marginInlineStart: 'auto',
  minWidth: 0,
};

const ROW_CAPTION_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #64748b)',
  fontSize: 'var(--text-sm, 14px)',
  lineHeight: 'var(--leading-tight, 1.25)',
  whiteSpace: 'nowrap',
};

const ALERT_STYLE: CSSProperties = {
  border: '1px solid var(--color-border, #e2e8f0)',
  borderLeft: '4px solid var(--color-danger, #dc2626)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-ink, #0f172a)',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-2, 8px)',
  padding: 'var(--space-4, 16px)',
};

const UNLINKED_CAPTION_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted, #64748b)',
  fontSize: 'var(--text-sm, 14px)',
  margin: 0,
};

/**
 * Pseudo-classes and `prefers-reduced-motion` are unreachable from inline
 * styles, so these rules ship with the component the way SkeletonScreen ships
 * its shimmer. Static literals only — no interpolation, so nothing
 * attacker-influenced can reach this stylesheet.
 */
const PAGE_CSS = `
.report-history__row {
  transition: background-color var(--transition-fast, 150ms ease-out);
}
.report-history__row:hover {
  background-color: var(--color-surface-hover, #f1f5f9);
}
.report-history__row:focus-visible {
  outline: 3px solid var(--color-primary, #2563eb);
  outline-offset: 2px;
}
.report-history__row:active {
  background-color: var(--color-surface-sunken, #e2e8f0);
}
.report-history__control:focus-visible,
.report-history__button:focus-visible,
.report-history__cta:focus-visible,
.report-history__chip-remove:focus-visible {
  outline: 3px solid var(--color-primary, #2563eb);
  outline-offset: 2px;
}
.report-history__text-link:focus-visible {
  outline: 2px solid var(--color-primary, #2563eb);
  outline-offset: 2px;
}
@media (max-width: 767px) {
  .report-history__meta {
    margin-inline-start: 0;
  }
}
@media (prefers-reduced-motion: reduce) {
  .report-history__row,
  .report-history__list {
    transition: none;
  }
}
`;

/**
 * Route page for recent generation records. Filtering is URL-driven so a shared
 * or bookmarked link reproduces the same view and browser Back behaves; the
 * entity field is a local, debounced draft that becomes a filter only once it
 * resolves to a known opaque entity id.
 */
export default function ReportHistoryPage(): ReactElement {
  const [searchParams, setSearchParams] = useSearchParams();
  const search = searchParams.toString();
  const applied = useMemo<HistoryFilters>(
    () => readHistoryFilters(new URLSearchParams(search)),
    [search],
  );
  const appliedKey = filterKeyOf(applied);

  const entityInputId = useId();
  const entityListId = useId();
  const entityErrorId = useId();
  const typeInputId = useId();
  const fromInputId = useId();
  const toInputId = useId();
  const periodErrorId = useId();

  const [pageSize, setPageSize] = useState<PageSize>(DEFAULT_PAGE_SIZE);
  const [cursor, setCursor] = useState<string | null>(null);
  const [entityQuery, setEntityQuery] = useState('');
  const [entityError, setEntityError] = useState<string | null>(null);
  const [periodError, setPeriodError] = useState<string | null>(null);
  const [debouncing, setDebouncing] = useState(false);
  const [catalogVersion, setCatalogVersion] = useState(0);

  const entityCatalog = useRef(new Map<string, string>());
  const typeCatalog = useRef(new Set<string>());
  const entityInputRef = useRef<HTMLInputElement | null>(null);
  const seededEntityRef = useRef(false);

  const summaries = useReportSummaries(
    {
      entityId: applied.entityId,
      type: applied.type,
      from: applied.from,
      to: applied.to,
    } satisfies ReportSummaryFilters,
    { cursor, limit: pageSize },
  );
  const {
    freshness,
    hasNextPage,
    isAuthExpired,
    isDegraded,
    isFetching,
    isForbidden,
    isPending,
    isPlaceholderData,
    isRateLimited,
    isStale,
    items,
    nextCursor,
    refetch,
    retryAfterSeconds,
  } = summaries;

  const queryError = summaries.error instanceof ReportQueryError ? summaries.error : null;

  // Latest applied filters for the debounced callback, without letting the
  // timer's dependency list churn on every render.
  const appliedRef = useRef(applied);
  appliedRef.current = applied;

  const applyFilters = useCallback(
    (next: HistoryFilters) => {
      // Re-validated on egress too: an internal bug cannot smuggle a value the
      // URL parser would have refused. replace:true keeps filter refinement out
      // of the Back stack, which belongs to navigation, not keystrokes.
      const validated = readHistoryFilters(filtersToParams(next));
      setSearchParams(filtersToParams(validated), { replace: true });
    },
    [setSearchParams],
  );

  // Accumulate display names/labels from fetched rows so chips and select
  // options can be labelled for ids that arrived on an earlier page.
  useEffect(() => {
    let changed = false;
    for (const row of items) {
      if (entityCatalog.current.size < MAX_CATALOG_ENTRIES && !entityCatalog.current.has(row.entity.id)) {
        entityCatalog.current.set(row.entity.id, row.entity.name);
        changed = true;
      }
      if (typeCatalog.current.size < MAX_CATALOG_ENTRIES && !typeCatalog.current.has(row.report_type)) {
        typeCatalog.current.add(row.report_type);
        changed = true;
      }
    }
    if (changed) setCatalogVersion((version) => version + 1);
  }, [items]);

  const appliedEntityName =
    applied.entityId === undefined ? '' : (entityCatalog.current.get(applied.entityId) ?? null);
  const appliedEntityRef = useRef<string | null>(null);
  appliedEntityRef.current = appliedEntityName;

  // Seed the draft once from a shared/bookmarked link, after the name is known.
  useEffect(() => {
    if (seededEntityRef.current) return;
    if (applied.entityId !== undefined && appliedEntityName) {
      setEntityQuery(appliedEntityName);
      seededEntityRef.current = true;
    }
  }, [applied.entityId, appliedEntityName, catalogVersion]);

  // Reset paging on any filter change: CursorPaginator holds a cursor stack
  // scoped to the previous query, and contract #2 requires a remount.
  useEffect(() => {
    setCursor(null);
  }, [appliedKey]);

  /**
   * Free text never becomes a filter directly: it must resolve to exactly one
   * catalogued entity name, otherwise the applied filters stay put and inline
   * copy states the next step.
   */
  const resolveEntity = useCallback(
    (term: string) => {
      const needle = term.trim().toLowerCase();
      if (needle === '') {
        setEntityError(null);
        applyFilters({ ...appliedRef.current, entityId: undefined });
        return;
      }
      for (const [id, name] of entityCatalog.current) {
        if (name.toLowerCase() === needle) {
          setEntityError(null);
          applyFilters({ ...appliedRef.current, entityId: id });
          return;
        }
      }
      setEntityError('Choose an entity from the suggestions to filter by entity.');
    },
    [applyFilters],
  );

  useEffect(() => {
    if (entityQuery === (appliedEntityRef.current ?? '')) {
      setDebouncing(false);
      return undefined;
    }
    setDebouncing(true);
    const timer = setTimeout(() => {
      setDebouncing(false);
      resolveEntity(entityQuery);
    }, DEBOUNCE_MS);
    // Covers supersede AND unmount: no timer may outlive this view to fire a
    // request against a rotated or lapsed token.
    return () => clearTimeout(timer);
  }, [entityQuery, resolveEntity]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key.toLowerCase() !== 'f' || !(event.ctrlKey || event.metaKey)) return;
      event.preventDefault();
      entityInputRef.current?.focus();
      entityInputRef.current?.select();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const typeOptions = useMemo(() => {
    const options = [...typeCatalog.current];
    if (applied.type !== undefined && !options.includes(applied.type)) options.push(applied.type);
    return options.sort();
  }, [applied.type, catalogVersion]);

  const clearFilters = useCallback(() => {
    setEntityQuery('');
    setEntityError(null);
    setPeriodError(null);
    setSearchParams(new URLSearchParams(), { replace: true });
    entityInputRef.current?.focus();
  }, [setSearchParams]);

  const removeFilter = useCallback(
    (key: keyof HistoryFilters) => {
      if (key === 'entityId') {
        setEntityQuery('');
        setEntityError(null);
      }
      if (key === 'from' || key === 'to') setPeriodError(null);
      applyFilters({ ...appliedRef.current, [key]: undefined });
    },
    [applyFilters],
  );

  const handleTypeChange = (event: ChangeEvent<HTMLSelectElement>): void => {
    const value = event.target.value;
    setPeriodError(null);
    applyFilters({ ...appliedRef.current, type: value === '' ? undefined : value });
  };

  const handleDateChange =
    (key: 'from' | 'to') =>
    (event: ChangeEvent<HTMLInputElement>): void => {
      const value = event.target.value;
      const next: HistoryFilters = { ...appliedRef.current, [key]: value === '' ? undefined : value };
      // Inline, sub-frame validation: an inverted range is never forwarded.
      if (next.from !== undefined && next.to !== undefined && next.from > next.to) {
        setPeriodError('Enter a start date on or before the end date.');
        return;
      }
      setPeriodError(null);
      applyFilters(next);
    };

  // Applied-filter chips are built here rather than with the shared FilterChips
  // molecule: that one is typed to FilterCriterion, whose dimension enum is
  // department/cost_center/account_range only, so it would label an entity or
  // date-range filter with the wrong financial dimension.
  const chips: Array<{ key: keyof HistoryFilters; label: string }> = [];
  if (applied.entityId !== undefined) {
    chips.push({
      key: 'entityId',
      label: `Entity: ${appliedEntityName ?? `Entity ${applied.entityId.slice(0, 8)}`}`,
    });
  }
  if (applied.type !== undefined) chips.push({ key: 'type', label: `Report type: ${applied.type}` });
  if (applied.from !== undefined) chips.push({ key: 'from', label: `Period start: ${applied.from}` });
  if (applied.to !== undefined) chips.push({ key: 'to', label: `Period end: ${applied.to}` });

  const hasFilters = chips.length > 0;
  const showEmpty = !isPending && !summaries.isError && items.length === 0;

  // Same report_id legitimately recurs across re-generation cycles, so the
  // version is part of the key.
  const rowKeyOf = (row: HistoryRow): string => `${row.report_id}:${row.version_no}`;

  const emptyPanel: ReactElement | null = showEmpty
    ? hasFilters
      ? (
          <EmptyState
            action={{ label: 'Clear all filters', onClick: clearFilters }}
            description="Broaden the period, or remove the entity and report-type filters."
            title="No reports match your filters"
          />
        )
      : (
          <EmptyState
            action={
              <Link className="report-history__cta" style={CTA_STYLE} to="/reports/new">
                Generate your first report
              </Link>
            }
            description="Every report you generate is listed here with its review status."
            title="No reports generated yet"
          >
            Or start from a governed preset —{' '}
            <Link className="report-history__text-link" style={TEXT_LINK_STYLE} to="/templates">
              browse report templates
            </Link>
            .
          </EmptyState>
        )
    : null;

  let errorBanner: ReactElement | null = null;
  if (queryError !== null) {
    const heading = isAuthExpired
      ? 'Your session has expired'
      : isForbidden
        ? 'You do not have access to this list'
        : queryError.title;
    const steps = isForbidden
      ? ['If you believe this is a mistake, contact your administrator.']
      : queryError.nextSteps;
    const autoRetrying = isRateLimited || queryError.isDegraded;
    errorBanner = (
      <section
        aria-labelledby="report-history-error"
        className="report-history__alert"
        role="alert"
        style={ALERT_STYLE}
      >
        <h2
          id="report-history-error"
          style={{
            fontSize: 'var(--text-base, 16px)',
            fontWeight: 'var(--font-semibold, 600)',
            lineHeight: 'var(--leading-tight, 1.25)',
            margin: 0,
          }}
        >
          {heading}
        </h2>
        <ul
          style={{
            color: 'var(--color-ink-muted, #64748b)',
            fontSize: 'var(--text-sm, 14px)',
            margin: 0,
            paddingInlineStart: 'var(--space-5, 20px)',
          }}
        >
          {autoRetrying && (
            <li>
              Retrying automatically
              {retryAfterSeconds !== undefined ? ` in about ${retryAfterSeconds}s` : ''} — repeated
              attempts extend the wait.
            </li>
          )}
          {steps.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ul>
        {queryError.correlationId !== undefined && (
          <p style={{ ...FIELD_ERROR_STYLE, color: 'var(--color-ink-muted, #64748b)' }}>
            Reference: {queryError.correlationId}
          </p>
        )}
        {queryError.retryable && (
          <button
            className="report-history__button"
            style={{ alignSelf: 'flex-start', ...BUTTON_STYLE }}
            type="button"
            onClick={() => {
              void refetch();
            }}
          >
            Retry
          </button>
        )}
      </section>
    );
  }

  return (
    <main className="report-history" style={PAGE_STYLE}>
      <style>{PAGE_CSS}</style>

      <Breadcrumbs items={[{ label: 'Reports', to: '/reports' }, { label: 'History' }]} />

      <header>
        <h1
          id="report-history-heading"
          style={{
            color: 'var(--color-ink, #0f172a)',
            fontSize: 'var(--text-2xl, 24px)',
            fontWeight: 'var(--font-bold, 700)',
            lineHeight: 'var(--leading-tight, 1.25)',
            margin: 0,
          }}
        >
          Report History
        </h1>
      </header>

      {items.length > 0 && (
        <StatusIndicator
          age={isStale ? items[0].generated_at_utc : undefined}
          degraded={isDegraded}
          freshness={freshness}
        />
      )}

      <section
        aria-labelledby="report-history-heading"
        style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}
      >
        <form
          aria-label="Filter reports"
          role="search"
          style={FILTERS_STYLE}
          onSubmit={(event) => event.preventDefault()}
        >
          <div style={FIELD_STYLE}>
            <label htmlFor={entityInputId} style={LABEL_STYLE}>
              Entity
            </label>
            <input
              aria-describedby={entityError !== null ? entityErrorId : undefined}
              aria-invalid={entityError !== null}
              autoComplete="off"
              className="report-history__control"
              id={entityInputId}
              list={entityListId}
              name="entity"
              placeholder="Start typing an entity name"
              ref={entityInputRef}
              style={CONTROL_STYLE}
              type="text"
              value={entityQuery}
              onChange={(event) => setEntityQuery(event.target.value)}
            />
            <datalist id={entityListId}>
              {[...entityCatalog.current].map(([id, name]) => (
                <option key={id} value={name} />
              ))}
            </datalist>
            {entityError !== null && (
              <p id={entityErrorId} style={FIELD_ERROR_STYLE}>
                {entityError}
              </p>
            )}
          </div>

          <div style={FIELD_STYLE}>
            <label htmlFor={typeInputId} style={LABEL_STYLE}>
              Report type
            </label>
            <select
              className="report-history__control"
              disabled={isFetching}
              id={typeInputId}
              name="type"
              style={CONTROL_STYLE}
              value={applied.type ?? ''}
              onChange={handleTypeChange}
            >
              <option value="">All report types</option>
              {typeOptions.map((option) => (
                <option key={option} value={option}>
                  {option}
                </option>
              ))}
            </select>
          </div>

          <div style={FIELD_STYLE}>
            <label htmlFor={fromInputId} style={LABEL_STYLE}>
              Period start
            </label>
            <input
              aria-describedby={periodError !== null ? periodErrorId : undefined}
              aria-invalid={periodError !== null}
              className="report-history__control"
              id={fromInputId}
              max={applied.to}
              name="from"
              style={CONTROL_STYLE}
              type="date"
              value={applied.from ?? ''}
              onChange={handleDateChange('from')}
            />
          </div>

          <div style={FIELD_STYLE}>
            <label htmlFor={toInputId} style={LABEL_STYLE}>
              Period end
            </label>
            <input
              aria-describedby={periodError !== null ? periodErrorId : undefined}
              aria-invalid={periodError !== null}
              className="report-history__control"
              id={toInputId}
              min={applied.from}
              name="to"
              style={CONTROL_STYLE}
              type="date"
              value={applied.to ?? ''}
              onChange={handleDateChange('to')}
            />
          </div>

          {hasFilters && (
            <button
              className="report-history__button"
              style={BUTTON_STYLE}
              type="button"
              onClick={clearFilters}
            >
              Clear all filters
            </button>
          )}

          <p id={periodErrorId} style={FIELD_ERROR_STYLE}>
            {periodError ?? ''}
          </p>
        </form>

        {hasFilters && (
          <ul
            aria-label="Applied filters"
            aria-live="polite"
            className="report-history__chips"
            role="list"
            style={CHIPS_STYLE}
          >
            {chips.map((chip) => (
              <li className="report-history__chip" key={chip.key} style={CHIP_STYLE}>
                <span>{chip.label}</span>
                <button
                  aria-label={`Remove filter ${chip.label}`}
                  className="report-history__chip-remove"
                  style={CHIP_REMOVE_STYLE}
                  type="button"
                  onClick={() => removeFilter(chip.key)}
                >
                  <span aria-hidden="true">&times;</span>
                </button>
              </li>
            ))}
          </ul>
        )}

        <p aria-live="polite" role="status" style={STATUS_ROW_STYLE}>
          {debouncing
            ? 'Filtering…'
            : items.length > 0
              ? `${items.length} ${items.length === 1 ? 'report' : 'reports'} on this page`
              : ''}
        </p>

        <section aria-busy={isFetching} aria-label="Report results" aria-live="polite">
          {isPending && (
            <SkeletonTable
              cols={4}
              rowHeight={ROW_HEIGHT}
              rows={pageSize}
              srLabel="Loading report history"
            />
          )}

          {!isPending && errorBanner !== null && (
            <div style={{ marginBottom: 'var(--space-3, 12px)' }}>{errorBanner}</div>
          )}

          {/* keepPreviousData keeps the prior page painted through a filter or
              cursor change; dimming it (opacity only) says "replacing" without
              flashing the whole region back to a skeleton. */}
          {!isPending && !showEmpty && (
            <ul
              className="report-history__list"
              role="list"
              style={{ ...LIST_STYLE, opacity: isPlaceholderData ? 0.4 : 1 }}
            >
              {items.map((row) => {
                const href = reportHref(row.report_id);
                const body = (
                  <>
                    <span style={ROW_PRIMARY_STYLE}>
                      <span style={ROW_TYPE_STYLE}>{row.report_type}</span>
                      <span style={ROW_ENTITY_STYLE}>{row.entity.name}</span>
                    </span>
                    <span className="report-history__meta" style={ROW_META_STYLE}>
                      <span style={ROW_CAPTION_STYLE} title={row.period.label}>
                        {row.period.label}
                      </span>
                      <Badge size="sm" state={row.lifecycle_state} />
                      <span style={ROW_CAPTION_STYLE}>v{row.version_no}</span>
                      <span style={ROW_CAPTION_STYLE} title={formatRelativeUTC(row.generated_at_utc)}>
                        {formatTimestampUTC(row.generated_at_utc)}
                      </span>
                    </span>
                  </>
                );

                return (
                  <li className="report-history__item" key={rowKeyOf(row)} style={ROW_ITEM_STYLE}>
                    {href === null ? (
                      <div style={{ ...ROW_INNER_STYLE, cursor: 'default' }}>
                        {body}
                        <span style={UNLINKED_CAPTION_STYLE}>This record cannot be opened.</span>
                      </div>
                    ) : (
                      <Link
                        className="report-history__row"
                        referrerPolicy="no-referrer"
                        style={ROW_INNER_STYLE}
                        to={href}
                      >
                        {body}
                      </Link>
                    )}
                  </li>
                );
              })}
            </ul>
          )}

          {showEmpty && emptyPanel}
        </section>

        <CursorPaginator
          error={items.length > 0 && queryError !== null ? queryError.title : undefined}
          hasMore={hasNextPage}
          key={appliedKey}
          label="Report history pagination"
          loading={isFetching}
          nextCursor={nextCursor}
          pageSize={pageSize}
          onCursor={setCursor}
          onPageSize={setPageSize}
        />
      </section>
    </main>
  );
}
