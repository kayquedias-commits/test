/**
 * Approver queue page (route `/approval`): the Controller's scan-and-open list
 * of artifacts pending review, server-sorted oldest-waiting-first. Read-only by
 * design — the decision itself belongs to the review workspace, so the only
 * action on this page is navigation.
 *
 * SECURITY: every string here originates from the API and is untrusted, so it
 * reaches the DOM only as a JSX text node, or in a `title`/`aria-label`
 * composed from fields already displayed — never `dangerouslySetInnerHTML`,
 * `innerHTML` or `v-html`. The only value interpolated into a URL is
 * `report_id`, gated behind an opaque-id allowlist and kept relative and
 * same-origin. Role gating is the route wrapper's job and the server stays
 * authoritative on permission: an unauthorized or expired-token response
 * surfaces as this page's error state, never as a fabricated empty queue.
 * Nothing is written to web storage and cursor tokens are never rendered.
 */

import { useCallback, useMemo, useState } from 'react';
import type { CSSProperties, ReactElement } from 'react';
import { Link } from 'react-router-dom';

import { usePendingQueue } from '@/api/hooks/useApproval';
import Breadcrumbs from '@/components/layout/Breadcrumbs';
import { Badge } from '@/components/ui/Badge';
import type { BadgeState } from '@/components/ui/Badge';
import { CursorPaginator } from '@/components/ui/CursorPaginator';
import { EmptyState } from '@/components/ui/EmptyState';
import { SkeletonTable } from '@/components/ui/SkeletonScreen';
import { formatRelativeUTC, parseUtc } from '@/utils/dates';
import type { ApprovalState } from '@/types/report';

const ROW_HEIGHT = 72;
const SKELETON_ROWS = 9;

// Same opaque-identifier shape the service layer accepts; enforced before the
// id reaches an href so a crafted value can't inject path segments.
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

const OVERDUE_HOURS = 24 * 7;

const LIFECYCLE_STATES: readonly ApprovalState[] = [
  'draft',
  'pending_review',
  'approved',
  'revision_required',
  'archived',
];

const FALLBACK_TITLE = 'We couldn’t load your approval queue';
const FALLBACK_DETAIL = 'Check your connection, then try again.';

const VISUALLY_HIDDEN: CSSProperties = {
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

const ROW_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-raised)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md)',
  boxSizing: 'border-box',
  color: 'inherit',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3)',
  minHeight: `${ROW_HEIGHT}px`,
  minWidth: 0,
  padding: 'var(--space-4)',
  textDecoration: 'none',
  transition:
    'background-color var(--transition-fast), border-color var(--transition-fast), transform var(--transition-fast)',
};

const IDENTITY_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-1)',
  minWidth: 0,
};

const PRIMARY_TEXT: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-base)',
  fontWeight: 'var(--font-medium)',
  lineHeight: 'var(--leading-tight)',
};

const MUTED_TEXT: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-normal)',
  lineHeight: 'var(--leading-normal)',
};

const ENTITY_TEXT: CSSProperties = {
  ...MUTED_TEXT,
  maxWidth: '40ch',
  minWidth: 0,
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
};

const CAPTION_TEXT: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-medium)',
};

// Overdue is carried by icon + words as well as color (WCAG 1.4.1).
const OVERDUE_TEXT: CSSProperties = {
  ...CAPTION_TEXT,
  alignItems: 'center',
  color: 'var(--color-danger)',
  display: 'inline-flex',
  gap: 'var(--space-1)',
};

const CHIP_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-full)',
  color: 'var(--color-ink-muted)',
  display: 'inline-flex',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-medium)',
  gap: 'var(--space-1)',
  padding: 'var(--space-1) var(--space-2)',
};

const NEW_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'inline-flex',
  gap: 'var(--space-1)',
};

const NEW_TEXT: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-semibold)',
};

const NEW_DOT_STYLE: CSSProperties = {
  background: 'var(--color-ink)',
  borderRadius: 'var(--radius-full)',
  display: 'inline-block',
  height: '8px',
  width: '8px',
};

const GHOST_BUTTON_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md)',
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-medium)',
  minHeight: 'var(--touch-target)',
  padding: 'var(--space-2) var(--space-4)',
};

const LIST_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-2)',
  listStyle: 'none',
  margin: 0,
  padding: 0,
};

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null ? (value as Record<string, unknown>) : {};
}

/** Non-empty trimmed string, else the caller's fallback — no `[object Object]` leakage. */
function textOf(value: unknown, fallback: string): string {
  return typeof value === 'string' && value.trim().length > 0 ? value : fallback;
}

const EMPTY_ITEMS: readonly unknown[] = [];

/**
 * Queue row after defensive normalization. `ReportSummary` is owned by the
 * service layer and not exported to features, and the wire is untrusted, so
 * every field is read off `unknown` with an explicit fallback rather than
 * trusted through a cast.
 */
interface QueueRowView {
  reportId: string;
  versionNo: number;
  state: BadgeState;
  reportType: string;
  entityName: string;
  periodLabel: string;
  generatedAtUtc: string;
}

function normalizeRow(raw: unknown): QueueRowView {
  const src = asRecord(raw);
  const period = asRecord(src.period);
  const entity = asRecord(src.entity);
  const rawState = src.lifecycle_state;
  const state: BadgeState =
    typeof rawState === 'string' && (LIFECYCLE_STATES as readonly string[]).includes(rawState)
      ? (rawState as ApprovalState)
      : 'unknown';
  const rawVersion = src.version_no;
  const versionNo =
    typeof rawVersion === 'number' && Number.isInteger(rawVersion) && rawVersion > 0
      ? rawVersion
      : 1;

  return {
    reportId: typeof src.report_id === 'string' ? src.report_id.trim() : '',
    versionNo,
    state,
    reportType: textOf(src.report_type, 'Report'),
    entityName: textOf(entity.name, 'Entity unavailable'),
    // Pre-formatted for humans by the backend: rendered as-is, never re-parsed
    // and never placed in a URL.
    periodLabel: textOf(period.label, '—'),
    generatedAtUtc: typeof src.generated_at_utc === 'string' ? src.generated_at_utc : '',
  };
}

/** Relative same-origin review path, or null when the id is not opaque. */
function approvalPath(reportId: string): string | null {
  return OPAQUE_ID_PATTERN.test(reportId) ? `/approval/${encodeURIComponent(reportId)}` : null;
}

/** Human-unit waiting text (`waiting 3 hrs`, `waiting 2 days 6 hrs`); never raw minutes. */
function waitingLabel(generatedAtUtc: string, nowMs: number): string {
  const time = parseUtc(generatedAtUtc).getTime();
  if (Number.isNaN(time)) {
    // Yields the em-dash sentinel for malformed input rather than NaN text.
    return formatRelativeUTC(generatedAtUtc, nowMs);
  }
  const hours = Math.floor(Math.max(0, nowMs - time) / 3_600_000);
  if (hours < 1) return 'waiting < 1 hr';
  if (hours < 24) return `waiting ${hours} hrs`;
  return `waiting ${Math.floor(hours / 24)} days ${hours % 24} hrs`;
}

function isOverdue(generatedAtUtc: string, nowMs: number): boolean {
  const time = parseUtc(generatedAtUtc).getTime();
  if (Number.isNaN(time)) return false;
  return nowMs - time >= OVERDUE_HOURS * 3_600_000;
}

function isNewSince(generatedAtUtc: string, lastSeenMs: number): boolean {
  if (!Number.isFinite(lastSeenMs)) return false;
  const time = parseUtc(generatedAtUtc).getTime();
  return !Number.isNaN(time) && time > lastSeenMs;
}

/** Lineage pill: `vN` with a cycle glyph, plus the plain-language cycle count. */
function LineageChip({ versionNo }: { versionNo: number }): ReactElement {
  const prior = versionNo - 1;
  const label =
    prior > 0
      ? `Version ${versionNo} — ${prior} prior ${prior === 1 ? 'revision' : 'revisions'} on this lineage`
      : 'Version 1 — first generation on this lineage';

  return (
    <span className="approval-queue__lineage" style={CHIP_STYLE} title={label}>
      {prior > 0 && (
        <svg
          aria-hidden="true"
          fill="none"
          focusable="false"
          height="14"
          stroke="currentColor"
          strokeLinecap="round"
          strokeLinejoin="round"
          strokeWidth="1.5"
          viewBox="0 0 24 24"
          width="14"
        >
          <polyline points="1 4 1 10 7 10" />
          <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
        </svg>
      )}
      <span aria-hidden="true">{`v${versionNo}`}</span>
      <span style={VISUALLY_HIDDEN}>{label}</span>
    </span>
  );
}

function ClockGlyph(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      fill="none"
      focusable="false"
      height="14"
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth="1.5"
      viewBox="0 0 24 24"
      width="14"
    >
      <circle cx="12" cy="12" r="10" />
      <polyline points="12 6 12 12 16 14" />
    </svg>
  );
}

function QueueRow({
  item,
  lastSeenMs,
  nowMs,
}: {
  item: QueueRowView;
  lastSeenMs: number;
  nowMs: number;
}): ReactElement {
  const href = approvalPath(item.reportId);
  const isNew = isNewSince(item.generatedAtUtc, lastSeenMs);
  const overdue = isOverdue(item.generatedAtUtc, nowMs);
  const waiting = waitingLabel(item.generatedAtUtc, nowMs);

  // The row's identity text is split across styled nodes, so the composed
  // accessible name lives on the link. It reuses only fields already visible —
  // no account codes, amounts, or transaction ids.
  const accessibleName = [
    item.reportType,
    item.entityName,
    item.periodLabel,
    `version ${item.versionNo}`,
    waiting,
    `status ${item.state.replace(/_/g, ' ')}`,
    isNew ? 'new since your last visit' : '',
  ]
    .filter(Boolean)
    .join(', ');

  const inner: ReactElement = (
    <>
      <span className="approval-queue__identity" style={IDENTITY_STYLE}>
        <span style={PRIMARY_TEXT}>{item.reportType}</span>
        <span className="approval-queue__entity" style={ENTITY_TEXT} title={item.entityName}>
          {item.entityName}
        </span>
      </span>
      <span
        className="approval-queue__period"
        style={{ ...MUTED_TEXT, minWidth: 0 }}
        title={item.periodLabel}
      >
        {item.periodLabel}
      </span>
      <LineageChip versionNo={item.versionNo} />
      <span className="approval-queue__waiting" style={overdue ? OVERDUE_TEXT : CAPTION_TEXT}>
        {overdue && <ClockGlyph />}
        {overdue && <span style={VISUALLY_HIDDEN}>Overdue: </span>}
        {waiting}
      </span>
      {isNew && (
        <span className="approval-queue__new" style={NEW_STYLE}>
          <span aria-hidden="true" style={NEW_DOT_STYLE} />
          <span style={NEW_TEXT}>New</span>
        </span>
      )}
      <span style={{ marginInlineStart: 'auto' }}>
        <Badge size="sm" state={item.state} />
      </span>
    </>
  );

  return (
    <li
      className="approval-queue__item"
      style={{ borderInlineStart: `3px solid ${isNew ? 'var(--color-ink)' : 'transparent'}` }}
    >
      {href === null ? (
        <div className="approval-queue__row approval-queue__row--inert" style={ROW_STYLE}>
          <span style={VISUALLY_HIDDEN}>
            This row’s report reference is invalid, so it cannot be opened. Contact your
            administrator.
          </span>
          {inner}
        </div>
      ) : (
        <Link aria-label={accessibleName} className="approval-queue__row" style={ROW_STYLE} to={href}>
          {inner}
        </Link>
      )}
    </li>
  );
}

function EmptyQueueIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      fill="none"
      focusable="false"
      height="72"
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth="3"
      viewBox="0 0 24 24"
      width="72"
    >
      <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
      <polyline points="22 4 12 14.01 9 11.01" />
    </svg>
  );
}

function AlertIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      color="var(--color-danger)"
      fill="none"
      focusable="false"
      height="48"
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth="1.5"
      viewBox="0 0 24 24"
      width="48"
    >
      <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
      <line x1="12" y1="9" x2="12" y2="13" />
      <line x1="12" y1="17" x2="12.01" y2="17" />
    </svg>
  );
}

/**
 * Envelope view of the queue result. Read with optional camelCase and
 * snake_case keys and defaulted on every field, so an envelope change in the
 * data layer degrades to an empty/error state instead of a runtime crash.
 */
interface QueueEnvelope {
  items?: unknown[];
  nextCursor?: string | null;
  next_cursor?: string | null;
  hasMore?: boolean;
  has_more?: boolean;
  total?: number;
  isLoading?: boolean;
  isFetching?: boolean;
  error?: unknown;
  refetch?: unknown;
}

interface QueueErrorView {
  title: string;
  detail: string;
  nextSteps: string[];
  correlationId?: string;
  retryAfterSeconds?: number;
}

/**
 * Error view for the alert region. Display fields already come from the hook's
 * vetted static error-copy table; only scalars are read and the opaque
 * correlation id is carried through as display-only reference text.
 */
function normalizeQueueError(raw: unknown): QueueErrorView | null {
  if (raw === null || raw === undefined) return null;
  const src = asRecord(raw);
  const rawSteps = src.nextSteps ?? src.next_steps;
  const nextSteps = Array.isArray(rawSteps)
    ? rawSteps.filter((step): step is string => typeof step === 'string' && step.trim().length > 0)
    : [];
  const retryAfter = src.retryAfterSeconds ?? src.retry_after_seconds;

  return {
    title: textOf(src.title, FALLBACK_TITLE),
    detail: textOf(src.detail, FALLBACK_DETAIL),
    nextSteps,
    correlationId:
      typeof src.correlationId === 'string' && src.correlationId.trim().length > 0
        ? src.correlationId.trim()
        : typeof src.correlation_id === 'string' && src.correlation_id.trim().length > 0
          ? src.correlation_id.trim()
          : undefined,
    retryAfterSeconds:
      typeof retryAfter === 'number' && Number.isFinite(retryAfter) && retryAfter > 0
        ? Math.ceil(retryAfter)
        : undefined,
  };
}

export interface ApprovalQueuePageProps {
  /** ISO-UTC instant the approver last opened the queue; drives the "new" marker only — never rendered. */
  lastSeenUtc?: string;
}

/**
 * Approver queue page: cursor-paged pending-review list with lifecycle badges,
 * version/lineage markers and waiting durations, each row a real link into the
 * review workspace. The list is never re-sorted client-side — oldest-waiting
 * first is the server's workflow decision. Decisions taken in the review
 * workspace invalidate this query, so rows disappear without a manual refresh.
 */
export default function ApprovalQueuePage({
  lastSeenUtc,
}: ApprovalQueuePageProps): ReactElement {
  // Page sizes mirror the paginator molecule's allow-list (25/50/100); the
  // selector stays shared rather than inventing a queue-only size, so the
  // control behaves identically on every paged list.
  const [pageSize, setPageSize] = useState<25 | 50 | 100>(25);
  // Opaque server token: echoed into the query params and passed back
  // untouched — never parsed, decoded, rendered or logged.
  const [cursor, setCursor] = useState<string | null>(null);

  const queue = usePendingQueue({ cursor, limit: pageSize });
  const view = queue as QueueEnvelope;

  // `utils/dates` owns no timers, so durations are computed once per mount;
  // returning from a review remounts the list and recomputes them.
  const nowMs = useMemo(() => Date.now(), []);
  const lastSeenMs = useMemo(() => {
    if (typeof lastSeenUtc !== 'string' || lastSeenUtc.length === 0) return Number.NaN;
    const parsed = parseUtc(lastSeenUtc).getTime();
    return Number.isNaN(parsed) ? Number.NaN : parsed;
  }, [lastSeenUtc]);

  const rawItems = Array.isArray(view.items) ? view.items : EMPTY_ITEMS;
  const rows = useMemo(() => rawItems.map(normalizeRow), [rawItems]);
  const total =
    typeof view.total === 'number' && Number.isFinite(view.total) && view.total >= 0
      ? Math.floor(view.total)
      : undefined;
  const hasMore = view.hasMore ?? view.has_more ?? false;
  const nextCursor =
    typeof view.nextCursor === 'string'
      ? view.nextCursor
      : typeof view.next_cursor === 'string'
        ? view.next_cursor
        : null;
  const isLoading = view.isLoading === true;
  const isFetching = view.isFetching === true;
  const error = normalizeQueueError(view.error);

  const handleRetry = useCallback(() => {
    if (typeof view.refetch === 'function') {
      void (view.refetch as () => unknown)();
    }
  }, [view.refetch]);

  // Never a fabricated total: without the server's count the copy states what
  // this page actually holds.
  const countText =
    total !== undefined
      ? `${total} ${total === 1 ? 'report' : 'reports'} awaiting your review`
      : `${rows.length} ${rows.length === 1 ? 'report' : 'reports'} on this page`;

  const showList = rows.length > 0;
  const showEmpty = !isLoading && !error && !showList;
  // Hidden when there is nothing to page: a "No results found" status beside the
  // empty-state panel would give the approver two competing messages.
  const showPaginator = showList || hasMore;

  return (
    <section
      aria-labelledby="approval-queue-heading"
      className="approval-queue"
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: 'var(--space-4)',
        marginInline: 'auto',
        maxWidth: 'var(--content-max-width)',
        padding: 'var(--space-4)',
        width: '100%',
      }}
    >
      <Breadcrumbs items={[{ label: 'Home', to: '/' }, { label: 'Approvals' }]} />

      <header
        style={{ alignItems: 'baseline', display: 'flex', flexWrap: 'wrap', gap: 'var(--space-3)' }}
      >
        <h1
          id="approval-queue-heading"
          style={{
            color: 'var(--color-ink)',
            fontSize: 'var(--text-2xl)',
            fontWeight: 'var(--font-bold)',
            lineHeight: 'var(--leading-tight)',
            margin: 0,
          }}
        >
          Approvals
        </h1>
        <p
          aria-live="polite"
          className="approval-queue__count"
          role="status"
          style={{ ...MUTED_TEXT, fontVariantNumeric: 'tabular-nums', margin: 0 }}
        >
          {countText}
        </p>
      </header>

      {/* Sort is server-fixed and oldest-first; stated rather than left implicit. */}
      <p className="approval-queue__sort-note" style={VISUALLY_HIDDEN}>
        Sorted by longest waiting first.
      </p>

      {error && !showList && (
        <div
          className="approval-queue__error"
          role="alert"
          style={{
            alignItems: 'center',
            border: '1px solid var(--color-border)',
            borderRadius: 'var(--radius-md)',
            display: 'flex',
            flexDirection: 'column',
            gap: 'var(--space-3)',
            padding: 'var(--space-8)',
            textAlign: 'center',
          }}
        >
          <AlertIcon />
          <strong style={{ color: 'var(--color-ink)', fontSize: 'var(--text-base)' }}>
            {error.title}
          </strong>
          <p style={{ ...MUTED_TEXT, margin: 0, maxWidth: 'var(--line-length)' }}>{error.detail}</p>
          {error.retryAfterSeconds !== undefined && (
            <p style={{ ...MUTED_TEXT, margin: 0 }}>
              {`The service is at peak load. Try again in ${error.retryAfterSeconds} seconds.`}
            </p>
          )}
          {error.nextSteps.length > 0 && (
            <ul
              style={{
                ...MUTED_TEXT,
                listStyle: 'none',
                margin: 0,
                padding: 0,
                textAlign: 'left',
              }}
            >
              {error.nextSteps.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ul>
          )}
          {/* Explicit retry only — never an auto-retry loop, which would keep
              hammering a rate-limited service. */}
          <button
            className="approval-queue__retry"
            disabled={isFetching}
            style={GHOST_BUTTON_STYLE}
            type="button"
            onClick={handleRetry}
          >
            {isFetching ? 'Retrying…' : 'Try again'}
          </button>
          {error.correlationId !== undefined && (
            <p style={VISUALLY_HIDDEN}>{`Reference: ${error.correlationId}`}</p>
          )}
        </div>
      )}

      {isLoading && (
        <SkeletonTable
          cols={3}
          header={false}
          rowHeight={ROW_HEIGHT}
          rows={SKELETON_ROWS}
          srLabel="Loading approval queue"
        />
      )}

      {showEmpty && (
        <div aria-live="polite" className="approval-queue__empty" role="status">
          <EmptyState
            action={
              <Link
                className="approval-queue__empty-cta"
                style={{
                  ...GHOST_BUTTON_STYLE,
                  display: 'inline-flex',
                  minWidth: 'var(--touch-target)',
                }}
                to="/reports"
              >
                View report history
              </Link>
            }
            description="All reports have been reviewed. You’re all caught up."
            icon={<EmptyQueueIcon />}
            title="Nothing pending"
          />
        </div>
      )}

      {showList && (
        <>
          {/* Partial failure keeps the visible rows: only the newer page failed. */}
          {error && (
            <p
              className="approval-queue__partial"
              role="status"
              style={{ ...MUTED_TEXT, color: 'var(--color-danger)', margin: 0 }}
            >
              Couldn’t refresh the queue. The results below are the last loaded page.
            </p>
          )}
          {/* role="list" survives the list-style reset, which strips list
              semantics in Safari. */}
          <ol
            aria-busy={isFetching ? true : undefined}
            aria-live="polite"
            className="approval-queue__list"
            role="list"
            style={LIST_STYLE}
          >
            {rows.map((row) => (
              // Version is part of the identity: a rejection produces a new
              // version on the same lineage and must not reuse the old row.
              <QueueRow
                key={`${row.reportId}:${row.versionNo}`}
                item={row}
                lastSeenMs={lastSeenMs}
                nowMs={nowMs}
              />
            ))}
          </ol>
        </>
      )}

      {showPaginator && (
        /* Distinct label from any other paginator on screen. A page-size change
           clears the local cursor, since every outstanding cursor belongs to the
           previous query's cursor space. */
        <CursorPaginator
          error={error && showList ? 'Could not load more results — try again.' : undefined}
          hasMore={hasMore}
          label="Approval queue pagination"
          loading={isFetching}
          nextCursor={nextCursor}
          pageSize={pageSize}
          onCursor={setCursor}
          onPageSize={(size) => {
            setPageSize(size);
            setCursor(null);
          }}
          total={total}
        />
      )}
    </section>
  );
}

export { ApprovalQueuePage };
