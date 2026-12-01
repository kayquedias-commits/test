/**
 * Immutable audit-entry table (molecule): the append-only result grid of the
 * audit workflow. Read-only by design — no selection, no bulk actions, no
 * edit/delete affordances exist anywhere in this subtree; the absence of
 * mutation controls is itself the immutability signal.
 *
 * Semantic contract (WCAG 2.1 AA, asserted in tests):
 * - one visible <caption>; every header is <th scope="col"> with `aria-sort`
 *   on the four server-sortable columns; the actor cell is <th scope="row">.
 * - hash digests truncate to `a3f2…9b1c`; the Tooltip exposes the full value.
 * - expanded rows are conditionally mounted (never display:none) and close
 *   on Escape with focus returned to the disclosure button.
 *
 * Presentation is class-owned (`audit-*` BEM grammar mirroring the Badge
 * atom's tone modifiers): ≥44px interactive targets, sticky header column,
 * skeleton shimmer on background-position, and prefers-reduced-motion
 * suppression all live in the stylesheet, not here.
 */

import { memo, useCallback, useId, useRef, useState } from 'react';
import type { KeyboardEvent as ReactKeyboardEvent, ReactElement, ReactNode } from 'react';

import { Tooltip } from '../../components/ui/Tooltip';
import { announce } from '../../utils/a11y';
import { formatTimestampUTC } from '../../utils/dates';

/** Known audit event categories. The wire may carry values not yet listed. */
export type AuditAction =
  | 'generate_report'
  | 'approve_report'
  | 'reject_report'
  | 'export_report'
  | 'view_report'
  | 'permission_change'
  | 'login'
  | 'role_assignment';

/** Terminal states of an audited event, mirrored from the audit-log DTO. */
export type AuditOutcome = 'succeeded' | 'failed' | 'pending' | 'denied' | 'cancelled';

/**
 * One append-only audit-log record as returned by GET /api/v1/audit-logs.
 * Field names mirror backend Pydantic DTOs (snake_case) literally; any
 * conversion happens client-side, never here.
 */
export interface AuditEntry {
  /** Opaque identifier (UUIDv4/ULID). React key — never the array index. */
  id: string;
  timestamp_utc: string;
  /** PII-bearing identifier. Render only on Admin/Compliance role-gated surfaces. */
  actor_id: string;
  /** UNTRUSTED server text. Render via framework escaping only. Never innerHTML. */
  actor_name: string;
  /** UNTRUSTED server text (role name). Render as text only. */
  actor_role: string;
  /** Wire value; match against ACTION_CONFIG, fall back to a static label. */
  action: string;
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URLs. */
  resource_id?: string | null;
  /**
   * Server-provided navigation link for the target resource. Validated
   * against a relative-`/` or `https:` whitelist before reaching `href`.
   */
  resource_link?: string | null;
  outcome: string;
  /** SHA-256 hex of the preceding entry; null for the genesis entry. */
  prev_hash?: string | null;
  /** SHA-256 hex of this entry; the chain-continuity anchor. */
  entry_hash: string;
  /** Opaque token (UUIDv4/ULID). The only string the copy affordance writes. */
  correlation_id: string;
  /**
   * Server-redacted payload metadata. Rendered only via
   * JSON.stringify into a JSX text node; never logged, never an HTML sink.
   */
  payload?: Record<string, string | number | boolean | null> | null;
}

export type AuditSortKey = 'timestamp_utc' | 'actor_name' | 'action' | 'outcome';
export type SortDirection = 'ascending' | 'descending' | 'none';

export interface AuditSortState {
  key: AuditSortKey;
  direction: SortDirection;
}

export interface AuditTableProps {
  entries: AuditEntry[];
  /**
   * Fired after a successful clipboard write of an entry's correlation id
   * (the parent may toast or attach it to a support ticket).
   */
  onCopyContext?: (correlationId: string, entryId: string) => void;
  /** Active server-side sort. Omit for a pure read-only display (no sort buttons). */
  sort?: AuditSortState;
  /** Requested sort change; the parent refetches — this component never sorts locally. */
  onSortChange?: (next: AuditSortState) => void;
  /** Initial fetch: five skeleton rows replace the body. */
  isLoading?: boolean;
  /** Pagination fetch: three skeleton rows append below the loaded entries. */
  isLoadingMore?: boolean;
  hasMore?: boolean;
  /** Explicit "load more" handler — a button, not auto-scroll, so keyboard focus never jumps. */
  onLoadMore?: () => void;
  /** Display-safe error copy (never a raw API problem body — same rule as `announce`). */
  error?: string | null;
  onRetry?: () => void;
}

const NULL_SENTINEL = '\u2014';
const COLUMN_COUNT = 8;
const INITIAL_SKELETON_ROWS = 5;
const MORE_SKELETON_ROWS = 3;

// SHA-256/SHA-512 hex only — malformed digests render the sentinel, never raw server bytes.
const HEX_DIGEST = /^[0-9a-f]{16,128}$/i;
// Single leading slash blocks protocol-relative `//host` bypasses (CWE-79 link hijack).
const RELATIVE_LINK = /^\/(?!\/)[A-Za-z0-9._~%/=-]{0,200}$/;
const ABSOLUTE_LINK = /^https:\/\/[^\s"'<>\\]+$/i;
const OPAQUE_ID = /^[0-9a-f][0-9a-f-]{6,35}$/i;

/** Stroke-only decorative icon shell; the sibling label span carries the accessible name. */
function ChipIcon({ children }: { children: ReactNode }): ReactElement {
  return (
    <svg
      className="audit-chip__icon"
      viewBox="0 0 24 24"
      width="14"
      height="14"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {children}
    </svg>
  );
}

interface ChipConfig {
  label: string;
  /** Semantic tone → static modifier class only; never a server-supplied color. */
  tone: 'neutral' | 'info' | 'success' | 'warning' | 'error';
  icon: ReactNode;
}

/**
 * Action → { label, icon }: the one place audit actions get human copy.
 * Unknown wire values fall back to DEFAULT_ACTION so a widened backend enum
 * renders "Other Event", never a blank cell or a raw snake_case token.
 */
const ACTION_CONFIG: Readonly<Record<string, ChipConfig>> = Object.freeze({
  generate_report: {
    label: 'Generate Report',
    tone: 'info',
    icon: (
      <ChipIcon>
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
        <polyline points="14 2 14 8 20 8" />
        <line x1="12" y1="18" x2="12" y2="12" />
        <line x1="9" y1="15" x2="15" y2="15" />
      </ChipIcon>
    ),
  },
  approve_report: {
    label: 'Approve',
    tone: 'success',
    icon: (
      <ChipIcon>
        <polyline points="20 6 9 17 4 12" />
      </ChipIcon>
    ),
  },
  reject_report: {
    label: 'Reject',
    tone: 'error',
    icon: (
      <ChipIcon>
        <circle cx="12" cy="12" r="10" />
        <line x1="15" y1="9" x2="9" y2="15" />
        <line x1="9" y1="9" x2="15" y2="15" />
      </ChipIcon>
    ),
  },
  export_report: {
    label: 'Export',
    tone: 'info',
    icon: (
      <ChipIcon>
        <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
        <polyline points="7 10 12 15 17 10" />
        <line x1="12" y1="15" x2="12" y2="3" />
      </ChipIcon>
    ),
  },
  view_report: {
    label: 'Access',
    tone: 'neutral',
    icon: (
      <ChipIcon>
        <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
        <circle cx="12" cy="12" r="3" />
      </ChipIcon>
    ),
  },
  permission_change: {
    label: 'Permission Change',
    tone: 'warning',
    icon: (
      <ChipIcon>
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      </ChipIcon>
    ),
  },
  login: {
    label: 'Login',
    tone: 'neutral',
    icon: (
      <ChipIcon>
        <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4" />
        <polyline points="10 17 15 12 10 7" />
        <line x1="15" y1="12" x2="3" y2="12" />
      </ChipIcon>
    ),
  },
  role_assignment: {
    label: 'Role Assignment',
    tone: 'warning',
    icon: (
      <ChipIcon>
        <path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2" />
        <circle cx="8.5" cy="7" r="4" />
        <polyline points="17 11 19 13 23 9" />
      </ChipIcon>
    ),
  },
});

const DEFAULT_ACTION: ChipConfig = Object.freeze({
  label: 'Other Event',
  tone: 'neutral',
  icon: (
    <ChipIcon>
      <circle cx="12" cy="12" r="10" />
      <line x1="12" y1="8" x2="12" y2="12" />
      <line x1="12" y1="16" x2="12.01" y2="16" />
    </ChipIcon>
  ),
});

/** Outcome → { label, tone, icon }. Icon + text always present; tone never carries meaning alone. */
const OUTCOME_CONFIG: Readonly<Record<string, ChipConfig>> = Object.freeze({
  succeeded: {
    label: 'Success',
    tone: 'success',
    icon: (
      <ChipIcon>
        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
        <polyline points="22 4 12 14.01 9 11.01" />
      </ChipIcon>
    ),
  },
  failed: {
    label: 'Failure',
    tone: 'error',
    icon: (
      <ChipIcon>
        <circle cx="12" cy="12" r="10" />
        <line x1="15" y1="9" x2="9" y2="15" />
        <line x1="9" y1="9" x2="15" y2="15" />
      </ChipIcon>
    ),
  },
  pending: {
    label: 'Pending',
    tone: 'info',
    icon: (
      <ChipIcon>
        <circle cx="12" cy="12" r="10" />
        <polyline points="12 6 12 12 16 14" />
      </ChipIcon>
    ),
  },
  denied: {
    label: 'Denied',
    tone: 'warning',
    icon: (
      <ChipIcon>
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        <line x1="9" y1="12" x2="15" y2="12" />
      </ChipIcon>
    ),
  },
  cancelled: {
    label: 'Cancelled',
    tone: 'neutral',
    icon: (
      <ChipIcon>
        <polyline points="1 4 1 10 7 10" />
        <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
      </ChipIcon>
    ),
  },
});

const DEFAULT_OUTCOME: ChipConfig = Object.freeze({
  label: 'Unknown',
  tone: 'neutral',
  icon: DEFAULT_ACTION.icon,
});

function CopyIcon(): ReactElement {
  return (
    <svg
      className="audit-copy__icon"
      viewBox="0 0 24 24"
      width="16"
      height="16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
    </svg>
  );
}

function ChevronIcon(): ReactElement {
  return (
    <svg
      className="audit-disclosure__chevron"
      viewBox="0 0 24 24"
      width="16"
      height="16"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <polyline points="9 18 15 12 9 6" />
    </svg>
  );
}

/**
 * Static sentinel for absent fields — never a blank cell, never "undefined".
 * The em dash is decorative to AT; the sr-only text states what is missing
 * (aria-label on a plain span is unreliable across screen readers).
 */
function MissingValue({ context }: { context: string }): ReactElement {
  return (
    <span className="audit-missing">
      <span aria-hidden="true">{NULL_SENTINEL}</span>
      <span className="sr-only">{context} not recorded</span>
    </span>
  );
}

/** `a3f2…9b1c` display form; malformed digests degrade to null so callers show the sentinel. */
function truncateDigest(hash: string | null | undefined): string | null {
  if (typeof hash !== 'string' || !HEX_DIGEST.test(hash)) {
    return null;
  }
  return `${hash.slice(0, 6)}\u2026${hash.slice(-4)}`;
}

/**
 * Whitelisted href for the resource link: a relative in-app path or an https:
 * absolute link survives; `javascript:`, `data:`, and protocol-relative URLs
 * render as plain text instead (CWE-79 link-hijack variant).
 */
function safeResourceHref(entry: AuditEntry): string | undefined {
  const link = entry.resource_link;
  if (typeof link === 'string' && link.length > 0) {
    return RELATIVE_LINK.test(link) || ABSOLUTE_LINK.test(link) ? link : undefined;
  }
  const id = entry.resource_id;
  if (typeof id === 'string' && OPAQUE_ID.test(id)) {
    return `/audit/resource/${id}`;
  }
  return undefined;
}

/**
 * Clipboard single-string write with aria-live confirmation. Only
 * correlation ids and hash digests ever reach this — never payloads, actor
 * names, or concatenated entry blobs.
 */
async function copyToClipboard(text: string, successMessage: string): Promise<boolean> {
  try {
    if (!navigator.clipboard) {
      throw new Error('clipboard unavailable');
    }
    await navigator.clipboard.writeText(text);
    announce(successMessage, 'polite');
    return true;
  } catch {
    announce('Copy failed. Select the value and copy it manually.', 'assertive');
    return false;
  }
}

interface DigestCellProps {
  /** 'previous' | 'entry' — selects the chain-continuity wording in labels. */
  kind: 'previous' | 'entry';
  hash: string | null | undefined;
  entryId: string;
}

/**
 * Hash-chain cell: truncated monospace digest, full value in a keyboard-
 * reachable Tooltip (focus opens it via the atom's non-element trigger), and a
 * dedicated copy button writing only the hex string.
 */
const DigestCell = memo(function DigestCell({
  kind,
  hash,
  entryId,
}: DigestCellProps): ReactElement {
  const tooltipBaseId = useId();
  const truncated = truncateDigest(hash);

  if (truncated === null) {
    return (
      <span className="audit-digest audit-digest--missing">
        <MissingValue
          context={kind === 'previous' ? 'Previous hash' : 'Entry hash'}
        />
      </span>
    );
  }

  const fullHash = hash as string;
  const successCopy =
    kind === 'previous'
      ? 'Previous hash copied to clipboard.'
      : 'Entry hash copied to clipboard.';

  return (
    <span className="audit-digest-cell">
      {kind === 'entry' && (
        <span className="audit-digest-chain" aria-hidden="true">
          {'\u2192'}
        </span>
      )}
      <Tooltip
        id={`${tooltipBaseId}-digest-${kind}`}
        placement="bottom"
        content={
          kind === 'previous'
            ? `Previous entry hash: ${fullHash}`
            : `This entry hash: ${fullHash}`
        }
      >
        {truncated}
      </Tooltip>
      <button
        type="button"
        className="audit-copy"
        aria-label={`Copy ${kind} hash for entry ${entryId}`}
        onClick={() => {
          void copyToClipboard(fullHash, successCopy);
        }}
      >
        <CopyIcon />
      </button>
    </span>
  );
});

interface AuditRowProps {
  entry: AuditEntry;
  onCopyContext?: (correlationId: string, entryId: string) => void;
}

/**
 * One audit record rendered as a main row plus an optional inline detail row.
 * Memoized with the default shallow comparator: identity of the `entry`
 * object (keyed by server id upstream) is the re-render signal.
 */
const AuditRow = memo(function AuditRow({
  entry,
  onCopyContext,
}: AuditRowProps): ReactElement {
  const detailId = useId();
  const disclosureId = useId();
  const disclosureRef = useRef<HTMLButtonElement | null>(null);
  const [expanded, setExpanded] = useState(false);

  const action = ACTION_CONFIG[entry.action] ?? DEFAULT_ACTION;
  const outcome = OUTCOME_CONFIG[entry.outcome] ?? DEFAULT_OUTCOME;

  const handleToggle = useCallback(() => {
    setExpanded((current) => !current);
  }, []);

  // Non-modal disclosure: Escape collapses in place and hands focus back to
  // the trigger (stopPropagation so an ancestor dialog is not closed too).
  const handleDetailKeyDown = useCallback(
    (event: ReactKeyboardEvent<HTMLDivElement>) => {
      if (event.key === 'Escape') {
        event.stopPropagation();
        setExpanded(false);
        disclosureRef.current?.focus();
      }
    },
    [],
  );

  const handleCopyCorrelation = useCallback(async () => {
    const copied = await copyToClipboard(
      entry.correlation_id,
      'Correlation ID copied to clipboard.',
    );
    if (copied) {
      onCopyContext?.(entry.correlation_id, entry.id);
    }
  }, [entry.correlation_id, entry.id, onCopyContext]);

  const href = safeResourceHref(entry);
  const resourceLabel =
    typeof entry.resource_id === 'string' && entry.resource_id.length > 0
      ? entry.resource_id
      : null;
  const payloadText =
    entry.payload && Object.keys(entry.payload).length > 0
      ? JSON.stringify(entry.payload, null, 2)
      : null;
  const actorName =
    typeof entry.actor_name === 'string' && entry.actor_name.trim().length > 0
      ? entry.actor_name
      : null;
  const actorRole =
    typeof entry.actor_role === 'string' && entry.actor_role.trim().length > 0
      ? entry.actor_role
      : null;

  return (
    <>
      <tr className="audit-row">
        <td className="audit-cell audit-cell--timestamp">
          <time dateTime={entry.timestamp_utc}>
            {formatTimestampUTC(entry.timestamp_utc)}
          </time>
        </td>
        <th scope="row" className="audit-cell audit-cell--actor">
          {actorName === null ? (
            <MissingValue context="Actor" />
          ) : (
            <>
              <span className="audit-actor-name">{actorName}</span>
              {actorRole !== null && (
                <span className="audit-actor-role">{actorRole}</span>
              )}
            </>
          )}
        </th>
        <td className="audit-cell audit-cell--action">
          <span className={`audit-chip audit-chip--${action.tone}`}>
            {action.icon}
            <span className="audit-chip__label">{action.label}</span>
          </span>
        </td>
        <td className="audit-cell audit-cell--resource">
          {resourceLabel === null ? (
            <MissingValue context="Resource" />
          ) : href === undefined ? (
            <span className="audit-resource">{resourceLabel}</span>
          ) : (
            <a
              className="audit-resource-link"
              href={href}
              {...(href.startsWith('/') ? {} : { rel: 'noreferrer' })}
            >
              {resourceLabel}
            </a>
          )}
        </td>
        <td
          className="audit-cell audit-cell--outcome"
          aria-label={`Outcome: ${outcome.label}`}
        >
          <span className={`audit-chip audit-chip--${outcome.tone}`}>
            {outcome.icon}
            <span className="audit-chip__label">{outcome.label}</span>
          </span>
        </td>
        <td className="audit-cell audit-cell--digest">
          <DigestCell kind="previous" hash={entry.prev_hash} entryId={entry.id} />
        </td>
        <td className="audit-cell audit-cell--digest">
          <DigestCell kind="entry" hash={entry.entry_hash} entryId={entry.id} />
        </td>
        <td className="audit-cell audit-cell--disclosure">
          <button
            type="button"
            className="audit-disclosure"
            id={disclosureId}
            ref={disclosureRef}
            aria-expanded={expanded}
            aria-controls={detailId}
            onClick={handleToggle}
          >
            <ChevronIcon />
            <span className="sr-only">
              {expanded ? 'Hide details for' : 'View details for'} audit entry
            </span>
          </button>
        </td>
      </tr>
      {expanded && (
        <tr className="audit-detail-row">
          <td className="audit-cell audit-cell--detail" colSpan={COLUMN_COUNT}>
            <div
              id={detailId}
              role="region"
              aria-labelledby={disclosureId}
              className="audit-detail"
              onKeyDown={handleDetailKeyDown}
            >
              <p className="audit-detail__heading">Event payload</p>
              <pre className="audit-payload">{payloadText ?? NULL_SENTINEL}</pre>
              <div className="audit-correlation">
                <span className="audit-correlation__label">Correlation ID</span>
                <code className="audit-correlation__value">
                  {entry.correlation_id}
                </code>
                <button
                  type="button"
                  className="audit-copy audit-copy--correlation"
                  aria-label="Copy correlation ID for this audit entry"
                  onClick={() => {
                    void handleCopyCorrelation();
                  }}
                >
                  <CopyIcon />
                  <span className="sr-only">Copy</span>
                </button>
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
});

function AuditSkeletonRow(): ReactElement {
  return (
    <tr className="audit-skeleton-row" aria-hidden="true">
      {Array.from({ length: COLUMN_COUNT }, (_, column) => (
        <td key={column} className="audit-cell">
          <span className="audit-skeleton" />
        </td>
      ))}
    </tr>
  );
}

interface SortableHeaderProps {
  columnKey: AuditSortKey;
  label: string;
  sort?: AuditSortState;
  onSortChange?: (next: AuditSortState) => void;
}

/**
 * Sortable <th scope="col"> with aria-sort on the header cell and a full-height
 * button trigger. Cycling is none → ascending → descending → none; the parent
 * owns the actual re-sort (server-side) via onSortChange.
 */
function SortableHeader({
  columnKey,
  label,
  sort,
  onSortChange,
}: SortableHeaderProps): ReactElement {
  const direction: SortDirection =
    sort !== undefined && sort.key === columnKey ? sort.direction : 'none';

  const handleSort = (): void => {
    if (!onSortChange) {
      return;
    }
    const next: SortDirection =
      direction === 'none'
        ? 'ascending'
        : direction === 'ascending'
          ? 'descending'
          : 'none';
    onSortChange({ key: columnKey, direction: next });
    const directionCopy =
      next === 'ascending'
        ? 'ascending'
        : next === 'descending'
          ? 'descending'
          : 'no particular order';
    announce(`Sorted by ${label}, ${directionCopy}.`, 'polite');
  };

  return (
    <th
      scope="col"
      className={`audit-th audit-th--${columnKey}`}
      aria-sort={direction}
    >
      {onSortChange ? (
        <button
          type="button"
          className="audit-sort"
          onClick={handleSort}
          aria-label={`Sort by ${label}, currently ${
            direction === 'none'
              ? 'not sorted'
              : direction === 'ascending'
                ? 'ascending'
                : 'descending'
          }`}
        >
          <span className="audit-sort__label">{label}</span>
          <svg
            className={`audit-sort__indicator audit-sort__indicator--${direction}`}
            viewBox="0 0 24 24"
            width="12"
            height="12"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
            focusable="false"
          >
            <polyline points="18 15 12 9 6 15" />
          </svg>
        </button>
      ) : (
        <span className="audit-th__label">{label}</span>
      )}
    </th>
  );
}

function PlainHeader({ label }: { label: string }): ReactElement {
  return (
    <th scope="col" className="audit-th">
      <span className="audit-th__label">{label}</span>
    </th>
  );
}

/**
 * The result grid of the audit-log query workflow. Presentational-only: sort
 * state, pagination, and data ownership live in the parent container.
 */
export function AuditTable({
  entries,
  onCopyContext,
  sort,
  onSortChange,
  isLoading = false,
  isLoadingMore = false,
  hasMore = false,
  onLoadMore,
  error = null,
  onRetry,
}: AuditTableProps): ReactElement {
  const captionId = useId();

  return (
    <div className="audit-table-wrapper">
      <table className="audit-table" aria-busy={isLoading || isLoadingMore}>
        <caption className="audit-table__caption" id={captionId}>
          Financial Report Audit Trail — Append-Only Record. Entries cannot be
          modified or deleted.
        </caption>
        <thead>
          <tr>
            <SortableHeader
              columnKey="timestamp_utc"
              label="Timestamp"
              sort={sort}
              onSortChange={onSortChange}
            />
            <SortableHeader
              columnKey="actor_name"
              label="Actor / Role"
              sort={sort}
              onSortChange={onSortChange}
            />
            <SortableHeader
              columnKey="action"
              label="Action"
              sort={sort}
              onSortChange={onSortChange}
            />
            <PlainHeader label="Resource" />
            <SortableHeader
              columnKey="outcome"
              label="Outcome"
              sort={sort}
              onSortChange={onSortChange}
            />
            <PlainHeader label="Prev Hash" />
            <PlainHeader label="Entry Hash" />
            <th scope="col" className="audit-th audit-th--details">
              <Tooltip
                id={`${captionId}-chain-help`}
                showHelpIcon
                content="Hash-chain links verify each entry against its predecessor. Entries are immutable — use Copy Correlation ID to reference an event in support tickets."
              >
                Details
              </Tooltip>
            </th>
          </tr>
        </thead>
        <tbody>
          {error !== null && error.length > 0 ? (
            <tr className="audit-error-row">
              <td className="audit-cell audit-cell--status" colSpan={COLUMN_COUNT}>
                <span role="alert" className="audit-error">
                  {error}
                </span>
                {onRetry && (
                  <button type="button" className="audit-retry" onClick={onRetry}>
                    Retry
                  </button>
                )}
              </td>
            </tr>
          ) : isLoading ? (
            Array.from({ length: INITIAL_SKELETON_ROWS }, (_, row) => (
              <AuditSkeletonRow key={`initial-${row}`} />
            ))
          ) : entries.length === 0 ? (
            <tr className="audit-empty-row">
              <td
                className="audit-cell audit-cell--status"
                colSpan={COLUMN_COUNT}
                aria-label="No audit entries found"
              >
                <p className="audit-empty__title">
                  No audit entries match the selected criteria.
                </p>
                <p className="audit-empty__hint">
                  Try widening the date range or clearing filters.
                </p>
              </td>
            </tr>
          ) : (
            entries.map((entry) => (
              <AuditRow key={entry.id} entry={entry} onCopyContext={onCopyContext} />
            ))
          )}
          {isLoadingMore &&
            Array.from({ length: MORE_SKELETON_ROWS }, (_, row) => (
              <AuditSkeletonRow key={`more-${row}`} />
            ))}
        </tbody>
        {hasMore && (
          <tfoot>
            <tr className="audit-foot-row">
              <td className="audit-cell audit-cell--foot" colSpan={COLUMN_COUNT}>
                {onLoadMore && (
                  <button
                    type="button"
                    className="audit-load-more"
                    onClick={onLoadMore}
                    disabled={isLoadingMore}
                  >
                    {isLoadingMore
                      ? 'Loading more entries\u2026'
                      : 'Load more entries'}
                  </button>
                )}
                <span className="audit-count">
                  Showing {entries.length}{' '}
                  {entries.length === 1 ? 'entry' : 'entries'}
                </span>
              </td>
            </tr>
          </tfoot>
        )}
      </table>
    </div>
  );
}

export default AuditTable;
