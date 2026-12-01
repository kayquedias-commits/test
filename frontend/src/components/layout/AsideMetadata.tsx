/**
 * Read-only provenance aside: report metadata rows plus the append-only
 * annotation list. Server-supplied values only, rendered as text; the single
 * control is the snapshot-identifier copy button.
 */

import { useEffect, useRef, useState } from 'react';
import type { CSSProperties, ReactNode } from 'react';

import type { Annotation, ApprovalState, PeriodInfo, ReportMetadata } from '@/types/report';
import { fiscalPeriodLabel, formatTimestampUTC, parseUtc } from '@/utils/dates';

const ASIDE_LABEL = 'Report metadata and annotations';
const NULL_SENTINEL = '—';
const SENTINEL_HINT = 'Field not applicable or not yet available for this report version.';
const REPORT_FOOTER_ANCHOR = '#report-footer';
const ELLIPSIS = '…';
const SHORT_ID_KEEP = 4;
const SHORT_ID_MIN_LENGTH = 12;
const COPY_RESET_MS = 2000;

type CopyState = 'idle' | 'copied' | 'failed';

const STATUS_LABELS: Record<ApprovalState, string> = {
  draft: 'Draft',
  pending_review: 'Pending Review',
  approved: 'Approved',
  revision_required: 'Revision Required',
  archived: 'Archived',
};

const COPY_LABELS: Record<CopyState, string> = {
  idle: 'Copy snapshot identifier',
  copied: 'Snapshot identifier copied',
  failed: 'Copy failed — clipboard unavailable',
};

const FLAG_LABEL = 'Flagged';

const CONTAINER_STYLE: CSSProperties = {
  paddingBlock: 'var(--space-6, 24px)',
  paddingInline: 'var(--space-4, 16px)',
  borderInlineStart: '3px solid var(--color-accent-soft, rgba(37, 99, 235, 0.35))',
  background: 'var(--color-surface-raised, #f9fafb)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-text-default, #111827)',
};

const LIST_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4, 16px)',
  margin: 0,
};

const ROW_STYLE: CSSProperties = {
  display: 'grid',
  gridTemplateColumns: 'max-content minmax(0, 1fr)',
  columnGap: 'var(--space-3, 12px)',
  alignItems: 'baseline',
};

const LABEL_STYLE: CSSProperties = {
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-medium, 500)',
  color: 'var(--color-text-muted, #4b5563)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
  whiteSpace: 'nowrap',
};

const VALUE_STYLE: CSSProperties = {
  margin: 0,
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-normal, 400)',
  lineHeight: 'var(--leading-normal, 1.5)',
  overflowWrap: 'break-word',
};

const CODE_STYLE: CSSProperties = {
  fontFamily:
    "'SF Mono', 'Fira Code', 'Cascadia Code', ui-monospace, SFMono-Regular, Menlo, monospace",
  fontSize: 'var(--text-xs, 12px)',
  color: 'var(--color-text-secondary, #374151)',
  background: 'var(--color-surface-sunken, #f3f4f6)',
  padding: 'var(--space-1, 4px) var(--space-2, 8px)',
  borderRadius: 'var(--radius-sm, 4px)',
  overflowWrap: 'anywhere',
};

const SENTINEL_STYLE: CSSProperties = {
  color: 'var(--color-text-muted, #4b5563)',
  fontStyle: 'italic',
};

const STATUS_BADGE_STYLE: CSSProperties = {
  display: 'inline-flex',
  alignItems: 'center',
  gap: 'var(--space-1, 4px)',
  padding: 'var(--space-1, 4px) var(--space-2, 8px)',
  borderRadius: 'var(--radius-full, 9999px)',
  background: 'var(--status-unknown-bg, rgba(107, 114, 128, 0.08))',
  color: 'var(--status-unknown-text, #374151)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  lineHeight: 1.25,
  maxWidth: '100%',
};

const SNAPSHOT_ROW_STYLE: CSSProperties = {
  display: 'flex',
  alignItems: 'center',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
};

const COPY_BUTTON_STYLE: CSSProperties = {
  minWidth: '44px',
  minHeight: '44px',
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  padding: 0,
  border: '1px solid var(--color-border, #d1d5db)',
  borderRadius: 'var(--radius-sm, 4px)',
  background: 'transparent',
  color: 'var(--color-text-muted, #4b5563)',
  cursor: 'pointer',
  transition:
    'color var(--transition-fast, 150ms ease-out), background-color var(--transition-fast, 150ms ease-out)',
};

const FOOTER_LINK_STYLE: CSSProperties = {
  color: 'var(--color-text-secondary, #374151)',
  textDecoration: 'underline',
  textUnderlineOffset: '2px',
};

const ANNOTATIONS_STYLE: CSSProperties = {
  marginBlockStart: 'var(--space-6, 24px)',
  paddingBlockStart: 'var(--space-4, 16px)',
  borderTop: '1px solid var(--color-border-subtle, #e5e7eb)',
};

const ANNOTATIONS_HEADING_STYLE: CSSProperties = {
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  color: 'var(--color-text-default, #111827)',
  marginBlock: 0,
  marginBlockEnd: 'var(--space-3, 12px)',
};

const ANNOTATION_LIST_STYLE: CSSProperties = {
  listStyle: 'none',
  padding: 0,
  margin: 0,
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4, 16px)',
};

const ANNOTATION_META_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
  fontSize: 'var(--text-xs, 12px)',
  color: 'var(--color-text-muted, #4b5563)',
  marginBlockEnd: 'var(--space-1, 4px)',
};

const ANNOTATION_KIND_STYLE: CSSProperties = {
  fontWeight: 'var(--font-medium, 500)',
  color: 'var(--status-stale-text, #92400e)',
};

const ANNOTATION_BODY_STYLE: CSSProperties = {
  fontSize: 'var(--text-sm, 14px)',
  color: 'var(--color-text-default, #111827)',
  lineHeight: 'var(--leading-normal, 1.5)',
  maxWidth: '65ch',
  margin: 0,
  overflowWrap: 'break-word',
};

const STATUS_MESSAGE_STYLE: CSSProperties = {
  fontSize: 'var(--text-sm, 14px)',
  color: 'var(--color-text-muted, #4b5563)',
  margin: 0,
};

const VISUALLY_HIDDEN_STYLE: CSSProperties = {
  position: 'absolute',
  width: '1px',
  height: '1px',
  padding: 0,
  margin: '-1px',
  overflow: 'hidden',
  clipPath: 'inset(50%)',
  whiteSpace: 'nowrap',
  border: 0,
};

interface IconProps {
  className?: string;
}

function Icon({ children, className }: IconProps & { children: ReactNode }) {
  return (
    <svg
      className={className}
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.5}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {children}
    </svg>
  );
}

function DraftIcon({ className }: IconProps) {
  return (
    <Icon className={className}>
      <path d="M4.5 19.5h4l9-9a2.1 2.1 0 00-3-3l-9 9v3z" />
      <path d="M13.5 6.5l3 3" />
    </Icon>
  );
}

function PendingIcon({ className }: IconProps) {
  return (
    <Icon className={className}>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7.5V12l3 2" />
    </Icon>
  );
}

function ApprovedIcon({ className }: IconProps) {
  return (
    <Icon className={className}>
      <circle cx="12" cy="12" r="9" />
      <path d="M8 12.5l2.5 2.5L16 9" />
    </Icon>
  );
}

function RevisionIcon({ className }: IconProps) {
  return (
    <Icon className={className}>
      <circle cx="12" cy="12" r="9" />
      <path d="M9 9l6 6M15 9l-6 6" />
    </Icon>
  );
}

function ArchivedIcon({ className }: IconProps) {
  return (
    <Icon className={className}>
      <rect x="3.5" y="4.5" width="17" height="5" rx="1.5" />
      <path d="M5 9.5v8.5a1.5 1.5 0 001.5 1.5h11a1.5 1.5 0 001.5-1.5V9.5" />
      <path d="M10 13h4" />
    </Icon>
  );
}

function CopyIcon({ className }: IconProps) {
  return (
    <Icon className={className}>
      <rect x="9" y="9" width="10.5" height="10.5" rx="2" />
      <path d="M15 6.5A2 2 0 0013 4.5H6a2 2 0 00-2 2v7a2 2 0 002 2" />
    </Icon>
  );
}

function CopiedIcon({ className }: IconProps) {
  return (
    <Icon className={className}>
      <path d="M5 12.5l4.5 4.5L19 7.5" />
    </Icon>
  );
}

function CopyFailedIcon({ className }: IconProps) {
  return (
    <Icon className={className}>
      <path d="M12 4L2.8 20h18.4L12 4z" />
      <path d="M12 10v4.5" />
      <path d="M12 17.5h.01" />
    </Icon>
  );
}

function StatusGlyph({ state, className }: { state: ApprovalState; className?: string }) {
  switch (state) {
    case 'draft':
      return <DraftIcon className={className} />;
    case 'pending_review':
      return <PendingIcon className={className} />;
    case 'approved':
      return <ApprovedIcon className={className} />;
    case 'revision_required':
      return <RevisionIcon className={className} />;
    case 'archived':
      return <ArchivedIcon className={className} />;
    default:
      return null;
  }
}

function isPresent(value: string | null | undefined): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

/** Truncated display form (`a4f2…8b1c`) of an opaque id; copy paths always use the full value. */
function shortId(id: string): string {
  if (id.length <= SHORT_ID_MIN_LENGTH) {
    return id;
  }
  return `${id.slice(0, SHORT_ID_KEEP)}${ELLIPSIS}${id.slice(-SHORT_ID_KEEP)}`;
}

/** Append-only ordering key; an unparseable stamp sinks to the end of the list. */
function annotationSortTime(annotation: Annotation): number {
  const time = parseUtc(annotation.created_at_utc).getTime();
  return Number.isNaN(time) ? Number.MAX_SAFE_INTEGER : time;
}

/** Absent field: em-dash for sighted users, explicit text for assistive tech. */
function Sentinel() {
  return (
    <span className="layout-aside-meta__sentinel" style={SENTINEL_STYLE} title={SENTINEL_HINT}>
      <span className="visually-hidden" style={VISUALLY_HIDDEN_STYLE}>
        Not available
      </span>
      <span aria-hidden="true">{NULL_SENTINEL}</span>
    </span>
  );
}

function MetaRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="layout-aside-meta__row" style={ROW_STYLE}>
      <dt className="layout-aside-meta__label" style={LABEL_STYLE}>
        {label}
      </dt>
      <dd className="layout-aside-meta__value" style={VALUE_STYLE}>
        {children}
      </dd>
    </div>
  );
}

function Timestamp({ iso }: { iso: string | null | undefined }) {
  if (!isPresent(iso) || Number.isNaN(parseUtc(iso).getTime())) {
    return <Sentinel />;
  }
  return (
    <time className="layout-aside-meta__time" dateTime={iso}>
      {formatTimestampUTC(iso)}
    </time>
  );
}

/**
 * Fiscal-period text for display. The backend label is authoritative and is
 * rendered verbatim; `fiscalPeriodLabel` composes one from the boundaries only
 * when no label arrived — that helper HTML-escapes its output for a raw HTML
 * sink, so feeding it a backend label would double-escape entities rendered
 * under React's own escaping.
 */
function periodDisplayText(period: PeriodInfo | null | undefined): string | null {
  if (period === null || period === undefined) {
    return null;
  }
  if (isPresent(period.label)) {
    return period.label;
  }
  if (!isPresent(period.start_utc) || !isPresent(period.end_utc)) {
    return null;
  }
  try {
    return fiscalPeriodLabel({
      label: '',
      fiscal_year: Number(period.start_utc.slice(0, 4)),
      quarter: null,
      start_utc: period.start_utc,
      end_utc: period.end_utc,
      cutoff_utc: period.start_utc,
    });
  } catch {
    return null;
  }
}

export interface AsideMetadataProps {
  metadata: ReportMetadata;
  annotations?: Annotation[];
  className?: string;
}

/**
 * Complementary landmark exposing a report version's provenance chain (version
 * and lineage, lifecycle state, generation instant, precision rules, fiscal
 * calendar, period, data-snapshot id, rounding-variance pointer) and, when
 * present, the append-only annotation list ordered oldest to newest.
 *
 * Presentational and read-only: it owns no fetch, no retry action and no
 * editable state — annotations are appended by `AnnotationThread`, and any
 * upstream fetch failure is surfaced by the hosting page.
 */
export function AsideMetadata({ metadata, annotations, className }: AsideMetadataProps) {
  const [copyState, setCopyState] = useState<CopyState>('idle');
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    },
    [],
  );

  // Guard sits after the hooks so hook order stays stable when the parent
  // toggles between a placeholder and real metadata.
  if (metadata === null || metadata === undefined) {
    return (
      <aside
        className={`layout-aside-meta${className ? ` ${className}` : ''}`}
        role="complementary"
        aria-label={ASIDE_LABEL}
        style={CONTAINER_STYLE}
      >
        <p
          className="layout-aside-meta__status-message"
          style={STATUS_MESSAGE_STYLE}
          role="status"
        >
          Report metadata unavailable for this view.
        </p>
      </aside>
    );
  }

  const snapshotId = metadata.data_snapshot_id;
  const snapshotCopyable = isPresent(snapshotId);
  const lineageRootId =
    typeof metadata.lineage_root_id === 'string' && metadata.lineage_root_id.trim().length > 0
      ? metadata.lineage_root_id
      : null;
  const fiscalCalendar = metadata.fiscal_calendar;
  const precision = metadata.precision;
  const periodText = periodDisplayText(metadata.period);
  const roundingVariance = isPresent(metadata.rounding_variance) ? metadata.rounding_variance : null;
  const statusLabel = STATUS_LABELS[metadata.lifecycle_state] ?? null;

  const orderedAnnotations = (annotations ?? [])
    .slice()
    .sort((a, b) => annotationSortTime(a) - annotationSortTime(b));

  function scheduleCopyReset() {
    if (copyTimerRef.current !== null) {
      clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = setTimeout(() => {
      copyTimerRef.current = null;
      setCopyState('idle');
    }, COPY_RESET_MS);
  }

  async function handleCopySnapshot() {
    if (copyTimerRef.current !== null) {
      clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    // The value is read from the typed prop, never from the rendered DOM.
    if (!snapshotCopyable || typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      setCopyState('failed');
      scheduleCopyReset();
      return;
    }
    try {
      await navigator.clipboard.writeText(snapshotId);
      setCopyState('copied');
    } catch {
      setCopyState('failed');
    }
    scheduleCopyReset();
  }

  return (
    <aside
      className={`layout-aside-meta${className ? ` ${className}` : ''}`}
      role="complementary"
      aria-label={ASIDE_LABEL}
      style={CONTAINER_STYLE}
    >
      <dl className="layout-aside-meta__list" style={LIST_STYLE}>
        <MetaRow label="Version">
          <span className="layout-aside-meta__version">
            {`v${metadata.version_no}`}
            {lineageRootId !== null && (
              <>
                {' · lineage '}
                <abbr
                  className="layout-aside-meta__lineage"
                  title={lineageRootId}
                  aria-label={`Lineage root: ${lineageRootId}`}
                >
                  {shortId(lineageRootId)}
                </abbr>
              </>
            )}
          </span>
        </MetaRow>

        <MetaRow label="Status">
          {statusLabel === null ? (
            <Sentinel />
          ) : (
            <span className="layout-aside-meta__status-badge" style={STATUS_BADGE_STYLE}>
              <StatusGlyph
                state={metadata.lifecycle_state}
                className="layout-aside-meta__status-icon"
              />
              <span className="layout-aside-meta__status-label">{statusLabel}</span>
            </span>
          )}
        </MetaRow>

        <MetaRow label="Generated">
          <Timestamp iso={metadata.generated_at_utc} />
        </MetaRow>

        <MetaRow label="Precision mode">
          {precision === undefined || precision === null ? (
            <Sentinel />
          ) : (
            <span className="layout-aside-meta__precision">
              {`${precision.currency_dp} dp currency / ${precision.rate_dp} dp rates, round-half-even`}
            </span>
          )}
        </MetaRow>

        <MetaRow label="Fiscal calendar">
          {fiscalCalendar === undefined || fiscalCalendar === null ? (
            <Sentinel />
          ) : (
            <span className="layout-aside-meta__calendar">
              {isPresent(fiscalCalendar.label) ? fiscalCalendar.label : NULL_SENTINEL}
              {isPresent(fiscalCalendar.jurisdiction) ? ` · ${fiscalCalendar.jurisdiction}` : ''}
            </span>
          )}
        </MetaRow>

        <MetaRow label="Period">
          {periodText === null ? (
            <Sentinel />
          ) : (
            <span className="layout-aside-meta__period">{periodText}</span>
          )}
        </MetaRow>

        <MetaRow label="Data snapshot">
          {snapshotCopyable ? (
            <span className="layout-aside-meta__snapshot" style={SNAPSHOT_ROW_STYLE}>
              <code className="layout-aside-meta__code" style={CODE_STYLE}>
                {snapshotId}
              </code>
              <button
                type="button"
                className="layout-aside-meta__copy-btn"
                style={COPY_BUTTON_STYLE}
                aria-label={COPY_LABELS[copyState]}
                onClick={handleCopySnapshot}
              >
                {copyState === 'copied' ? (
                  <CopiedIcon className="layout-aside-meta__copy-icon" />
                ) : copyState === 'failed' ? (
                  <CopyFailedIcon className="layout-aside-meta__copy-icon" />
                ) : (
                  <CopyIcon className="layout-aside-meta__copy-icon" />
                )}
              </button>
              <span
                className="layout-aside-meta__copy-status visually-hidden"
                style={VISUALLY_HIDDEN_STYLE}
                aria-live="polite"
              >
                {copyState === 'idle' ? '' : COPY_LABELS[copyState]}
              </span>
            </span>
          ) : (
            <Sentinel />
          )}
        </MetaRow>

        <MetaRow label="Rounding variance">
          {roundingVariance === null ? (
            <Sentinel />
          ) : (
            <span className="layout-aside-meta__variance">
              {roundingVariance}
              {' — '}
              <a
                className="layout-aside-meta__footer-link"
                href={REPORT_FOOTER_ANCHOR}
                style={FOOTER_LINK_STYLE}
              >
                see report footer
              </a>
            </span>
          )}
        </MetaRow>
      </dl>

      {orderedAnnotations.length > 0 && (
        <section className="layout-aside-meta__annotations" style={ANNOTATIONS_STYLE}>
          <h3
            className="layout-aside-meta__annotations-heading"
            id="layout-aside-meta-annotations-heading"
            style={ANNOTATIONS_HEADING_STYLE}
          >
            Annotations
          </h3>
          <span className="visually-hidden" style={VISUALLY_HIDDEN_STYLE}>
            {`${orderedAnnotations.length} annotation${
              orderedAnnotations.length === 1 ? '' : 's'
            }, oldest to newest`}
          </span>
          <ol
            className="layout-aside-meta__annotation-list"
            aria-labelledby="layout-aside-meta-annotations-heading"
            style={ANNOTATION_LIST_STYLE}
          >
            {orderedAnnotations.map((annotation) => (
              <li className="layout-aside-meta__annotation" key={annotation.id}>
                <span
                  className="layout-aside-meta__annotation-meta"
                  style={ANNOTATION_META_STYLE}
                >
                  <span className="layout-aside-meta__annotation-author">
                    {annotation.author_name}
                  </span>
                  <Timestamp iso={annotation.created_at_utc} />
                  {annotation.kind === 'flag' && (
                    <span
                      className="layout-aside-meta__annotation-kind"
                      style={ANNOTATION_KIND_STYLE}
                    >
                      {FLAG_LABEL}
                    </span>
                  )}
                </span>
                <p
                  className="layout-aside-meta__annotation-body"
                  style={ANNOTATION_BODY_STYLE}
                >
                  {annotation.text}
                </p>
              </li>
            ))}
          </ol>
        </section>
      )}
    </aside>
  );
}

export default AsideMetadata;
