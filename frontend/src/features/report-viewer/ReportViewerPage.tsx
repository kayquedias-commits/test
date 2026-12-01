/**
 * Report consumption page (route `/reports/:reportId`) — workflow §4.1 steps 4–5
 * and the product's Peak-End moment: the immutable generated artifact rendered
 * read-only, with presentation-only refinement (column visibility, table/chart
 * toggle, cursor paging) and export.
 *
 * Layout (§6.2): CSS Grid toolbar / canvas / metadata aside / footer; the aside
 * collapses behind a toggle on tablet and stacks below the canvas on mobile
 * (the card-row table fallback lives inside `ReportTable`).
 *
 * Resilience-visible: 429 renders the peak-load/backoff state with the queued
 * count, 408 states that no artifact was persisted, 403/404 merge into one
 * authorized-scope message, and any non-fresh freshness value is ALWAYS marked
 * adjacent to the section heading — cached financial data is never unmarked.
 *
 * Fault isolation: the table region and the chart region sit in sibling
 * `ErrorBoundary`s; neither nests the other, and neither wraps the toolbar,
 * paginator, aside, or footer, so a chart crash leaves the table interactive.
 *
 * @security Read-only by construction: no mutation affordance and no approve/reject
 * control (SoD clarity — reviewers are sent into the approval workspace). All
 * API-sourced text reaches the DOM as JSX text nodes only; no
 * `dangerouslySetInnerHTML`, and no server string in `style`, `href` or
 * `document.title`. The title and the URL carry the opaque report id only —
 * never entity names, periods, or figures (§6.10). No token or claim access
 * here, and no financial value in any console call or history entry.
 */

import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent as ReactKeyboardEvent, ReactElement, ReactNode } from 'react';
import { Link, useParams } from 'react-router-dom';

import { ReportQueryError, useReport, useReportSectionPage } from '@/api/hooks/useReportQuery';
import { AsideMetadata } from '@/components/layout/AsideMetadata';
import { CursorPaginator } from '@/components/ui/CursorPaginator';
import ErrorBoundary from '@/components/ui/ErrorBoundary';
import { SkeletonBlock, SkeletonTable } from '@/components/ui/SkeletonScreen';
import { StatusIndicator } from '@/components/ui/StatusIndicator';
import {
  selectColumnVisibility,
  selectGenerationError,
  selectGenerationEtaSeconds,
  selectGenerationProgress,
  selectGenerationStatus,
  selectQueuedActionCount,
  useGenerationStore,
  useReportStore,
} from '@/app/store';
import type { ReportState } from '@/app/store';
import type { PrecisionMode, ReportColumn } from '@/types/report';
import ColumnVisibilityMenu from './ColumnVisibilityMenu';
import ExportMenu from './ExportMenu';
import ReportTable from './ReportTable';
import type { SortState } from './ReportTable';
import { ReportFooter } from './ReportFooter';

/** Charting code-split per §6.6; the static dependency edge to the module is preserved. */
const ChartPanel = lazy(() => import('./charts/ChartPanel'));

/** Same opaque-id shape the api and query layers enforce; an invalid id never fetches. */
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

/** Matches ReportTable's row rhythm so the skeleton reserves the real height (CLS ≤ 0.1). */
const ROW_HEIGHT = 44;
const SKELETON_ROWS = 25;
const SKELETON_COLS = 4;
const CHART_MIN_HEIGHT = 360;
const STALE_LINE_HEIGHT = 28;
const MAX_ANNOUNCE_PIECE = 120;
const MAX_BACKOFF_SECONDS = 30;

const DEFAULT_PAGE_SIZE = 25;
type PageSize = 25 | 50 | 100;

type ViewMode = 'table' | 'chart';

const TITLE_PREFIX = 'Report — ';
const HISTORY_PATH = '/reports';

// Only the precision display defaults; mirrors the chart host's fallback so the
// two surfaces can never disagree while metadata streams in.
const FALLBACK_PRECISION: PrecisionMode = Object.freeze({
  currency_dp: 2,
  rate_dp: 4,
  rounding: 'half_even',
  negative_convention: 'parentheses',
});

/** All user-facing failure copy is hardcoded here — no API `detail` string is ever rendered. */
const COPY = {
  rateLimited: 'System processing peak load — retrying automatically. No action is needed.',
  timeout: 'Request timed out; no artifact was persisted.',
  unavailable: "This report ID doesn't exist or isn't in your authorized scope.",
  generic: 'The report could not be loaded.',
  degraded: 'The report service is busy. Try again in a moment.',
  empty: 'No data matches the selected filters for this period.',
  stalePrefix: 'Showing data as of',
  staleSuffix: '(stale)',
} as const;

function isReportQueryError(error: unknown): error is ReportQueryError {
  return error instanceof ReportQueryError;
}

/**
 * Strips control characters and markup bytes before a server string is composed
 * into an aria-label or announcement (defence-in-depth beside React's escaping).
 */
function plainText(value: unknown): string {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, MAX_ANNOUNCE_PIECE);
}

/** ISO instant trimmed to minute precision for the stale marker; never re-parsed for math. */
function stampMinute(iso: string | undefined): string {
  if (typeof iso !== 'string') return '';
  const trimmed = iso.trim().slice(0, 16).replace('T', ' ');
  return trimmed.length > 0 ? `${trimmed} UTC` : '';
}

function clampSeconds(value: number | undefined): number | undefined {
  if (typeof value !== 'number' || !Number.isFinite(value)) return undefined;
  return Math.max(0, Math.min(MAX_BACKOFF_SECONDS, Math.trunc(value)));
}

const SHELL_STYLE: CSSProperties = {
  columnGap: 'var(--space-6, 24px)',
  display: 'grid',
  gridTemplateAreas: '"toolbar toolbar" "canvas aside" "footer footer"',
  gridTemplateColumns: 'minmax(0, 1fr) 320px',
  marginInline: 'auto',
  maxWidth: 'var(--content-max-width, 1280px)',
  padding: 'var(--space-8, 32px)',
  rowGap: 'var(--space-6, 24px)',
};

const TOOLBAR_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-raised, #FFFFFF)',
  borderBlockEnd: '1px solid var(--color-border-subtle, #E5E7EB)',
  boxShadow: 'var(--shadow-sm)',
  boxSizing: 'border-box',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-4, 16px)',
  gridColumn: '1 / -1',
  justifyContent: 'space-between',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
  position: 'sticky',
  top: 0,
  zIndex: 2,
};

const TOOLBAR_GROUP_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
};

const SEGMENT_STYLE: CSSProperties = {
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-md, 8px)',
  display: 'inline-flex',
  overflow: 'hidden',
};

const SEGMENT_BUTTON_BASE: CSSProperties = {
  background: 'var(--color-surface-sunken, #F3F4F6)',
  border: 'none',
  color: 'var(--color-text-secondary, #4B5563)',
  cursor: 'pointer',
  fontFamily: 'inherit',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  minHeight: '44px',
  minWidth: '44px',
  padding: '0 var(--space-4, 16px)',
  transition:
    'background-color var(--transition-fast, 150ms ease-out), color var(--transition-fast, 150ms ease-out)',
};

// Active segment = fill + weight, so the state is never signalled by colour alone.
const SEGMENT_BUTTON_ACTIVE: CSSProperties = {
  ...SEGMENT_BUTTON_BASE,
  background: 'var(--color-accent, #2563EB)',
  color: 'var(--color-text-inverse, #FFFFFF)',
  fontWeight: 'var(--font-semibold, 600)',
};

const TITLE_STYLE: CSSProperties = {
  color: 'var(--color-text-default, #111827)',
  fontSize: 'var(--text-2xl, 24px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
};

const SUBTITLE_STYLE: CSSProperties = {
  color: 'var(--color-text-secondary, #4B5563)',
  fontSize: 'var(--text-lg, 18px)',
  fontWeight: 'var(--font-normal, 400)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
};

const SECTION_HEADING_STYLE: CSSProperties = {
  color: 'var(--color-text-default, #111827)',
  fontSize: 'var(--text-lg, 18px)',
  fontWeight: 'var(--font-medium, 500)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
};

const BREADCRUMB_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'var(--color-text-muted, #6B7280)',
  display: 'flex',
  flexWrap: 'wrap',
  fontSize: 'var(--text-sm, 14px)',
  gap: 'var(--space-2, 8px)',
  listStyle: 'none',
  margin: 0,
  padding: 0,
};

/** Fixed-height row: the stale chip appearing must never shift layout (CLS). */
const STALE_ROW_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
  minHeight: `${STALE_LINE_HEIGHT}px`,
};

const STALE_CHIP_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--status-stale-bg, rgba(245, 158, 11, 0.08))',
  borderLeft: '2px solid var(--status-stale-accent, #D97706)',
  borderRadius: 'var(--radius-full, 9999px)',
  color: 'var(--status-stale-text, #92400E)',
  display: 'inline-flex',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-medium, 500)',
  gap: 'var(--space-2, 8px)',
  lineHeight: 1.25,
  padding: 'var(--space-1, 4px) var(--space-3, 12px)',
};

const BANNER_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  background: 'var(--color-surface-warning, #FFFBEB)',
  border: '1px solid var(--color-warning-border, #FCD34D)',
  borderLeft: '3px solid var(--color-warning, #F59E0B)',
  borderRadius: 'var(--radius-sm, 4px)',
  color: 'var(--color-warning-ink, #92400E)',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-2, 8px)',
  padding: 'var(--space-3, 12px) var(--space-4, 16px)',
};

const BACKOFF_CHIP_STYLE: CSSProperties = {
  background: 'var(--status-stale-bg, rgba(245, 158, 11, 0.12))',
  borderRadius: 'var(--radius-full, 9999px)',
  color: 'var(--status-stale-text, #92400E)',
  fontVariantNumeric: 'tabular-nums',
  fontSize: 'var(--text-xs, 12px)',
  fontWeight: 'var(--font-medium, 500)',
  padding: 'var(--space-1, 4px) var(--space-2, 8px)',
  whiteSpace: 'nowrap',
};

const STATE_PANEL_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken, #F9FAFB)',
  border: '1px solid var(--color-border-subtle, #E5E7EB)',
  borderRadius: 'var(--radius-lg, 12px)',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4, 16px)',
  justifyContent: 'center',
  minHeight: '320px',
  padding: 'var(--space-12, 48px) var(--space-8, 32px)',
  textAlign: 'center',
};

const STATE_TITLE_STYLE: CSSProperties = {
  color: 'var(--color-text-default, #111827)',
  fontSize: 'var(--text-lg, 18px)',
  fontWeight: 'var(--font-medium, 500)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
  maxWidth: '65ch',
};

const STATE_TEXT_STYLE: CSSProperties = {
  color: 'var(--color-text-secondary, #4B5563)',
  fontSize: 'var(--text-base, 16px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
  maxWidth: '65ch',
};

const CTA_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-accent, #2563EB)',
  border: 'none',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-text-inverse, #FFFFFF)',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'inherit',
  fontSize: 'var(--text-base, 16px)',
  fontWeight: 'var(--font-semibold, 600)',
  justifyContent: 'center',
  minHeight: '48px',
  minWidth: '44px',
  padding: '0 var(--space-6, 24px)',
  textDecoration: 'none',
  transition: 'opacity var(--transition-fast, 150ms ease-out)',
};

const LINK_STYLE: CSSProperties = {
  color: 'var(--color-accent, #2563EB)',
  display: 'inline-flex',
  fontSize: 'var(--text-sm, 14px)',
  alignItems: 'center',
  minHeight: '44px',
  textDecoration: 'underline',
  textUnderlineOffset: '2px',
};

const TRACK_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #F3F4F6)',
  borderRadius: 'var(--radius-full, 9999px)',
  height: '4px',
  overflow: 'hidden',
  width: '100%',
};

/** scaleX (not width) keeps the Goal-Gradient fill on the compositor. */
const FILL_STYLE: CSSProperties = {
  background: 'var(--color-accent, #2563EB)',
  height: '100%',
  transform: 'scaleX(var(--report-viewer-progress, 0))',
  transformOrigin: 'left',
  transition: 'transform var(--transition-slow, 300ms ease-out)',
  width: '100%',
};

const CHART_SKELETON_STYLE: CSSProperties = {
  alignItems: 'stretch',
  borderRadius: 'var(--radius-lg, 12px)',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3, 12px)',
  minHeight: `${CHART_MIN_HEIGHT}px`,
  padding: 'var(--space-6, 24px)',
  width: '100%',
};

const VISUALLY_HIDDEN: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

/** Static literal only — no server value is ever interpolated into this CSS. */
const PAGE_CSS = `
.report-viewer__skip{position:absolute;left:var(--space-2, 8px);top:var(--space-2, 8px);z-index:100;padding:var(--space-2, 8px) var(--space-3, 12px);background:var(--color-accent, #2563EB);color:var(--color-text-inverse, #FFFFFF);border-radius:var(--radius-sm, 4px);transform:translateY(-200%);transition:transform var(--transition-fast, 150ms ease-out);}
.report-viewer__skip:focus{transform:translateY(0);}
.report-viewer__aside{grid-area:aside;}
.report-viewer__canvas{grid-area:canvas;min-width:0;}
.report-viewer__footer{grid-area:footer;}
.report-viewer__toolbar-meta{display:none;}
.report-viewer__content{animation:reportViewerFadeIn var(--transition-base, 200ms) ease-out;}
.report-viewer__section{display:flex;flex-direction:column;gap:var(--space-3, 12px);}
.report-viewer__section+.report-viewer__section{margin-block-start:var(--space-8, 32px);}
.report-viewer__review-link{display:inline-flex;align-items:center;min-height:44px;margin-block-start:var(--space-4, 16px);color:var(--color-accent, #2563EB);font-weight:var(--font-medium, 500);text-decoration:underline;text-underline-offset:2px;}
.report-viewer__review-link:focus-visible,.report-viewer__skip:focus-visible{outline:2px solid var(--color-accent, #2563EB);outline-offset:2px;}
@keyframes reportViewerFadeIn{from{opacity:0;}to{opacity:1;}}
@media (max-width:1023px){
  .report-viewer__shell{grid-template-areas:"toolbar" "canvas" "aside" "footer";grid-template-columns:minmax(0, 1fr);}
  .report-viewer__aside:not([data-open="true"]){display:none;}
  .report-viewer__toolbar-meta{display:inline-flex;align-items:center;min-height:44px;min-width:44px;padding:0 var(--space-4, 16px);background:var(--color-surface-sunken, #F3F4F6);color:var(--color-text-secondary, #4B5563);border:1px solid var(--color-border, #D1D5DB);border-radius:var(--radius-md, 8px);font:inherit;font-size:var(--text-sm, 14px);cursor:pointer;}
}
@media (max-width:767px){
  .report-viewer__shell{padding:var(--space-4, 16px);row-gap:var(--space-4, 16px);}
}
@media (prefers-reduced-motion:reduce){
  .report-viewer__content,.report-viewer__skip,.report-viewer__progress-fill{animation:none;transition:none;}
}
`;

interface StatePanelProps {
  title: string;
  text: string;
  tone?: 'error' | 'warning' | 'empty';
  children?: ReactNode;
}

/** One shared error/empty panel pattern — only the copy differs per failure mode. */
function StatePanel({ title, text, tone = 'error', children }: StatePanelProps): ReactElement {
  return (
    <div
      className="report-viewer__state-panel"
      data-tone={tone}
      role="status"
      style={{
        ...STATE_PANEL_STYLE,
        ...(tone === 'empty' ? null : { borderLeftColor: 'var(--color-border-subtle, #E5E7EB)' }),
      }}
    >
      <p style={STATE_TITLE_STYLE}>{title}</p>
      <p style={STATE_TEXT_STYLE}>{text}</p>
      {children ?? null}
    </div>
  );
}

/** Icon + words: colour supplements the stale marker, it never carries it alone. */
function StaleChip({ stamp }: { stamp: string }): ReactElement {
  return (
    <span className="report-viewer__stale-chip" style={STALE_CHIP_STYLE}>
      <svg
        aria-hidden="true"
        fill="none"
        focusable="false"
        height="16"
        stroke="currentColor"
        strokeWidth="1.5"
        viewBox="0 0 24 24"
        width="16"
      >
        <path d="M12 4 2.8 20h18.4L12 4z" strokeLinejoin="round" />
        <path d="M12 10v4" strokeLinecap="round" />
        <circle cx="12" cy="17.2" fill="currentColor" r="1.1" stroke="none" />
      </svg>
      {`${COPY.stalePrefix} ${stamp || 'an unknown time'} ${COPY.staleSuffix}`}
    </span>
  );
}

/** Dimension-reserved placeholder so the lazy chart chunk cannot cause a shift. */
function ChartSkeleton(): ReactElement {
  return (
    <div aria-hidden="true" style={CHART_SKELETON_STYLE}>
      <SkeletonBlock height={20} width="45%" />
      <SkeletonBlock height={CHART_MIN_HEIGHT - 68} width="100%" radius="var(--radius-md, 8px)" />
      <span style={VISUALLY_HIDDEN} aria-hidden="true">
        Loading chart
      </span>
    </div>
  );
}

/**
 * Renders one report artifact for consumption: accessible table sections (or the
 * lazy chart region), the provenance aside, the disclosure footer, freshness
 * marking, cursor pagination and export — all strictly read-only.
 */
export function ReportViewerPage(): ReactElement {
  const { reportId } = useParams<{ reportId: string }>();
  const idValid = typeof reportId === 'string' && OPAQUE_ID_PATTERN.test(reportId);
  const safeId = idValid ? (reportId as string) : '';

  const [pageSize, setPageSize] = useState<PageSize>(DEFAULT_PAGE_SIZE);
  const [cursor, setCursor] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<ViewMode | null>(null);
  const [asideOpen, setAsideOpen] = useState(false);
  const [sort, setSort] = useState<SortState>({ columnKey: '', direction: 'none' });
  const announcedKeyRef = useRef('');
  const [announcement, setAnnouncement] = useState('');

  const report = useReport(reportId, { enabled: idValid, limit: pageSize });

  const selectView = useMemo(
    () => (state: ReportState) => state.select(safeId),
    // safeId only: an invalid id yields the slice's null, never a partial read.
    [safeId],
  );
  const view = useReportStore(selectView);
  const visibility = useReportStore(selectColumnVisibility(safeId));

  const jobStatus = useGenerationStore(selectGenerationStatus);
  const jobProgress = useGenerationStore(selectGenerationProgress);
  const jobEta = useGenerationStore(selectGenerationEtaSeconds);
  const jobError = useGenerationStore(selectGenerationError);
  const queuedActionCount = useGenerationStore(selectQueuedActionCount);

  const activeSectionId = view?.sections[0]?.id;

  const pageQuery = useReportSectionPage(safeId, activeSectionId, cursor, {
    enabled: idValid && cursor !== null && activeSectionId !== undefined,
    limit: pageSize,
  });

  const hasArtifact = view !== null;
  const metadata = view?.metadata;
  const isBusy = report.isFetching || pageQuery.isFetching;
  const showJobProgress = !hasArtifact && (jobStatus === 'queued' || jobStatus === 'running');
  const isLoadingFirstPage = !hasArtifact && !showJobProgress && report.isPending;

  const hasNextPage = cursor === null ? view?.sections[0]?.has_more === true : pageQuery.hasNextPage;
  const nextCursor = cursor === null ? view?.sections[0]?.next_cursor ?? null : pageQuery.nextCursor;

  const queryError = isReportQueryError(report.error) ? report.error : null;
  const isTimeout = queryError?.status === 408;
  const isUnavailable = isTimeout === false && (queryError?.code === 'NOT_FOUND' || report.isForbidden);
  const isBlockingError = isTimeout || isUnavailable;

  const chartDirective = useMemo(
    () =>
      view?.report.presentationHints.chart_directives.find(
        (directive) => directive.section_id === activeSectionId && directive.suggested_type !== 'none',
      ) ?? null,
    [view, activeSectionId],
  );
  // Initial mode derives from the backend directive; an explicit toggle wins after that.
  const effectiveView: ViewMode = viewMode ?? (chartDirective !== null ? 'chart' : 'table');

  // Presentation-only reprojection: visibility is resolved from cache, never a refetch.
  const visibleColumnsBySection = useMemo(() => {
    const map: Record<string, ReportColumn[]> = {};
    for (const section of view?.sections ?? []) {
      map[section.id] = section.columns.filter((column) => visibility[column.id] !== false);
    }
    return map;
  }, [view, visibility]);

  const isStale = hasArtifact && report.freshness !== 'fresh';
  const precision = metadata?.precision ?? FALLBACK_PRECISION;

  useEffect(() => {
    if (!idValid) return undefined;
    const previous = document.title;
    document.title = `${TITLE_PREFIX}${reportId}`;
    return () => {
      document.title = previous;
    };
  }, [idValid, reportId]);

  // Deduplicated by report+version: re-fires for neither page, column, nor view changes.
  useEffect(() => {
    if (metadata === undefined) return;
    const key = `${metadata.report_id}:${metadata.version_no}`;
    if (announcedKeyRef.current === key) return;
    announcedKeyRef.current = key;
    setAnnouncement(
      `Report ready — ${plainText(metadata.report_type)}, ${plainText(metadata.period.label)}, Version ${metadata.version_no}`,
    );
  }, [metadata]);

  const handleCursor = useCallback((next: string | null) => {
    setCursor(next);
  }, []);

  // Every outstanding cursor is meaningless under a new limit: restart at page one.
  const handlePageSize = useCallback((size: PageSize) => {
    setPageSize(size);
    setCursor(null);
  }, []);

  const handleSort = useCallback((columnKey: string) => {
    setSort((prev) => {
      if (prev.columnKey !== columnKey) return { columnKey, direction: 'ascending' };
      if (prev.direction === 'ascending') return { columnKey, direction: 'descending' };
      if (prev.direction === 'descending') return { columnKey, direction: 'none' };
      return { columnKey, direction: 'ascending' };
    });
  }, []);

  const handleViewKeys = useCallback(
    (event: ReactKeyboardEvent<HTMLDivElement>) => {
      if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
      event.preventDefault();
      setViewMode(effectiveView === 'table' ? 'chart' : 'table');
    },
    [effectiveView],
  );

  const handleRetry = useCallback(() => {
    void report.refetch();
  }, [report]);

  const backoffSeconds = clampSeconds(report.retryAfterSeconds);
  const progressValue = Math.max(0, Math.min(100, Math.trunc(jobProgress))) / 100;

  const sectionFallbackRef = {
    reportId: idValid ? safeId : undefined,
    timestamp: metadata?.generated_at_utc,
  };
  const boundaryResetKey = `${safeId}:${metadata?.version_no ?? 0}`;

  return (
    <div className="report-viewer__shell" style={SHELL_STYLE}>
      <style>{PAGE_CSS}</style>
      <a className="report-viewer__skip" href="#report-canvas">
        Skip to report content
      </a>

      <header style={{ gridColumn: '1 / -1' }}>
        <nav aria-label="Breadcrumb">
          <ol style={BREADCRUMB_STYLE}>
            <li>
              <Link style={LINK_STYLE} to={HISTORY_PATH}>
                Reports
              </Link>
            </li>
            <li aria-current="page">{idValid ? `Report ${reportId}` : 'Report'}</li>
          </ol>
        </nav>
        <h1 style={{ ...TITLE_STYLE, marginTop: 'var(--space-2, 8px)' }}>
          {metadata ? plainText(metadata.report_type) : 'Report'}
        </h1>
        <p style={SUBTITLE_STYLE}>
          {metadata ? plainText(metadata.period.label) : 'Loading report…'}
        </p>
      </header>

      <div
        aria-label="Report controls"
        className="report-viewer__toolbar"
        role="toolbar"
        style={TOOLBAR_STYLE}
      >
        <div style={TOOLBAR_GROUP_STYLE}>
          <div
            aria-label="View mode"
            className="report-viewer__toggle-group"
            onKeyDown={handleViewKeys}
            role="radiogroup"
            style={SEGMENT_STYLE}
          >
            {(['table', 'chart'] as const).map((mode) => {
              const checked = effectiveView === mode;
              return (
                <button
                  aria-checked={checked}
                  className={`report-viewer__toggle report-viewer__toggle--${mode}`}
                  key={mode}
                  onClick={() => setViewMode(mode)}
                  role="radio"
                  style={checked ? SEGMENT_BUTTON_ACTIVE : SEGMENT_BUTTON_BASE}
                  tabIndex={checked ? 0 : -1}
                  type="button"
                >
                  {mode === 'table' ? 'Table' : 'Chart'}
                </button>
              );
            })}
          </div>
          {idValid && activeSectionId !== undefined ? (
            <ColumnVisibilityMenu isReadOnly={false} reportId={safeId} sectionId={activeSectionId} />
          ) : null}
          <button
            aria-expanded={asideOpen}
            className="report-viewer__toolbar-meta"
            onClick={() => setAsideOpen((open) => !open)}
            type="button"
          >
            Report details
          </button>
        </div>

        <div style={TOOLBAR_GROUP_STYLE}>
          <StatusIndicator
            age={isStale ? metadata?.generated_at_utc : undefined}
            degraded={report.isDegraded}
            freshness={hasArtifact ? report.freshness : 'unknown'}
          />
          {idValid && metadata !== undefined ? (
            <ExportMenu reportId={safeId} reportState={metadata.lifecycle_state} />
          ) : null}
        </div>
      </div>

      {/* Single polite live region: one ready line per artifact, never per page. */}
      <p aria-live="polite" className="report-viewer__status-line" role="status" style={VISUALLY_HIDDEN}>
        {announcement}
      </p>

      <main
        aria-busy={isBusy || undefined}
        className="report-viewer__canvas"
        id="report-canvas"
        style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4, 16px)' }}
        tabIndex={-1}
      >
        {report.isRateLimited ? (
          <div className="report-viewer__banner" role="status" style={BANNER_STYLE}>
            <span>{COPY.rateLimited}</span>
            <span style={BACKOFF_CHIP_STYLE}>{`Queued requests: ${queuedActionCount}`}</span>
            {backoffSeconds !== undefined ? (
              <span style={BACKOFF_CHIP_STYLE}>{`Retrying in about ${backoffSeconds}s`}</span>
            ) : null}
          </div>
        ) : null}

        {!hasArtifact && jobStatus === 'failed' && jobError !== undefined ? (
          <StatePanel text={plainText(jobError.message)} title="Generation did not complete">
            <Link style={CTA_STYLE} to={HISTORY_PATH}>
              Return to report history
            </Link>
          </StatePanel>
        ) : null}

        {showJobProgress ? (
          <div
            aria-busy="true"
            role="status"
            style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}
          >
            <p style={STATE_TITLE_STYLE}>Generating your report…</p>
            <div
              aria-label="Report generation progress"
              aria-valuemax={100}
              aria-valuemin={0}
              // A queued job has no known progress; omit rather than claim 0%.
              aria-valuenow={jobStatus === 'queued' ? undefined : Math.round(progressValue * 100)}
              className="report-viewer__progress-track"
              role="progressbar"
              style={TRACK_STYLE}
            >
              <div
                className="report-viewer__progress-fill"
                style={
                  {
                    ...FILL_STYLE,
                    '--report-viewer-progress': String(progressValue),
                  } as CSSProperties
                }
              />
            </div>
            <p style={STATE_TEXT_STYLE}>
              {jobStatus === 'queued'
                ? 'Queued — starting shortly.'
                : typeof jobEta === 'number'
                  ? `${Math.round(progressValue * 100)}% — about ${jobEta}s remaining`
                  : `${Math.round(progressValue * 100)}%`}
            </p>
            <SkeletonTable
              cols={SKELETON_COLS}
              rowHeight={ROW_HEIGHT}
              rows={SKELETON_ROWS}
              srLabel="Loading report"
            />
          </div>
        ) : null}

        {isLoadingFirstPage ? (
          <SkeletonTable
            cols={SKELETON_COLS}
            rowHeight={ROW_HEIGHT}
            rows={SKELETON_ROWS}
            srLabel="Loading report"
          />
        ) : null}

        {isTimeout ? (
          <StatePanel text={COPY.timeout} title="Request timed out" tone="warning">
            <button onClick={handleRetry} style={CTA_STYLE} type="button">
              Retry
            </button>
          </StatePanel>
        ) : null}

        {isUnavailable ? (
          <StatePanel text={COPY.unavailable} title="Report unavailable">
            <Link style={CTA_STYLE} to={HISTORY_PATH}>
              Back to Reports
            </Link>
          </StatePanel>
        ) : null}

        {hasArtifact && !isBlockingError && view !== null && view.sections.length === 0 ? (
          <StatePanel text={COPY.empty} title="No data for this period" tone="empty">
            <Link style={CTA_STYLE} to={HISTORY_PATH}>
              Adjust filters
            </Link>
          </StatePanel>
        ) : null}

        {hasArtifact && !isBlockingError && view !== null && view.sections.length > 0 ? (
          <div className="report-viewer__content">
            <div style={STALE_ROW_STYLE}>
              <h2 id="report-canvas-heading" style={SECTION_HEADING_STYLE}>
                {plainText(metadata?.report_type) || 'Report'}
              </h2>
              {isStale ? <StaleChip stamp={stampMinute(metadata?.generated_at_utc)} /> : null}
            </div>

            {effectiveView === 'table' ? (
              <ErrorBoundary
                fallbackRef={sectionFallbackRef}
                label="Report table"
                resetKey={boundaryResetKey}
                scope="report-table"
              >
                {view.sections.map((section) => {
                  const columns = visibleColumnsBySection[section.id] ?? section.columns;
                  const headingId = `report-section-heading-${section.id}`;
                  return (
                    <section
                      aria-labelledby={headingId}
                      className="report-viewer__section"
                      key={section.id}
                    >
                      {/* Heading owns the section name for AT; the table's own caption stays visible. */}
                      <h3 className="visually-hidden" id={headingId} style={VISUALLY_HIDDEN}>
                        {plainText(section.title) || 'Report section'}
                      </h3>
                      <ReportTable
                        columns={columns}
                        emptyMessage={COPY.empty}
                        loading={pageQuery.isFetchingNextPage}
                        onPageSizeChange={handlePageSize}
                        onSort={handleSort}
                        pageSize={pageSize}
                        periodLabel={metadata ? plainText(metadata.period.label) : undefined}
                        precision={precision}
                        reportId={idValid ? safeId : undefined}
                        section={{ ...section, columns }}
                        sort={sort}
                      />
                    </section>
                  );
                })}
              </ErrorBoundary>
            ) : (
              <ErrorBoundary
                fallbackRef={sectionFallbackRef}
                label="Report chart"
                resetKey={boundaryResetKey}
                scope="chart-panel"
              >
                <Suspense fallback={<ChartSkeleton />}>
                  {activeSectionId !== undefined ? (
                    <ChartPanel
                      hints={view.report.presentationHints}
                      reportId={safeId}
                      sectionId={activeSectionId}
                    />
                  ) : null}
                </Suspense>
              </ErrorBoundary>
            )}

            {/* SoD: reviewers navigate into the approval workspace; approval never happens here. */}
            {metadata?.lifecycle_state === 'pending_review' && idValid ? (
              <Link className="report-viewer__review-link" to={`/approvals/reports/${safeId}`}>
                Review this report
              </Link>
            ) : null}
          </div>
        ) : null}

        {hasArtifact && !isBlockingError ? (
          <CursorPaginator
            error={
              pageQuery.isError
                ? isReportQueryError(pageQuery.error)
                  ? plainText(pageQuery.error.title)
                  : COPY.generic
                : undefined
            }
            hasMore={hasNextPage}
            key={`paginator-${pageSize}`}
            label="Report pagination"
            loading={pageQuery.isFetchingNextPage}
            nextCursor={nextCursor}
            onCursor={handleCursor}
            onPageSize={handlePageSize}
            pageSize={pageSize}
          />
        ) : null}

        {!hasArtifact &&
        !isBlockingError &&
        !showJobProgress &&
        !isLoadingFirstPage &&
        report.isError &&
        !report.isRateLimited ? (
          <StatePanel
            text={report.isDegraded ? COPY.degraded : COPY.generic}
            title="The report could not be loaded"
          >
            <button onClick={handleRetry} style={CTA_STYLE} type="button">
              Retry
            </button>
          </StatePanel>
        ) : null}
      </main>

      <div className="report-viewer__aside" data-open={asideOpen ? 'true' : 'false'}>
        {metadata !== undefined ? (
          <AsideMetadata metadata={metadata} />
        ) : (
          <aside aria-label="Report metadata and annotations" role="complementary">
            <p style={STATE_TEXT_STYLE}>Report metadata appears once the artifact has loaded.</p>
          </aside>
        )}
      </div>

      <div className="report-viewer__footer">
        {idValid ? (
          <ReportFooter reportId={safeId} />
        ) : (
          <StatePanel text={COPY.unavailable} title="Report unavailable">
            <Link style={CTA_STYLE} to={HISTORY_PATH}>
              Back to Reports
            </Link>
          </StatePanel>
        )}
      </div>
    </div>
  );
}

export default ReportViewerPage;
