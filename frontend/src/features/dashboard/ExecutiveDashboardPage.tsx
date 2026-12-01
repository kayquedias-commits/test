/**
 * Read-only executive dashboard (route /dashboard, Viewer/CFO persona, §6.3).
 *
 * Summary-first: KPI cards composed from approved-artifact summaries, each
 * value read through the same NumericCell formatting engine as the report
 * viewer — the dashboard performs zero financial computation. Values arrive as
 * backend decimal strings via `useReport` and are selected, never parsed;
 * missing cells render the em-dash sentinel, never a coerced zero. Stale or
 * cached data is never shown without the StatusIndicator marker (§7).
 *
 * Privilege-free by construction: this file imports no generation, approval,
 * rejection, or mutation affordance — they are absent from the DOM rather than
 * hidden, and export is delegated to the report viewer via the drill-through
 * link rather than duplicated here.
 *
 * SECURITY CONTRACT: every server string enters the DOM through JSX text
 * binding or an aria-label attribute only — never innerHTML or
 * dangerouslySetInnerHTML. Drill links are built only from ids matching the
 * opaque-id allowlist pattern; no financial value or entity name reaches a
 * URL, document title, or storage. The lazy chart import uses a static string
 * specifier so no backend data can influence chunk resolution.
 */

import { lazy, Suspense, useCallback, useRef, useState } from 'react';
import type { ReactElement } from 'react';
import { Link } from 'react-router-dom';

import {
  ReportQueryError,
  useReport,
  useReportSummaries,
} from '@/api/hooks/useReportQuery';
import Breadcrumbs from '@/components/layout/Breadcrumbs';
import { Badge } from '@/components/ui/Badge';
import { EmptyState } from '@/components/ui/EmptyState';
import ErrorBoundary from '@/components/ui/ErrorBoundary';
import { SkeletonBlock } from '@/components/ui/SkeletonScreen';
import { StatusIndicator } from '@/components/ui/StatusIndicator';
import { NumericCell } from '@/features/report-viewer/NumericCell';
import { formatTimestampUTC } from '@/utils/dates';
import type { ApprovalState, PrecisionMode, ReportResponse, TypedCell } from '@/types/report';

// Static import specifier — never derived from server data (chunk-injection gate).
const ChartPanel = lazy(() => import('../report-viewer/charts/ChartPanel'));

/** Miller's Law hard cap: at most nine KPI cards render without pagination. */
const MAX_CARDS = 9;
/** Manual-refresh cooldown; protects the viewer's rate-limit budget (429 backoff). */
const REFRESH_COOLDOWN_MS = 2_000;
/** Same opaque-id allowlist shape api/reports enforces before interpolation. */
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
/** ChartPanel reserves 320px from tablet up; the skeleton matches it (CLS). */
const CHART_RESERVE_PX = 320;
const SKELETON_INNER_PX = CHART_RESERVE_PX - 48;
const CARD_MIN_HEIGHT_PX = 128;
/** Accessible card name is a sentence, capped so malformed server text can't bloat it. */
const CARD_LABEL_MAX = 400;

/** Stand-in for a card whose artifact never loaded; NumericCell still owns rendering. */
const MISSING_CELL: TypedCell = Object.freeze({
  kind: 'currency',
  value: null,
  missing_reason: 'no_data',
} as const);

/** Only used for the sentinel cell, whose precision is irrelevant to the em-dash. */
const FALLBACK_PRECISION: PrecisionMode = Object.freeze({
  currency_dp: 2,
  rate_dp: 4,
  rounding: 'half_even',
  negative_convention: 'parentheses',
} as const);

const APPROVED_STATES: ReadonlySet<ApprovalState> = new Set(['approved', 'archived']);

/** Domain grouping is static copy; unknown server types fall into a neutral group. */
const DOMAIN_BY_REPORT_TYPE: Readonly<Record<string, string>> = Object.freeze({
  income_statement: 'Performance',
  balance_sheet: 'Financial Position',
  cash_flow: 'Cash & Liquidity',
  trial_balance: 'Financial Position',
});
const DEFAULT_DOMAIN = 'Other Reports';

/** Human labels for known report types; unrecognized slugs render verbatim as text. */
const REPORT_TYPE_LABELS: Readonly<Record<string, string>> = Object.freeze({
  income_statement: 'Income Statement',
  balance_sheet: 'Balance Sheet',
  cash_flow: 'Cash Flow Statement',
  trial_balance: 'Trial Balance',
});

const EM_DASH = '\u2014';
const UP_ICON = '\u25B2';
const DOWN_ICON = '\u25BC';
const ELLIPSIS = '\u2026';
const APO = '\u2019';
const ARROW = '\u2192';

const PAGE_CSS = `
.dashboard-exec {
  box-sizing: border-box;
  max-width: 1280px;
  margin: 0 auto;
  padding: var(--space-8, 32px) var(--space-6, 24px);
  display: flex;
  flex-direction: column;
  gap: var(--space-6, 24px);
}
.dashboard-exec *, .dashboard-exec *::before, .dashboard-exec *::after { box-sizing: inherit; }

.dashboard-exec__skip-link {
  position: absolute;
  left: -9999px;
  top: 0;
  z-index: 1;
  min-height: 44px;
  display: inline-flex;
  align-items: center;
  padding: 0 var(--space-4, 16px);
  background: var(--color-surface, #ffffff);
  color: var(--color-ink, #0f172a);
  border-radius: var(--radius-md, 8px);
  box-shadow: var(--shadow-md);
  font-size: var(--text-sm, 14px);
  font-weight: var(--font-medium, 500);
}
.dashboard-exec__skip-link:focus { left: var(--space-4, 16px); top: var(--space-4, 16px); }

.dashboard-exec__header {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--space-4, 16px);
}
.dashboard-exec__heading-group { display: flex; flex-direction: column; gap: var(--space-2, 8px); min-width: 0; }
.dashboard-exec__title {
  margin: 0;
  font-size: var(--text-3xl, 30px);
  font-weight: var(--font-bold, 700);
  line-height: var(--leading-tight, 1.25);
  color: var(--color-ink, #0f172a);
}
.dashboard-exec__subtitle {
  margin: 0;
  font-size: var(--text-sm, 14px);
  line-height: var(--leading-normal, 1.5);
  color: var(--color-ink-muted, #64748b);
}
.dashboard-exec__header-side { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-3, 12px); }

.dashboard-exec__refresh {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: var(--space-2, 8px);
  min-height: 44px;
  min-width: 44px;
  padding: 0 var(--space-4, 16px);
  border: 1px solid var(--color-border, #e2e8f0);
  border-radius: var(--radius-md, 8px);
  background: var(--color-surface, #ffffff);
  color: var(--color-ink, #0f172a);
  font-size: var(--text-sm, 14px);
  font-weight: var(--font-medium, 500);
  cursor: pointer;
  transition: box-shadow var(--transition-base, 200ms ease-out), opacity var(--transition-fast, 150ms ease-out);
}
.dashboard-exec__refresh:hover:not(:disabled) { box-shadow: var(--shadow-sm); }
.dashboard-exec__refresh:focus-visible { outline: 2px solid var(--color-primary, #2563eb); outline-offset: 2px; }
.dashboard-exec__refresh:disabled { opacity: 0.5; cursor: default; }
.dashboard-exec__refresh-icon { display: inline-flex; }
.dashboard-exec__refresh-icon--spin { animation: dashboardExecSpin 600ms ease-in-out infinite; }
@keyframes dashboardExecSpin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }

.dashboard-exec__banner {
  display: flex;
  flex-direction: column;
  gap: var(--space-2, 8px);
  padding: var(--space-4, 16px);
  border-radius: var(--radius-md, 8px);
  background: var(--status-stale-bg, rgba(245, 158, 11, 0.08));
  color: var(--status-stale-text, #92400e);
  font-size: var(--text-sm, 14px);
  line-height: var(--leading-normal, 1.5);
}
.dashboard-exec__banner--error {
  background: var(--status-degraded-bg, rgba(220, 38, 38, 0.06));
  color: var(--color-ink, #0f172a);
}
.dashboard-exec__banner-title { margin: 0; font-size: var(--text-base, 16px); font-weight: var(--font-semibold, 600); }
.dashboard-exec__banner-text { margin: 0; max-width: 65ch; }
.dashboard-exec__banner-steps { margin: 0; padding-left: var(--space-4, 16px); font-size: var(--text-sm, 14px); color: var(--color-ink-muted, #64748b); }
.dashboard-exec__retry {
  align-self: flex-start;
  min-height: 44px;
  min-width: 44px;
  padding: 0 var(--space-4, 16px);
  border: 1px solid var(--color-primary, #2563eb);
  border-radius: var(--radius-md, 8px);
  background: var(--color-primary, #2563eb);
  color: #ffffff;
  font-size: var(--text-sm, 14px);
  font-weight: var(--font-medium, 500);
  cursor: pointer;
}
.dashboard-exec__retry:focus-visible { outline: 2px solid var(--color-primary, #2563eb); outline-offset: 2px; }
.dashboard-exec__home-link { color: var(--color-primary, #2563eb); font-weight: var(--font-medium, 500); }

.dashboard-exec__groups { display: flex; flex-direction: column; gap: var(--space-12, 48px); }
.dashboard-exec__group { display: flex; flex-direction: column; gap: var(--space-3, 12px); }
.dashboard-exec__group-title {
  margin: 0;
  font-size: var(--text-sm, 14px);
  font-weight: var(--font-semibold, 600);
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--color-ink-muted, #64748b);
}
.dashboard-exec__grid {
  display: grid;
  grid-template-columns: 1fr;
  column-gap: var(--space-4, 16px);
  row-gap: var(--space-6, 24px);
}
@media (min-width: 768px) { .dashboard-exec__grid { grid-template-columns: repeat(2, 1fr); } }
@media (min-width: 1024px) { .dashboard-exec__grid { grid-template-columns: repeat(3, 1fr); } }
.dashboard-exec__grid--refreshing { opacity: 0.6; pointer-events: none; transition: opacity var(--transition-fast, 150ms ease-out); }

.dashboard-exec-card {
  display: flex;
  flex-direction: column;
  gap: var(--space-2, 8px);
  min-height: ${CARD_MIN_HEIGHT_PX}px;
  padding: var(--space-6, 24px);
  background: var(--color-surface, #ffffff);
  border: 1px solid var(--color-border, #e2e8f0);
  border-radius: var(--radius-lg, 12px);
  box-shadow: var(--shadow-sm);
  color: inherit;
  text-decoration: none;
  transition: box-shadow var(--transition-base, 200ms ease-out), transform var(--transition-base, 200ms ease-out);
}
a.dashboard-exec-card:hover { box-shadow: var(--shadow-md); transform: translateY(-2px); }
a.dashboard-exec-card:focus-visible {
  outline: 2px solid var(--color-primary, #2563eb);
  outline-offset: 2px;
  box-shadow: var(--shadow-md);
}
.dashboard-exec-card__entity {
  margin: 0;
  font-size: var(--text-sm, 14px);
  font-weight: var(--font-semibold, 600);
  line-height: var(--leading-normal, 1.5);
  color: var(--color-ink-muted, #64748b);
  overflow-wrap: anywhere;
}
.dashboard-exec-card__label {
  margin: 0;
  font-size: var(--text-base, 16px);
  font-weight: var(--font-medium, 500);
  line-height: var(--leading-tight, 1.25);
  color: var(--color-ink, #0f172a);
  overflow-wrap: anywhere;
}
.dashboard-exec-card__value { width: 100%; border-collapse: collapse; }
.dashboard-exec-card__value td { padding: 0; min-width: 120px; }
.dashboard-exec-card__value .report-viewer-numeric-cell__value {
  font-size: var(--text-2xl, 24px);
  font-weight: var(--font-bold, 700);
  line-height: var(--leading-tight, 1.25);
  color: var(--color-ink, #0f172a);
}
.dashboard-exec-card__value-loading { display: block; }
.dashboard-exec-card__sign {
  display: inline-flex;
  align-items: center;
  gap: var(--space-1, 4px);
  font-size: var(--text-xs, 12px);
  font-weight: var(--font-medium, 500);
  color: var(--color-ink-muted, #64748b);
}
.dashboard-exec-card__meta { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2, 8px); }
.dashboard-exec-card__period {
  font-size: var(--text-xs, 12px);
  color: var(--color-ink-muted, #64748b);
  overflow-wrap: anywhere;
}
.dashboard-exec-card__action {
  margin-top: auto;
  font-size: var(--text-sm, 14px);
  font-weight: var(--font-medium, 500);
  color: var(--color-primary, #2563eb);
}
.dashboard-exec-card__hint {
  margin: 0;
  font-size: var(--text-xs, 12px);
  color: var(--color-ink-muted, #64748b);
}

.dashboard-exec-chart {
  margin-top: var(--space-8, 32px);
  min-height: ${CHART_RESERVE_PX}px;
}
.dashboard-exec-chart__title {
  margin: 0 0 var(--space-3, 12px);
  font-size: var(--text-lg, 18px);
  font-weight: var(--font-semibold, 600);
  line-height: var(--leading-tight, 1.25);
  color: var(--color-ink, #0f172a);
}
.dashboard-exec-skeleton-chart {
  min-height: ${CHART_RESERVE_PX}px;
  padding: var(--space-6, 24px);
  background: var(--color-surface, #ffffff);
  border: 1px solid var(--color-border, #e2e8f0);
  border-radius: var(--radius-lg, 12px);
}

.dashboard-exec__footer {
  display: flex;
  flex-direction: column;
  gap: var(--space-1, 4px);
  border-top: 1px solid var(--color-border, #e2e8f0);
  padding-top: var(--space-4, 16px);
  margin: 0;
  font-size: var(--text-xs, 12px);
  line-height: var(--leading-normal, 1.5);
  color: var(--color-ink-muted, #64748b);
}
.dashboard-exec__footer p { margin: 0; }

.dashboard-exec__sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  margin: -1px;
  padding: 0;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  clip-path: inset(50%);
  white-space: nowrap;
  border-style: none;
}

@media (prefers-reduced-motion: reduce) {
  .dashboard-exec-card,
  .dashboard-exec__grid--refreshing,
  .dashboard-exec__refresh { transition-duration: 0ms; }
  .dashboard-exec__refresh-icon--spin { animation: none; }
  a.dashboard-exec-card:hover { transform: none; }
}
`;

type SummaryItem = ReturnType<typeof useReportSummaries>['items'][number];
type DetailSurface = ReturnType<typeof useReport>;

interface Headline {
  cell: TypedCell;
  columnLabel: string;
  precision: PrecisionMode;
}

interface ChartSource {
  reportId: string;
  sectionId: string;
  hints: ReportResponse['presentation_hints'];
}

/**
 * Selects the headline cell of a report artifact: the last subtotal row (else
 * the last row) of the first data section, first numeric column present. A
 * deterministic pick of a backend cell — the decimal string is never parsed.
 */
function selectHeadlineCell(report: ReportResponse | undefined): Headline | undefined {
  const section = report?.data_sections[0];
  if (!report || section === undefined || section.rows.length === 0) return undefined;

  let row = section.rows[section.rows.length - 1];
  for (let i = section.rows.length - 1; i >= 0; i -= 1) {
    if (section.rows[i].is_subtotal === true) {
      row = section.rows[i];
      break;
    }
  }

  for (const column of section.columns) {
    if (column.kind !== 'currency' && column.kind !== 'rate' && column.kind !== 'integer') continue;
    const cell = row.cells[column.id];
    if (cell !== undefined) {
      return { cell, columnLabel: column.label, precision: report.report_metadata.precision };
    }
  }
  return undefined;
}

function isMissingCell(cell: TypedCell | undefined): boolean {
  return cell === undefined || cell.value === null || String(cell.value).trim() === '';
}

/** Sign caption from the raw decimal-string prefix only — no arithmetic, no float. */
function signCaption(cell: TypedCell | undefined): { icon: string; text: string } {
  if (isMissingCell(cell)) return { icon: EM_DASH, text: 'No data available' };
  const raw = String(cell?.value).trim();
  if (raw.startsWith('-')) return { icon: DOWN_ICON, text: 'Negative value' };
  return { icon: UP_ICON, text: 'Positive value' };
}

/** Screen-reader mirror of the value: verbatim backend string, sign in words. */
function valueMirrorText(cell: TypedCell | undefined, loadFailed: boolean): string {
  if (loadFailed) return 'Value could not be loaded. Open the report for details';
  if (isMissingCell(cell)) return 'No data available';
  const raw = String(cell?.value).trim();
  return raw.startsWith('-') ? `negative ${raw.slice(1)}` : raw;
}

/** Detail queries carry the artifact on the shared query surface (`data.report`). */
function detailReportOf(surface: DetailSurface): ReportResponse | undefined {
  const fromData = (surface.data as { report?: ReportResponse } | undefined)?.report;
  if (fromData !== undefined) return fromData;
  return (surface as unknown as { report?: ReportResponse }).report;
}

/** Newest ISO-UTC stamp of the visible set; string compare is exact for same-offset stamps. */
function newestGeneratedAt(items: SummaryItem[]): string | undefined {
  let newest: string | undefined;
  for (const item of items) {
    const stamp = item.generated_at_utc;
    if (typeof stamp !== 'string' || stamp.length === 0) continue;
    if (newest === undefined || stamp > newest) newest = stamp;
  }
  return newest;
}

function domainFor(reportType: string): string {
  return DOMAIN_BY_REPORT_TYPE[reportType] ?? DEFAULT_DOMAIN;
}

function typeLabelFor(reportType: string): string {
  return REPORT_TYPE_LABELS[reportType] ?? reportType;
}

function periodLabelOf(summary: SummaryItem): string {
  return typeof summary.period?.label === 'string' ? summary.period.label : '';
}

function groupByDomain(items: SummaryItem[]): Array<{ domain: string; items: SummaryItem[] }> {
  const groups: Array<{ domain: string; items: SummaryItem[] }> = [];
  for (const item of items) {
    const domain = domainFor(item.report_type);
    const existing = groups.find((group) => group.domain === domain);
    if (existing) existing.items.push(item);
    else groups.push({ domain, items: [item] });
  }
  return groups;
}

function RefreshIcon({ spinning }: { spinning: boolean }): ReactElement {
  return (
    <span
      className={
        spinning
          ? 'dashboard-exec__refresh-icon dashboard-exec__refresh-icon--spin'
          : 'dashboard-exec__refresh-icon'
      }
    >
      <svg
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
        <path d="M20 12a8 8 0 1 1-2.34-5.66" />
        <path d="M20 4v4h-4" />
      </svg>
    </span>
  );
}

/** KPI value slot — NumericCell is the only renderer, so formatting matches the viewer verbatim. */
function KpiValue({ headline }: { headline: Headline | undefined }): ReactElement {
  const cell = headline?.cell ?? MISSING_CELL;
  const precision = headline?.precision ?? FALLBACK_PRECISION;
  return (
    <table className="dashboard-exec-card__value" aria-hidden="true">
      <tbody>
        <tr>
          <NumericCell value={cell} precision={precision} isTotal />
        </tr>
      </tbody>
    </table>
  );
}

function KpiCardSkeleton(): ReactElement {
  return (
    <div className="dashboard-exec-card" aria-hidden="true">
      <SkeletonBlock width="55%" height={14} />
      <SkeletonBlock width="75%" height={16} />
      <SkeletonBlock width="100%" height={30} radius={8} />
      <SkeletonBlock width="40%" height={12} />
      <SkeletonBlock width="30%" height={12} />
    </div>
  );
}

function DetailSkeletonGrid(): ReactElement {
  return (
    <div role="status" aria-busy="true" aria-live="polite">
      <span className="dashboard-exec__sr-only">{`Preparing your summary${ELLIPSIS}`}</span>
      <div className="dashboard-exec__groups">
        <section className="dashboard-exec__group" aria-label="Loading key metrics">
          <div className="dashboard-exec__grid" aria-hidden="true">
            {Array.from({ length: MAX_CARDS }, (_, index) => (
              <KpiCardSkeleton key={`sk-${index}`} />
            ))}
          </div>
        </section>
        <div className="dashboard-exec-skeleton-chart" aria-hidden="true">
          <SkeletonBlock width="100%" height={SKELETON_INNER_PX} radius={8} />
        </div>
      </div>
    </div>
  );
}

interface KpiCardProps {
  summary: SummaryItem;
  headline: Headline | undefined;
  detail: DetailSurface;
}

/**
 * One summary-first KPI card: entity + metric label, backend-formatted value,
 * sign caption (icon + text, never colour alone), lifecycle badge, and the
 * drill-through affordance. Read-only by design — no mutation control exists
 * in this subtree.
 */
function KpiCard({ summary, headline, detail }: KpiCardProps): ReactElement {
  const detailPending = detail.data === undefined && !detail.isError;
  const caption = signCaption(headline?.cell);
  const mirror = valueMirrorText(headline?.cell, detail.isError);
  const entityName = summary.entity?.name ?? '';
  const typeLabel = typeLabelFor(summary.report_type);
  const periodLabel = periodLabelOf(summary);
  const cardLabel = headline?.columnLabel ?? typeLabel;
  const linkable = OPAQUE_ID_PATTERN.test(summary.report_id);

  return (
    <div className="dashboard-exec-card">
      <p className="dashboard-exec-card__entity">{entityName}</p>
      <h3 className="dashboard-exec-card__label">{cardLabel}</h3>
      {detailPending ? (
        <span className="dashboard-exec-card__value-loading" aria-hidden="true">
          <SkeletonBlock width="100%" height={30} radius={8} />
        </span>
      ) : (
        <KpiValue headline={headline} />
      )}
      <span className="dashboard-exec__sr-only">{`${entityName}, ${cardLabel}: ${mirror}.`}</span>
      <span className="dashboard-exec-card__sign">
        <span aria-hidden="true">{caption.icon}</span>
        {caption.text}
      </span>
      <span className="dashboard-exec-card__meta">
        <Badge state={summary.lifecycle_state} size="sm" />
        {periodLabel !== '' && <span className="dashboard-exec-card__period">{periodLabel}</span>}
      </span>
      {linkable ? (
        <span className="dashboard-exec-card__action">
          {`View: ${typeLabel} `}
          <span aria-hidden="true">{ARROW}</span>
        </span>
      ) : (
        <p className="dashboard-exec-card__hint">Report link unavailable — open report history.</p>
      )}
    </div>
  );
}

/**
 * Card wrapper: the whole card is the drill-through `<Link>` when the id
 * passes the opaque-id allowlist (a card that fails validation renders as a
 * plain container, so an unvalidated id never reaches an `href`). The link's
 * accessible name is one full sentence — metric, value mirror, sign — so AT
 * users receive the same summary in a single stop.
 */
function KpiCardLink(props: KpiCardProps): ReactElement {
  const { summary, headline, detail } = props;
  if (!OPAQUE_ID_PATTERN.test(summary.report_id)) {
    return <KpiCard {...props} />;
  }

  const typeLabel = typeLabelFor(summary.report_type);
  const periodLabel = periodLabelOf(summary) || 'period unavailable';
  const cardLabel = headline?.columnLabel ?? typeLabel;
  const mirror = valueMirrorText(headline?.cell, detail.isError);
  const caption = signCaption(headline?.cell);
  const sentence =
    `${typeLabel} for ${summary.entity?.name ?? 'your organization'}, ${periodLabel}. ` +
    `${cardLabel}: ${mirror}. ${caption.text}. Open the report for full figures and export.`;

  return (
    <Link
      to={`/reports/${summary.report_id}`}
      className="dashboard-exec-card"
      aria-label={sentence.slice(0, CARD_LABEL_MAX)}
    >
      <KpiCard {...props} />
    </Link>
  );
}

/**
 * Executive dashboard page: approved-report KPI cards grouped by domain
 * (≤ 9 total), one lazy consolidated trend figure behind an ErrorBoundary,
 * refresh with cooldown, always-on freshness marker, and guided empty/error
 * states. Viewer-only surface: no generate/approve/reject control is composed.
 */
export function ExecutiveDashboardPage(): ReactElement {
  const summaries = useReportSummaries({});
  const lastRefreshAt = useRef<number>(0);
  const [spinArmed, setSpinArmed] = useState<boolean>(false);

  const cards = summaries.items
    .filter((item) => APPROVED_STATES.has(item.lifecycle_state))
    .slice(0, MAX_CARDS);

  // Fixed hook slots: hooks must run unconditionally, so exactly MAX_CARDS
  // detail queries exist and unoccupied slots carry an undefined id (disabled).
  const detailIds: Array<string | undefined> = Array.from({ length: MAX_CARDS }, (_, index) => {
    const id = cards[index]?.report_id;
    return id !== undefined && OPAQUE_ID_PATTERN.test(id) ? id : undefined;
  });
  const d0 = useReport(detailIds[0]);
  const d1 = useReport(detailIds[1]);
  const d2 = useReport(detailIds[2]);
  const d3 = useReport(detailIds[3]);
  const d4 = useReport(detailIds[4]);
  const d5 = useReport(detailIds[5]);
  const d6 = useReport(detailIds[6]);
  const d7 = useReport(detailIds[7]);
  const d8 = useReport(detailIds[8]);
  const details: DetailSurface[] = [d0, d1, d2, d3, d4, d5, d6, d7, d8];

  let chartSource: ChartSource | undefined;
  for (const surface of details) {
    const report = detailReportOf(surface);
    const directive = report?.presentation_hints?.chart_directives?.find(
      (item) => item.suggested_type !== 'none',
    );
    if (report !== undefined && directive !== undefined) {
      chartSource = {
        reportId: report.report_metadata.report_id,
        sectionId: directive.section_id,
        hints: report.presentation_hints,
      };
      break;
    }
  }

  const handleRefresh = useCallback(() => {
    const now = Date.now();
    if (now - lastRefreshAt.current < REFRESH_COOLDOWN_MS) return;
    lastRefreshAt.current = now;
    setSpinArmed(true);
    void summaries.refetch();
    for (const surface of details) void surface.refetch();
  }, [summaries.refetch, details]);

  const isLoading = summaries.isPending && !summaries.isError;
  const hasData = !summaries.isPending && !summaries.isError && cards.length > 0;
  const isRefreshing = summaries.isFetching && hasData;
  const newest = newestGeneratedAt(cards);
  const queryError = summaries.error instanceof ReportQueryError ? summaries.error : null;
  const statusText = isLoading
    ? `Loading financial summary${ELLIPSIS}`
    : summaries.isError
      ? 'Could not load summary'
      : 'Summary loaded';

  let content: ReactElement;
  if (summaries.isAuthExpired) {
    content = (
      <section className="dashboard-exec__banner" role="status" aria-live="polite">
        <p className="dashboard-exec__banner-title">Your session has expired</p>
        <p className="dashboard-exec__banner-text">
          Sign in again to continue. You return here after signing in.
        </p>
      </section>
    );
  } else if (summaries.isForbidden) {
    content = (
      <section className="dashboard-exec__banner dashboard-exec__banner--error" role="alert">
        <p className="dashboard-exec__banner-title">You no longer have access to this dashboard</p>
        <p className="dashboard-exec__banner-text">
          Your role may have been updated. Contact your administrator if you believe this is a
          mistake.
        </p>
        <Link to="/" className="dashboard-exec__home-link">
          Return to Home
        </Link>
      </section>
    );
  } else if (isLoading) {
    content = <DetailSkeletonGrid />;
  } else if (summaries.isError) {
    content = (
      <section className="dashboard-exec__banner dashboard-exec__banner--error" role="alert">
        <p className="dashboard-exec__banner-title">
          {queryError?.title ?? `We couldn${APO}t load your financial summary`}
        </p>
        <ul className="dashboard-exec__banner-steps">
          {(queryError?.nextSteps ?? ['Check your connection and try again.']).map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ul>
        {queryError?.correlationId !== undefined && (
          <p className="dashboard-exec__banner-text">
            {`Support reference: ${queryError.correlationId}`}
          </p>
        )}
        <button
          type="button"
          className="dashboard-exec__retry"
          onClick={() => void summaries.refetch()}
        >
          Retry
        </button>
      </section>
    );
  } else if (summaries.isEmpty || cards.length === 0) {
    content = (
      <EmptyState
        title="No approved reports yet"
        description="Once a controller approves a report, it appears here as a consolidated summary."
        action={
          <Link
            to="/reports"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              minHeight: 44,
              minWidth: 44,
              padding: '0 16px',
              color: 'var(--color-primary, #2563eb)',
              fontWeight: 500,
            }}
          >
            View report history
          </Link>
        }
      />
    );
  } else {
    content = (
      <div className="dashboard-exec__groups">
        {groupByDomain(cards).map((group) => (
          <section className="dashboard-exec__group" key={group.domain} aria-label={group.domain}>
            <h2 className="dashboard-exec__group-title">{group.domain}</h2>
            <div
              className={`dashboard-exec__grid${
                isRefreshing ? ' dashboard-exec__grid--refreshing' : ''
              }`}
            >
              {group.items.map((item) => {
                const surface = details[cards.indexOf(item)];
                return (
                  <KpiCardLink
                    key={item.report_id}
                    summary={item}
                    headline={selectHeadlineCell(detailReportOf(surface))}
                    detail={surface}
                  />
                );
              })}
            </div>
          </section>
        ))}

        {chartSource !== undefined && (
          <section className="dashboard-exec-chart" aria-labelledby="dashboard-exec-chart-title">
            <h2 className="dashboard-exec-chart__title" id="dashboard-exec-chart-title">
              Consolidated trend
            </h2>
            <ErrorBoundary
              scope="executive-dashboard-chart"
              label="The consolidated trend chart"
              resetKey={chartSource.reportId}
              fallbackRef={{ reportId: chartSource.reportId }}
            >
              <Suspense
                fallback={
                  <div className="dashboard-exec-skeleton-chart" aria-busy="true">
                    <SkeletonBlock width="100%" height={SKELETON_INNER_PX} radius={8} />
                  </div>
                }
              >
                <ChartPanel
                  reportId={chartSource.reportId}
                  sectionId={chartSource.sectionId}
                  hints={chartSource.hints}
                />
              </Suspense>
            </ErrorBoundary>
          </section>
        )}
      </div>
    );
  }

  return (
    <div className="dashboard-exec">
      <style>{PAGE_CSS}</style>
      <a className="dashboard-exec__skip-link" href="#dashboard-main">
        Skip to financial summary
      </a>

      <header className="dashboard-exec__header">
        <div className="dashboard-exec__heading-group">
          <Breadcrumbs items={[{ label: 'Home', to: '/' }, { label: 'Dashboard' }]} />
          <h1 className="dashboard-exec__title">Financial Dashboard</h1>
          <p className="dashboard-exec__subtitle">All figures sourced from approved reports</p>
        </div>
        <div className="dashboard-exec__header-side">
          {hasData && (summaries.isStale || summaries.freshness !== 'fresh') && (
            <StatusIndicator
              freshness={summaries.freshness}
              age={summaries.isStale ? newest : undefined}
            />
          )}
          <button
            type="button"
            className="dashboard-exec__refresh"
            onClick={handleRefresh}
            disabled={summaries.isFetching || summaries.isRateLimited}
            aria-busy={summaries.isFetching || undefined}
          >
            <RefreshIcon spinning={spinArmed && summaries.isFetching} />
            {summaries.isFetching ? `Refreshing${ELLIPSIS}` : 'Refresh'}
          </button>
        </div>
      </header>

      <p className="dashboard-exec__sr-only" role="status" aria-live="polite">
        {statusText}
      </p>

      {summaries.isRateLimited && (
        <p className="dashboard-exec__banner" role="status" aria-live="polite">
          {summaries.retryAfterSeconds !== undefined
            ? `System processing peak load ${EM_DASH} retry available in about ${summaries.retryAfterSeconds} seconds.`
            : `System processing peak load ${EM_DASH} please wait before refreshing again.`}
        </p>
      )}

      <main id="dashboard-main" aria-label="Executive financial summary" aria-busy={isLoading}>
        {content}
      </main>

      <footer className="dashboard-exec__footer">
        {newest !== undefined && <p>{`Data as of ${formatTimestampUTC(newest)}.`}</p>}
        <p>All figures from approved reports. To export, open a report and use its export menu.</p>
      </footer>
    </div>
  );
}

export default ExecutiveDashboardPage;
