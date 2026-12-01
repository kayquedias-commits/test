/**
 * ReportFooter — the single de-emphasized disclosure caption beneath the
 * report body (§2.2/§2.4): rounding variance, precision mode, fiscal period,
 * data-snapshot id, and version stamp, each drillable via Tooltip, plus a
 * flagged-data count link.
 *
 * Pure presentational: composes display strings from cached `report_metadata`
 * through the formatting/dates utilities only. Performs no financial
 * computation, no I/O, and no state mutation. Every backend-sourced value is
 * rendered as a JSX text node (React auto-escaping); none is placed in a URL,
 * document title, or raw-HTML sink.
 */

import { useMemo } from 'react';
import type { ReactElement, ReactNode } from 'react';

import { selectReportSummary, useReportStore } from '@/app/store';
import type { ReportState } from '@/app/store';
import { Tooltip } from '@/components/ui/Tooltip';
import { fiscalPeriodLabel, parseUtc } from '@/utils/dates';
import { MISSING_DISPLAY, formatVariance, isMissing } from '@/utils/formatting';
import type { PeriodInfo } from '@/types/report';

export interface ReportFooterProps {
  /** Opaque report id (UUID/ULID); the route pattern carries the same id. */
  reportId: string;
}

/** Anchor owned by the report viewer; the flag link only references it. */
const FLAGGED_ROWS_ANCHOR = 'flagged-rows';

/** String-only zero probe — no float parse, per the formatting.ts invariant. */
const ZERO_VARIANCE_PATTERN = /^-?0+(?:\.0+)?$/;

const VARIANCE_HELP =
  'Cumulative difference between the line-item values shown and this report\u2019s totals, ' +
  'caused by applying fixed-decimal (round-half-to-even) rounding to each figure. ' +
  'Disclosed per the report\u2019s precision rules.';

const VARIANCE_UNAVAILABLE_HELP =
  'Rounding variance could not be computed for this artifact; individual figures ' +
  'may not sum precisely to the totals shown.';

function precisionHelp(precision: { currency_dp: number; rate_dp: number }): string {
  return (
    `All monetary values display to ${precision.currency_dp} decimal places; rates and ratios ` +
    `to ${precision.rate_dp}. Rounding is round-half-to-even (banker\u2019s rounding), applied ` +
    'uniformly across this report.'
  );
}

function periodHelp(jurisdiction: string): string {
  return (
    `Period boundaries follow the organization\u2019s fiscal calendar (${jurisdiction}), ` +
    'not calendar months or your local time zone.'
  );
}

const SNAPSHOT_HELP =
  'Identifier for the immutable data snapshot this report was computed from. The same ' +
  'snapshot and parameters always produce the same output. Opaque reference \u2014 not a database key.';

function versionHelp(version: number): string {
  return (
    `Version ${version} of this artifact within the lineage of re-generations for the same ` +
    'parameters. Each rejected review produces a new linked version.';
  );
}

/**
 * Resolves the human period label via `fiscalPeriodLabel` (UTC-only, host-
 * timezone-independent). `ReportMetadata.period` carries no fiscal_year, so the
 * calendar year of the period end is supplied solely to satisfy the util's
 * input gate — the backend `label` wins verbatim whenever present. On any
 * rejection (bad boundaries, out-of-range year) degrade to the raw label, then
 * to the missing sentinel; never throw into the report body.
 */
function periodLabelOf(period: PeriodInfo): string {
  try {
    const end = parseUtc(period.end_utc);
    return fiscalPeriodLabel({
      label: period.label,
      fiscal_year: Number.isNaN(end.getTime()) ? 0 : end.getUTCFullYear(),
      quarter: null,
      start_utc: period.start_utc,
      end_utc: period.end_utc,
      cutoff_utc: period.end_utc,
    });
  } catch {
    const raw = typeof period.label === 'string' ? period.label.trim().slice(0, 200) : '';
    return raw.length > 0 ? raw : MISSING_DISPLAY;
  }
}

/** Primitive-returning selector: Object.is bailout keeps subscriptions paint-cheap. */
const selectFlaggedCount =
  (reportId: string) =>
  (state: ReportState): number =>
    (state.sectionOrderById[reportId] ?? []).reduce(
      (total, sectionId) => total + (state.sectionsById[sectionId]?.missing_data_flags.length ?? 0),
      0,
    );

interface DisclosureTermProps {
  termId: string;
  help: ReactNode;
  /** Medium weight on the variance number only (Von Restorff, one salient datum). */
  emphasis?: boolean;
  /** Identifier typography for snapshot/version tokens. */
  mono?: boolean;
  /** Plain text — the Tooltip atom wraps it in its own focusable trigger. */
  children: string;
}

function DisclosureTerm({ termId, help, emphasis, mono, children }: DisclosureTermProps): ReactElement {
  const classes = ['report-footer__term'];
  if (emphasis) classes.push('report-footer__term--emphasis');
  if (mono) classes.push('report-footer__term--mono');
  return (
    <span className={classes.join(' ')}>
      <Tooltip id={`report-footer-${termId}`} content={help} placement="top">
        {children}
      </Tooltip>
    </span>
  );
}

function Separator(): ReactElement {
  return (
    <span className="report-footer__sep" aria-hidden="true">
      {'\u00b7'}
    </span>
  );
}

function FlaggedIcon(): ReactElement {
  return (
    <svg
      className="report-footer__flag-icon"
      width="12"
      height="12"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
      <line x1="12" y1="9" x2="12" y2="13" />
      <line x1="12" y1="17" x2="12.01" y2="17" />
    </svg>
  );
}

/** Static literal only — no backend value is ever interpolated into this CSS. */
const FOOTER_STYLES = `
.report-footer{display:flex;flex-wrap:wrap;align-items:center;column-gap:8px;row-gap:4px;box-sizing:border-box;min-height:34px;padding:8px 16px;margin-top:16px;background:#f9fafb;color:#6b7280;font-size:12px;font-weight:400;line-height:1.5;letter-spacing:.01em;contain:layout;}
.report-footer__line{display:flex;flex-wrap:wrap;align-items:baseline;column-gap:8px;margin:0;}
.report-footer__sep{flex-shrink:0;color:rgba(107,114,128,.4);}
.report-footer__term .ui-tooltip__trigger{position:relative;cursor:help;color:inherit;text-decoration:underline;text-decoration-style:dotted;text-decoration-color:rgba(107,114,128,.6);text-underline-offset:2px;border-radius:2px;transition:color 150ms ease-out,text-decoration-color 150ms ease-out;}
.report-footer__term .ui-tooltip__trigger::before{content:'';position:absolute;top:-11px;right:-6px;bottom:-11px;left:-6px;}
.report-footer__term .ui-tooltip__trigger:hover{color:#4b5563;text-decoration-color:#4b5563;}
.report-footer__term .ui-tooltip__trigger:focus-visible{outline:2px solid #2563eb;outline-offset:2px;}
.report-footer__term--emphasis .ui-tooltip__trigger{font-weight:500;}
.report-footer__term--mono .ui-tooltip__trigger{font-family:ui-monospace,'Cascadia Code','JetBrains Mono',monospace;}
.report-footer__flag-link{position:relative;display:inline-flex;align-items:center;gap:4px;margin-inline:8px;color:#2563eb;text-underline-offset:2px;transition:color 150ms ease-out;}
.report-footer__flag-link::before{content:'';position:absolute;top:-12px;right:-8px;bottom:-12px;left:-8px;}
.report-footer__flag-link:hover{color:#1d4ed8;text-decoration:underline;}
.report-footer__flag-link:focus-visible{outline:2px solid #2563eb;outline-offset:2px;}
@media (max-width:767px){.report-footer{min-height:68px;}.report-footer__flag-link{margin-inline:0;}}
`;

/**
 * Document-level disclosure footer for one report version. The container always
 * renders (reserved line height keeps the footer CLS-neutral); terms appear or
 * drop without shifting layout. A zero variance is omitted, a non-computable
 * variance renders the em-dash sentinel with an explanatory tooltip.
 */
export function ReportFooter({ reportId }: ReportFooterProps): ReactElement {
  const selectSummary = useMemo(() => selectReportSummary(reportId), [reportId]);
  const report = useReportStore(selectSummary);
  const selectFlags = useMemo(() => selectFlaggedCount(reportId), [reportId]);
  const flaggedCount = useReportStore(selectFlags);

  const metadata = report?.metadata ?? null;

  if (metadata === null) {
    return (
      <footer
        id="report-footer"
        className="report-footer"
        role="contentinfo"
        aria-label="Report disclosures and provenance"
      >
        <style>{FOOTER_STYLES}</style>
        <small className="report-footer__line">{MISSING_DISPLAY}</small>
      </footer>
    );
  }

  const varianceRaw = metadata.rounding_variance;
  const varianceUnavailable = isMissing(varianceRaw);
  const varianceIsZero = !varianceUnavailable && ZERO_VARIANCE_PATTERN.test(varianceRaw.trim());
  const periodLabel = periodLabelOf(metadata.period);
  const snapshotId =
    typeof metadata.data_snapshot_id === 'string' && metadata.data_snapshot_id.length > 0
      ? metadata.data_snapshot_id
      : MISSING_DISPLAY;
  const versionLabel = Number.isInteger(metadata.version_no)
    ? `v${metadata.version_no}`
    : MISSING_DISPLAY;

  return (
    <footer
      id="report-footer"
      className="report-footer"
      role="contentinfo"
      aria-label="Report disclosures and provenance"
    >
      <style>{FOOTER_STYLES}</style>
      <small className="report-footer__line">
        {!varianceIsZero && (
          <>
            <DisclosureTerm
              termId="variance"
              help={varianceUnavailable ? VARIANCE_UNAVAILABLE_HELP : VARIANCE_HELP}
              emphasis
            >
              {`Total rounding variance: ${varianceUnavailable ? MISSING_DISPLAY : formatVariance(varianceRaw)}`}
            </DisclosureTerm>
            <Separator />
          </>
        )}
        <DisclosureTerm termId="precision" help={precisionHelp(metadata.precision)}>
          {`Precision: ${metadata.precision.currency_dp} dp`}
        </DisclosureTerm>
        <Separator />
        <DisclosureTerm termId="period" help={periodHelp(metadata.fiscal_calendar.jurisdiction)}>
          {`Period: ${periodLabel}`}
        </DisclosureTerm>
        <Separator />
        <DisclosureTerm termId="snapshot" help={SNAPSHOT_HELP} mono>
          {`Snapshot: ${snapshotId}`}
        </DisclosureTerm>
        <Separator />
        <DisclosureTerm termId="version" help={versionHelp(metadata.version_no)} mono>
          {`Version: ${versionLabel}`}
        </DisclosureTerm>
        {flaggedCount > 0 && (
          <>
            <Separator />
            <a
              className="report-footer__flag-link"
              href={`#${FLAGGED_ROWS_ANCHOR}`}
              aria-label={`View ${flaggedCount} data points flagged in this report`}
            >
              <FlaggedIcon />
              {flaggedCount === 1 ? '1 data point flagged' : `${flaggedCount} data points flagged`}
            </a>
          </>
        )}
      </small>
    </footer>
  );
}
