/**
 * Read-through fiscal-calendar source shared by the report wizard's period picker
 * and the admin calendar editor (config-as-data, §9).
 *
 * One fetch/copy convention for one logical dataset: `useFiscalCalendars` in
 * `api/hooks/useConfiguration.ts` stays the sole owner of the query key, the
 * `staleTime`, the retry policy and the `adminConfigSlice` seed. This module adds
 * only what both consumers need on top of that cache entry — raw
 * `FiscalCalendar` domain objects (the picker's and the editor's prop shape),
 * jurisdiction scoping, a deterministic display order, and period resolution.
 *
 * Invalidation contract (do not duplicate it here): an admin calendar/config write
 * invalidates `configurationKeys.fiscalCalendars` and calls
 * `useAdminConfigStore.getState().invalidate()` from the write path in
 * `api/hooks/useConfiguration.ts`. Both consumers read the same cache entry, so a
 * corrected fiscal-year boundary reaches the picker and the editor in the same
 * render cycle; this hook reflects it on the next read without a remount.
 *
 * No retry loop lives here either: the query client plus `apiClient`'s 429/5xx
 * backoff own re-failure. A second `useEffect`-driven refetch would compound
 * retries against the backend's per-token rate limit — `refetch` (forwarded from
 * the delegate) is the only recovery affordance a consumer may use.
 *
 * @security Read-only: this file issues no request and exposes no mutation path,
 * so no CSRF-sensitive operation can be reached through it. It never reads,
 * duplicates or re-exposes tokens, CSRF values or JWT claims — the session
 * jurisdiction is used only to pick which already-fetched calendars to show, and
 * the server remains authoritative for jurisdiction scope. Server-authored strings
 * (calendar labels, jurisdiction names, boundary labels) are carried as plain
 * strings for JSX-text rendering only, never as markup, class names or `href`/
 * `src`/`style` values. `fiscalLabel` and `calendarId` are matched against strict
 * patterns and a fetched-id allowlist before any parsing, and surfaced copy is
 * selected from the static tables below — an invalid label is never echoed back
 * (CWE-20, CWE-79, CWE-209).
 *
 * @critical Timezone purity. Boundary instants come only from a period's
 * `start_utc` / `end_utc` / `cutoff_utc` through `parseUtc` (UTC getters, with
 * `toUtcIso` for the `YYYY-MM-DD` keys). No local-time `Date` getter
 * (`getHours`, `getMonth`, `toLocaleDateString`, …) may appear on this path: a
 * leak here shifts a user-selected period by days with no visible symptom, which
 * the TZ-pinned test is the enforcement mechanism for.
 */

import { useCallback, useMemo } from 'react';

import { useFiscalCalendars } from '@/api/hooks/useConfiguration';
import { selectFiscalCalendars, useAdminConfigStore, useSessionStore } from '@/app/store';
import type { FiscalCalendar, PeriodBoundary } from '@/types/config';
import { fiscalPeriodLabel, parseUtc, toUtcIso } from '@/utils/dates';

/** Why a label could not be mapped onto a declared boundary. */
export type FiscalPeriodResolutionCode = 'INVALID_LABEL' | 'CALENDAR_NOT_FOUND' | 'PERIOD_NOT_FOUND';

// Static, solution-oriented copy — the offending label is never interpolated into it.
const RESOLUTION_MESSAGES: Record<FiscalPeriodResolutionCode, string> = {
  INVALID_LABEL: 'Reporting periods are named "FY2024" or "FY2024 Q3". Select a period from the list.',
  CALENDAR_NOT_FOUND:
    'That fiscal calendar is no longer available to you. Select one of the listed calendars and try again.',
  PERIOD_NOT_FOUND:
    'This fiscal calendar has no such period defined. Select a different fiscal year or period.',
};

/**
 * Typed failure of `resolvePeriod`. `code` drives programmatic branching and
 * `message` is a fixed, HTML-safe string safe for a `role="alert"` region.
 */
export class FiscalPeriodResolutionError extends Error {
  readonly code: FiscalPeriodResolutionCode;

  constructor(code: FiscalPeriodResolutionCode) {
    super(RESOLUTION_MESSAGES[code]);
    this.name = 'FiscalPeriodResolutionError';
    this.code = code;
  }
}

/**
 * A fiscal period resolved to the calendar's own declared boundaries.
 * `start` / `end` / `cutoff` are UTC instants; `periodStart` / `periodEnd` are the
 * `YYYY-MM-DD` pair a generation request carries, so the picker's preview and the
 * submitted range read from one resolution rather than two derivations.
 */
export interface ResolvedFiscalPeriod {
  calendarId: string;
  fiscalYear: number;
  quarter: 1 | 2 | 3 | 4 | null;
  /** Escaped, timezone-independent display text; render as JSX text only. */
  boundaryLabel: string;
  start: Date;
  end: Date;
  cutoff: Date;
  periodStart: string;
  periodEnd: string;
}

/** Two strict forms only: a fiscal year, or one quarter of it. */
const FISCAL_YEAR_PATTERN = /^FY(\d{4})$/;
const FISCAL_QUARTER_PATTERN = /^FY(\d{4}) Q([1-4])$/;
// `'FY9999 Q4'` — bounds the input before any regex runs, so trailing junk is
// rejected by length rather than by backtracking.
const MAX_FISCAL_LABEL_LENGTH = 9;
// Mirrors the accepted fiscal-year range in `utils/dates.fiscalPeriodLabel`, so an
// out-of-range year fails resolution here instead of throwing from label building.
const MIN_FISCAL_YEAR = 1900;
const MAX_FISCAL_YEAR = 2100;

const isQuarter = (value: unknown): value is 1 | 2 | 3 | 4 =>
  value === 1 || value === 2 || value === 3 || value === 4;

/**
 * The span a whole-fiscal-year label maps to when the calendar declares only
 * quarters: earliest declared start to latest declared end, so `FY2024` never
 * silently resolves to a single quarter's range.
 */
function wholeYearSpan(periods: PeriodBoundary[]): PeriodBoundary | null {
  const declared = periods
    .map((period) => ({
      period,
      start: parseUtc(period.start_utc).getTime(),
      end: parseUtc(period.end_utc).getTime(),
    }))
    .filter((entry) => Number.isFinite(entry.start) && Number.isFinite(entry.end))
    .sort((a, b) => a.start - b.start);
  if (declared.length === 0) return null;

  const first = declared[0].period;
  const last = declared[declared.length - 1].period;
  return {
    label: '',
    fiscal_year: first.fiscal_year,
    quarter: null,
    start_utc: first.start_utc,
    end_utc: last.end_utc,
    cutoff_utc: last.cutoff_utc,
  };
}

/** The declared boundary a validated (year, quarter) pair names, or a typed throw. */
function findDeclaredBoundary(
  calendar: FiscalCalendar,
  fiscalYear: number,
  quarter: 1 | 2 | 3 | 4 | null,
): PeriodBoundary {
  const periodsOfYear = calendar.periods.filter((period) => period.fiscal_year === fiscalYear);
  if (periodsOfYear.length === 0) throw new FiscalPeriodResolutionError('PERIOD_NOT_FOUND');

  if (quarter !== null) {
    const exact = periodsOfYear.find((period) => period.quarter === quarter);
    if (exact === undefined) throw new FiscalPeriodResolutionError('PERIOD_NOT_FOUND');
    return exact;
  }

  const declaredYear = periodsOfYear.find((period) => period.quarter == null);
  const span = declaredYear ?? wholeYearSpan(periodsOfYear);
  if (span === null || span === undefined) throw new FiscalPeriodResolutionError('PERIOD_NOT_FOUND');
  return span;
}

/** `fiscalPeriodLabel` throws on out-of-range fiscal years; resolution must not. */
function boundaryLabelOf(boundary: PeriodBoundary): string {
  const provided = typeof boundary.label === 'string' ? boundary.label.trim() : '';
  if (provided.length > 0) return provided;
  try {
    return fiscalPeriodLabel(boundary);
  } catch {
    return `FY${boundary.fiscal_year} (dates unavailable)`;
  }
}

function toResolvedPeriod(calendar: FiscalCalendar, boundary: PeriodBoundary): ResolvedFiscalPeriod {
  const start = parseUtc(boundary.start_utc);
  const end = parseUtc(boundary.end_utc);
  const cutoff = parseUtc(boundary.cutoff_utc);

  // An unparseable declared boundary is a data defect: report it as "no such
  // period" rather than emit NaN or coerce it into a plausible date.
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || Number.isNaN(cutoff.getTime())) {
    throw new FiscalPeriodResolutionError('PERIOD_NOT_FOUND');
  }

  try {
    return {
      calendarId: calendar.id,
      fiscalYear: boundary.fiscal_year,
      quarter: boundary.quarter ?? null,
      boundaryLabel: boundaryLabelOf(boundary),
      start,
      end,
      cutoff,
      periodStart: toUtcIso(start),
      periodEnd: toUtcIso(end),
    };
  } catch {
    throw new FiscalPeriodResolutionError('PERIOD_NOT_FOUND');
  }
}

/** Deterministic display order so the picker's DOM order matches its visual order. */
function compareForDisplay(a: FiscalCalendar, b: FiscalCalendar): number {
  return (
    a.jurisdiction.localeCompare(b.jurisdiction) ||
    a.fiscal_year_start_month - b.fiscal_year_start_month ||
    a.id.localeCompare(b.id)
  );
}

export interface UseFiscalCalendarsSourceOptions {
  /**
   * Client-side scope for admin views. Matched against the jurisdictions present in
   * the fetched calendars — it never reaches a query key (keys are deliberately not
   * jurisdiction-namespaced) and never triggers its own request, so an unknown value
   * reads as "nothing configured" instead of probing an unintended path.
   */
  jurisdiction?: string;
}

/**
 * The picker's and the admin editor's shared calendar surface. Query-state fields
 * (`isLoading`, `isFetching`, `isStale`, `error`, `refetch`, …) are inherited from
 * the delegate's own return type rather than restated, so `refetch` stays available
 * for an error-state "Retry" affordance without remounting the consumer.
 */
export interface FiscalCalendarsSourceResult
  extends Omit<ReturnType<typeof useFiscalCalendars>, 'calendars' | 'jurisdictions' | 'isEmpty'> {
  /** Raw domain calendars (picker/editor prop shape), scoped and display-sorted. */
  calendars: FiscalCalendar[];
  /** Jurisdictions represented in `calendars`, in display order, de-duplicated. */
  jurisdictions: string[];
  /**
   * The jurisdiction the view is scoped to: the caller's filter, else the
   * server-issued session claim. Never the browser locale — inferring it from the
   * host would silently scope every later period choice to the wrong calendar.
   */
  activeJurisdiction: string | null;
  /**
   * Settled with no calendars for the requested scope. Only ever true when this
   * scope's list is also empty, so a view can never render an empty state on top of
   * calendars it is holding.
   */
  isEmpty: boolean;
  /**
   * Maps a domain-language label (`'FY2024 Q3'`) onto the calendar's declared UTC
   * boundaries.
   *
   * @throws {FiscalPeriodResolutionError} for a malformed label, a calendar id that
   * is not in the fetched set, or a period with no declared (or unparseable)
   * boundary. Never returns a locally-computed fallback range.
   */
  resolvePeriod: (calendarId: string, fiscalLabel: string) => ResolvedFiscalPeriod;
}

/**
 * Fiscal calendars for the period picker and the admin calendar editor, read
 * through the cached query in `api/hooks/useConfiguration.ts`.
 *
 * `calendars` is empty while loading and empty when nothing is configured; the two
 * are told apart by the inherited query state (`isLoading` / `error`), which
 * consumers render as skeleton and error+retry respectively rather than as the
 * empty state.
 */
export function useFiscalCalendarsSource(
  options: UseFiscalCalendarsSourceOptions = {},
): FiscalCalendarsSourceResult {
  const base = useFiscalCalendars();
  const cachedCalendars = useAdminConfigStore(selectFiscalCalendars);
  const sessionJurisdiction = useSessionStore((state) => state.principal?.jurisdiction ?? null);

  const requested =
    typeof options.jurisdiction === 'string' && options.jurisdiction.trim().length > 0
      ? options.jurisdiction.trim()
      : null;

  const calendars = useMemo(() => {
    const scoped =
      requested === null ? cachedCalendars : cachedCalendars.filter((c) => c.jurisdiction === requested);
    return [...scoped].sort(compareForDisplay);
  }, [cachedCalendars, requested]);

  const jurisdictions = useMemo(
    () =>
      calendars
        .map((calendar) => calendar.jurisdiction)
        .filter((value, index, all) => all.indexOf(value) === index),
    [calendars],
  );

  const resolvePeriod = useCallback(
    (calendarId: string, fiscalLabel: string): ResolvedFiscalPeriod => {
      const label = typeof fiscalLabel === 'string' ? fiscalLabel.trim() : '';
      if (label.length === 0 || label.length > MAX_FISCAL_LABEL_LENGTH) {
        throw new FiscalPeriodResolutionError('INVALID_LABEL');
      }

      const quarterMatch = FISCAL_QUARTER_PATTERN.exec(label);
      const yearMatch = quarterMatch === null ? FISCAL_YEAR_PATTERN.exec(label) : null;
      if (quarterMatch === null && yearMatch === null) {
        throw new FiscalPeriodResolutionError('INVALID_LABEL');
      }

      const groups: RegExpExecArray = quarterMatch !== null ? quarterMatch : (yearMatch as RegExpExecArray);
      const fiscalYear = Number(groups[1]);
      if (!Number.isInteger(fiscalYear) || fiscalYear < MIN_FISCAL_YEAR || fiscalYear > MAX_FISCAL_YEAR) {
        throw new FiscalPeriodResolutionError('INVALID_LABEL');
      }

      // Allowlist lookup on ids the server actually returned for this session.
      const calendar = cachedCalendars.find((item) => item.id === calendarId);
      if (calendar === undefined) throw new FiscalPeriodResolutionError('CALENDAR_NOT_FOUND');

      // `isQuarter` re-checks what the regex already constrains, narrowing for TS.
      const quarterToken: number | null = quarterMatch === null ? null : Number(quarterMatch[2]);
      const boundary = findDeclaredBoundary(calendar, fiscalYear, isQuarter(quarterToken) ? quarterToken : null);
      return toResolvedPeriod(calendar, boundary);
    },
    [cachedCalendars],
  );

  return {
    ...base,
    calendars,
    jurisdictions,
    activeJurisdiction: requested ?? sessionJurisdiction,
    // The delegate's flag is scoped to the session jurisdiction, so an admin viewing
    // another jurisdiction must not inherit its verdict for this one.
    isEmpty: base.isEmpty && calendars.length === 0,
    resolvePeriod,
  };
}
