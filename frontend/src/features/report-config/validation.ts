/**
 * Client mirror of the backend generation-request validation rules (date bounds,
 * max period span, future-date window, required filters, decimal-place limits).
 *
 * Advisory only: the API revalidates every field authoritatively and enforces
 * RBAC and row-level security server-side. Nothing in this module grants
 * permission, and bypassing it client-side grants nothing. The max-span value is
 * a client-build-time configuration hint (`VITE_MAX_DATE_RANGE_YEARS`, injected
 * by the config layer through `ValidationContext.maxYears`), not a security
 * boundary.
 *
 * `validateParameters` evaluates its rules unconditionally and never throws: an
 * untouched form legitimately returns required-field errors. Callers own the
 * touched/untouched suppression policy and must not display an error until the
 * user has interacted with that field.
 *
 * Pure and synchronous — safe to run per keystroke within the INP budget. All
 * date math is UTC-only so no local-timezone or DST rule can alter a verdict.
 */

import type { FilterCriterion, GenerateRequest } from '../../types/report';
import type { PrecisionConfig } from '../../types/config';

const MS_PER_DAY = 86_400_000;

/** Mirrors the default `AppConfiguration.max_date_range_years`. */
const DEFAULT_MAX_YEARS = 5;
/** Mirrors the default `FutureDateWindowConfig.allowed_days`. */
const DEFAULT_FUTURE_WINDOW_DAYS = 366;

const MIN_CURRENCY_DP = 1;
const MAX_CURRENCY_DP = 2;
const MIN_RATE_DP = 0;
const MAX_RATE_DP = 4;

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const UTC_STAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?Z$/;
const NUMERIC_RE = /^-?\d+(\.\d+)?$/;
/** Allowlist for filter dimension identifiers before any of them reaches a message string. */
const DIMENSION_ID_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;

export interface ValidationContext {
  /** Maximum period span, mirroring `AppConfiguration.max_date_range_years`. */
  maxYears?: number;
  /** How far past today a period end may fall, mirroring `FutureDateWindowConfig.allowed_days`. */
  futureWindowDays?: number;
  /** Dimensions the selected report type cannot be generated without. */
  requiredFilters?: ReadonlyArray<FilterCriterion['dimension']>;
  /** Jurisdictional currency precision set; the maximum is the enforced ceiling. */
  allowedCurrencyDp?: number[];
  /** Jurisdictional rate precision set; the maximum is the enforced ceiling. */
  allowedRateDp?: number[];
  /** Precision baseline used when the request itself carries none. */
  precision?: Partial<PrecisionConfig>;
  /** Deterministic clock seam (ISO date or UTC stamp) for tests; defaults to now. */
  nowUtc?: string;
  /** Fiscal cutoff instants, resolved by a calendar-aware caller. */
  period_start_cutoff_utc?: string;
  period_end_cutoff_utc?: string;
}

/** Error keys map 1:1 onto the form ids used by `FormRow`'s `aria-describedby`. */
export type FieldErrors = Partial<Record<
  | 'report_type'
  | 'period_start'
  | 'period_end'
  | 'period_range'
  | 'entity_id'
  | 'filters'
  | 'precision',
  string
>>;

export interface DateRangeInput {
  period_start: string;
  period_end: string;
  calendar_ref?: string;
  /** Fiscal cutoff instants; used instead of the plain dates when both are present. */
  start_cutoff_utc?: string;
  end_cutoff_utc?: string;
}

/** Human labels for screen-reader concatenation ("Reporting end: <message>"). */
export const FIELD_LABELS: Record<keyof FieldErrors, string> = {
  report_type: 'Report type',
  period_start: 'Reporting start',
  period_end: 'Reporting end',
  period_range: 'Reporting period',
  entity_id: 'Reporting entity',
  filters: 'Report filters',
  precision: 'Decimal places',
};

/** Filter dimensions arrive as wire identifiers; messages must speak the user's language. */
export const DIMENSION_LABELS: Record<FilterCriterion['dimension'], string> = {
  department: 'Department',
  cost_center: 'Cost center',
  account_range: 'Account range',
};

// Reads correctly inside "Add {label} filter", which is the only template that uses it.
const UNKNOWN_DIMENSION_LABEL = 'reporting';

function daysInUtcMonth(year: number, monthIndex: number): number {
  return new Date(Date.UTC(year, monthIndex + 1, 0)).getUTCDate();
}

function toUtcMs(raw: string | undefined | null): number | null {
  if (typeof raw !== 'string') return null;
  const isStamp = UTC_STAMP_RE.test(raw);
  if (!isStamp && !ISO_DATE_RE.test(raw)) return null;
  const year = Number(raw.slice(0, 4));
  const month = Number(raw.slice(5, 7));
  const day = Number(raw.slice(8, 10));
  const hour = isStamp ? Number(raw.slice(11, 13)) : 0;
  const minute = isStamp ? Number(raw.slice(14, 16)) : 0;
  const second = isStamp && raw.length >= 19 ? Number(raw.slice(17, 19)) : 0;
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;
  const ms = Date.UTC(year, month - 1, day, hour, minute, second);
  if (Number.isNaN(ms)) return null;
  // `Date.UTC` rolls invalid days forward; reject them instead of silently shifting the period.
  const probe = new Date(ms);
  if (probe.getUTCMonth() !== month - 1 || probe.getUTCDate() !== day) return null;
  return ms;
}

/** UTC-year arithmetic with the day clamped to the target month's length. */
function addUtcYearsMs(ms: number, years: number): number | null {
  const base = new Date(ms);
  const month = base.getUTCMonth();
  const day = base.getUTCDate();
  const hour = base.getUTCHours();
  const minute = base.getUTCMinutes();
  const second = base.getUTCSeconds();
  const targetYear = base.getUTCFullYear() + years;
  if (!Number.isInteger(targetYear) || targetYear < 1 || targetYear > 9999) return null;
  // Clamping keeps 2020-02-29 + 5y at 2025-02-28; rolling into March would reject a valid 5-year span.
  const result = Date.UTC(targetYear, month, Math.min(day, daysInUtcMonth(targetYear, month)), hour, minute, second);
  return Number.isNaN(result) ? null : result;
}

function toUtcIsoDate(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

function normalizeYears(years: number | undefined): number {
  if (typeof years !== 'number' || !Number.isFinite(years) || years <= 0) return DEFAULT_MAX_YEARS;
  return years;
}

function normalizeDays(days: number | undefined): number {
  if (typeof days !== 'number' || !Number.isFinite(days) || days < 0) return DEFAULT_FUTURE_WINDOW_DAYS;
  return Math.floor(days);
}

function dimensionLabel(dimension: string): string {
  const known = DIMENSION_LABELS[dimension as FilterCriterion['dimension']];
  if (known) return known;
  // Anything outside the identifier allowlist is never interpolated into a message.
  return DIMENSION_ID_RE.test(dimension) ? dimension.replace(/[_-]+/g, ' ') : UNKNOWN_DIMENSION_LABEL;
}

function withArticle(label: string): string {
  return `${/^[AEIOU]/.test(label) ? 'an' : 'a'} ${label}`;
}

/**
 * True when the span from start to end is at most `years` (inclusive), measured in
 * UTC. Fiscal-cutoff instants are used when a calendar-aware caller supplies both;
 * otherwise the plain period dates are compared as UTC calendar dates. Returns
 * false when either bound is missing or unparseable, i.e. "cannot be confirmed".
 */
export function isWithinMaxRange(range: DateRangeInput, years: number): boolean {
  const limit = normalizeYears(years);
  const useCutoffs = Boolean(range.start_cutoff_utc && range.end_cutoff_utc);
  const startMs = toUtcMs(useCutoffs ? range.start_cutoff_utc : range.period_start);
  const endMs = toUtcMs(useCutoffs ? range.end_cutoff_utc : range.period_end);
  if (startMs === null || endMs === null) return false;
  const maxEndMs = addUtcYearsMs(startMs, limit);
  return maxEndMs !== null && endMs <= maxEndMs;
}

function maxAllowed(values: number[] | undefined, fallback: number): number {
  if (!Array.isArray(values)) return fallback;
  const candidates = values.filter((v) => Number.isFinite(v));
  return candidates.length > 0 ? Math.max(...candidates) : fallback;
}

function minAllowed(values: number[] | undefined, fallback: number): number {
  if (!Array.isArray(values)) return fallback;
  const candidates = values.filter((v) => Number.isFinite(v));
  return candidates.length > 0 ? Math.min(...candidates) : fallback;
}

function precisionMessages(params: GenerateRequest, ctx: ValidationContext): string[] {
  const requested = params.formatting_options?.precision ?? {};
  const baseline = ctx.precision ?? {};
  const currencyDp = requested.currency_dp ?? baseline.currency_dp;
  const rateDp = requested.rate_dp ?? baseline.rate_dp;
  const currencyMax = maxAllowed(ctx.allowedCurrencyDp, MAX_CURRENCY_DP);
  const currencyMin = minAllowed(ctx.allowedCurrencyDp, MIN_CURRENCY_DP);
  const rateMax = maxAllowed(ctx.allowedRateDp, MAX_RATE_DP);
  const rateMin = minAllowed(ctx.allowedRateDp, MIN_RATE_DP);
  const messages: string[] = [];

  if (currencyDp !== undefined) {
    if (!Number.isInteger(currencyDp)) messages.push('Currency decimal places must be a whole number.');
    else if (currencyDp > currencyMax) messages.push(`Currency supports at most ${currencyMax} decimal places.`);
    else if (currencyDp < currencyMin) messages.push(`Currency requires at least ${currencyMin} decimal places.`);
  }
  if (rateDp !== undefined) {
    if (!Number.isInteger(rateDp)) messages.push('Rate decimal places must be a whole number.');
    else if (rateDp > rateMax) messages.push(`At most ${rateMax} decimal places are allowed for rates and ratios.`);
    else if (rateDp < rateMin) messages.push(`Rates require at least ${rateMin} decimal places.`);
  }
  return messages;
}

function filterMessages(params: GenerateRequest, ctx: ValidationContext): string[] {
  const filters = Array.isArray(params.filters) ? params.filters : [];
  const messages: string[] = [];

  const required = Array.isArray(ctx.requiredFilters) ? ctx.requiredFilters : [];
  const missing = required
    .filter((dimension) => typeof dimension === 'string')
    .filter((dimension) => !filters.some((filter) => filter?.dimension === dimension))
    .map((dimension) => dimensionLabel(String(dimension)));
  const uniqueMissing = missing.filter((label, index) => missing.indexOf(label) === index);
  if (uniqueMissing.length === 1) {
    messages.push(`Add ${withArticle(uniqueMissing[0])} filter — this report requires it.`);
  } else if (uniqueMissing.length > 1) {
    messages.push(`Add these required filters: ${uniqueMissing.join(', ')}.`);
  }

  for (const filter of filters) {
    if (filter?.dimension !== 'account_range' || filter.op !== 'between') continue;
    const values = Array.isArray(filter.values) ? filter.values : [];
    if (values.length < 2) continue;
    const from = String(values[0]);
    const to = String(values[1]);
    const outOfOrder =
      NUMERIC_RE.test(from) && NUMERIC_RE.test(to)
        ? Number(from) > Number(to)
        : from.localeCompare(to) > 0;
    if (outOfOrder) messages.push('Account range must start at or below its ending account.');
  }

  return messages;
}

/**
 * Evaluates every generation-request rule and returns one message per failing
 * field, keyed for `aria-describedby` wiring; a valid set returns `{}`. Keys are
 * inserted in canonical form order so message placement and focus-on-submit are
 * deterministic. Cross-field period checks are reported only on `period_range`,
 * never duplicated onto `period_start`/`period_end`, and only once both dates
 * parse — an incomplete range is not an error state.
 */
export function validateParameters(params: GenerateRequest, ctx: ValidationContext = {}): FieldErrors {
  const errors: FieldErrors = {};
  const request = params ?? ({} as GenerateRequest);
  const maxYears = normalizeYears(ctx.maxYears);
  const futureWindowDays = normalizeDays(ctx.futureWindowDays);
  const startMs = toUtcMs(request.period_start);
  const endMs = toUtcMs(request.period_end);

  if (!request.report_type || !request.report_type.trim()) {
    errors.report_type = 'Report type is required';
  }

  if (startMs === null) {
    errors.period_start = request.period_start
      ? 'Enter a valid date (YYYY-MM-DD).'
      : 'Reporting start date is required';
  }

  if (endMs === null) {
    errors.period_end = request.period_end
      ? 'Enter a valid date (YYYY-MM-DD).'
      : 'Reporting end date is required';
  } else {
    const nowMs = toUtcMs(ctx.nowUtc ?? new Date().toISOString()) ?? Date.now();
    const cutoffMs = nowMs + futureWindowDays * MS_PER_DAY;
    if (endMs > cutoffMs) {
      errors.period_end = `The end date cannot be more than ${futureWindowDays} days in the future (after ${toUtcIsoDate(cutoffMs)}).`;
    }
  }

  // Ordering and span depend only on parsability, so a too-far-future end date still
  // surfaces a reversed range on `period_range` rather than masking it.
  if (startMs !== null && endMs !== null) {
    if (startMs > endMs) {
      errors.period_range = 'The end date must be on or after the start date';
    } else if (
      !isWithinMaxRange(
        {
          period_start: request.period_start,
          period_end: request.period_end,
          calendar_ref: request.fiscal_calendar_id,
          start_cutoff_utc: ctx.period_start_cutoff_utc,
          end_cutoff_utc: ctx.period_end_cutoff_utc,
        },
        maxYears,
      )
    ) {
      errors.period_range = request.fiscal_calendar_id
        ? `Period exceeds the maximum of ${maxYears} years.`
        : `Period exceeds the maximum of ${maxYears} calendar years.`;
    }
  }

  if (!request.entity_id || !request.entity_id.trim()) {
    errors.entity_id = 'Reporting entity is required';
  }

  const filterIssues = filterMessages(request, ctx);
  if (filterIssues.length > 0) errors.filters = filterIssues.join(' ');

  const precisionIssues = precisionMessages(request, ctx);
  if (precisionIssues.length > 0) errors.precision = precisionIssues.join(' ');

  return errors;
}
