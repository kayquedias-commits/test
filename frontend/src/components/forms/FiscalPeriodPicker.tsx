import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, KeyboardEvent as ReactKeyboardEvent } from 'react';

import { FormRow } from './FormRow';
import { Select } from './Select';
import type { SelectOption } from './Select';
import { isWithinMaxRange, validateParameters } from '../../features/report-config/validation';
import type { FiscalCalendar, PeriodBoundary } from '../../types/config';
import { fiscalPeriodLabel, parseUtc, toUtcIso } from '../../utils/dates';

/**
 * A reporting period resolved from a fiscal calendar. Maps 1:1 onto the
 * `period_start` / `period_end` pair of a generation request, plus the
 * calendar reference kept for provenance.
 */
export interface PeriodSelection {
  calendarId: string;
  fiscalYear: number;
  quarter?: number;
  /** `YYYY-MM-DD` resolved from fiscal-calendar boundaries — never host-local time. */
  periodStart: string;
  periodEnd: string;
  boundaryLabel: string;
}

export type PeriodValidityErrors = Partial<Record<'period' | 'range', string>>;

export interface FiscalPeriodPickerProps {
  calendars: FiscalCalendar[];
  value: PeriodSelection | null;
  onChange: (selection: PeriodSelection | null) => void;
  /** Fired after every change (including mount) so wizard step-gating stays in sync. */
  onValidityChange?: (errors: PeriodValidityErrors) => void;
  /** Falls back to `VITE_MAX_DATE_RANGE_YEARS`, then to 5. */
  maxYears?: number;
  /** Server-side validation message (rendered as inert text, wins over local range errors). */
  error?: string | null;
  disabled?: boolean;
  /** Base DOM id; sanitized `useId()` value is derived when omitted. */
  id?: string;
}

const DEFAULT_MAX_YEARS = 5;
/** Mirrors `FutureDateWindowConfig.allowed_days` as mirrored by `validation.ts`. */
const DEFAULT_FUTURE_WINDOW_DAYS = 366;
const MS_PER_DAY = 86_400_000;
const YEAR_WINDOW_SIZE = 4;
const SNAP_NOTICE_DISMISS_MS = 2000;
const FUTURE_PERIOD_SUFFIX = ' \u2014 Future periods are outside the reporting window';

/** Guards `VITE_MAX_DATE_RANGE_YEARS` against malformed values leaking `NaN` into copy. */
function safeMaxYears(raw: number | undefined): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) return DEFAULT_MAX_YEARS;
  return Math.max(1, Math.floor(raw));
}

function envMaxYears(): number | undefined {
  const env = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
  const raw = env?.VITE_MAX_DATE_RANGE_YEARS;
  return raw === undefined ? undefined : Number(raw);
}

/** `YYYY-MM-DD` of a boundary instant, or `null` when the value is unparseable. */
function toUtcDateOr(value: string): string | null {
  try {
    return toUtcIso(value);
  } catch {
    return null;
  }
}

/** Stable identity for one declared boundary, derived only from server data. */
function boundaryKey(boundary: PeriodBoundary): string {
  return `p:${boundary.fiscal_year}:${boundary.quarter ?? '-'}:${boundary.start_utc}`;
}

/** fiscalPeriodLabel throws on out-of-range fiscal years; option building must not. */
function fiscalPeriodLabelSafe(boundary: PeriodBoundary): string {
  try {
    return fiscalPeriodLabel(boundary);
  } catch {
    return `FY${boundary.fiscal_year} (dates unavailable)`;
  }
}

/**
 * Converts one declared boundary into the emitted selection. Keys are written
 * literally so no stray field can ride along into the request body.
 */
function boundaryToSelection(
  calendar: FiscalCalendar,
  boundary: PeriodBoundary,
): PeriodSelection | null {
  const periodStart = toUtcDateOr(boundary.start_utc);
  const periodEnd = toUtcDateOr(boundary.end_utc);
  if (periodStart === null || periodEnd === null) return null;
  try {
    return {
      calendarId: calendar.id,
      fiscalYear: boundary.fiscal_year,
      quarter: boundary.quarter ?? undefined,
      periodStart,
      periodEnd,
      boundaryLabel: fiscalPeriodLabel(boundary),
    };
  } catch {
    return null;
  }
}

/** Custom-range pair (snap-start, snap-end) reduced to the same literal-keyed shape. */
function pairToSelection(
  calendar: FiscalCalendar,
  startBoundary: PeriodBoundary | null,
  endBoundary: PeriodBoundary | null,
): PeriodSelection | null {
  if (startBoundary === null || endBoundary === null) return null;
  const periodStart = toUtcDateOr(startBoundary.start_utc);
  const periodEnd = toUtcDateOr(endBoundary.end_utc);
  if (periodStart === null || periodEnd === null) return null;
  try {
    return {
      calendarId: calendar.id,
      fiscalYear: startBoundary.fiscal_year,
      quarter: undefined,
      periodStart,
      periodEnd,
      boundaryLabel: `${fiscalPeriodLabel(startBoundary)} \u2013 ${fiscalPeriodLabel(endBoundary)}`,
    };
  } catch {
    return null;
  }
}

/** Fiscal year containing `nowMs`; degrades to the newest declared year, then the UTC clock year. */
function fiscalYearOfMoment(calendar: FiscalCalendar, nowMs: number): number {
  for (const boundary of calendar.periods) {
    const start = parseUtc(boundary.start_utc);
    const end = parseUtc(boundary.end_utc);
    if (
      !Number.isNaN(start.getTime()) &&
      !Number.isNaN(end.getTime()) &&
      nowMs >= start.getTime() &&
      nowMs <= end.getTime()
    ) {
      return boundary.fiscal_year;
    }
  }
  const years = calendar.periods.map((period) => period.fiscal_year).filter(Number.isInteger);
  if (years.length > 0) return Math.max(...years);
  // UTC getter applied to the clock reading only — never to a period value.
  return new Date(nowMs).getUTCFullYear();
}

/** Declared fiscal years within current ± 4 (Miller's ceiling of 9), newest first. */
function yearWindow(calendar: FiscalCalendar, currentFy: number): number[] {
  const low = currentFy - YEAR_WINDOW_SIZE;
  const high = currentFy + YEAR_WINDOW_SIZE;
  const years = new Set(
    calendar.periods
      .map((period) => period.fiscal_year)
      .filter((year) => Number.isInteger(year) && year >= low && year <= high),
  );
  return Array.from(years).sort((a, b) => b - a);
}

/** True when the boundary starts past the configured future reporting window. */
function isBeyondFutureWindow(boundary: PeriodBoundary): boolean {
  const start = parseUtc(boundary.start_utc);
  if (Number.isNaN(start.getTime())) return false;
  return start.getTime() > Date.now() + DEFAULT_FUTURE_WINDOW_DAYS * MS_PER_DAY;
}

/**
 * Nearest declared boundary to a typed date. Emitted values therefore always
 * equal a server-declared boundary, never a user-constructed date string.
 */
function snapBoundary(
  periods: PeriodBoundary[],
  rawIso: string,
  edge: 'start' | 'end',
): PeriodBoundary | null {
  const target = parseUtc(rawIso).getTime();
  if (Number.isNaN(target)) return null;
  let nearest: PeriodBoundary | null = null;
  let nearestDelta = Number.POSITIVE_INFINITY;
  for (const period of periods) {
    const instant = parseUtc(edge === 'start' ? period.start_utc : period.end_utc).getTime();
    if (Number.isNaN(instant)) continue;
    const delta = Math.abs(instant - target);
    if (delta < nearestDelta) {
      nearest = period;
      nearestDelta = delta;
    }
  }
  return nearest;
}

/**
 * Fiscal-calendar-driven reporting-period picker: the sole sanctioned way to choose
 * report periods. Cascade (Calendar → Fiscal Year → Period) plus an optional
 * custom-range mode snapped to declared boundaries; all date math stays in UTC.
 */
export function FiscalPeriodPicker({
  calendars,
  value,
  onChange,
  onValidityChange,
  maxYears,
  error = null,
  disabled = false,
  id,
}: FiscalPeriodPickerProps) {
  // useId() emits colons, which FormRow's id validation rejects — normalize the same way Select does.
  const baseId = id ?? `fiscal-period-${useId().replace(/[^A-Za-z0-9_-]/g, '')}`;
  const maxSpan = safeMaxYears(maxYears ?? envMaxYears());

  const [mode, setMode] = useState<'cascade' | 'custom'>('cascade');
  const [touched, setTouched] = useState(false);
  const [calendarId, setCalendarId] = useState<string | null>(
    value?.calendarId ?? (calendars.length === 1 ? calendars[0].id : null),
  );
  const [fiscalYear, setFiscalYear] = useState<number | null>(value?.fiscalYear ?? null);
  const [selectedBoundaryKey, setSelectedBoundaryKey] = useState<string | null>(null);
  const [customStart, setCustomStart] = useState<string | null>(null);
  const [customEnd, setCustomEnd] = useState<string | null>(null);
  const [snapNotice, setSnapNotice] = useState<string | null>(null);

  const startInputRef = useRef<HTMLInputElement | null>(null);
  const toggleRef = useRef<HTMLButtonElement | null>(null);

  const calendar = useMemo(
    () => calendars.find((item) => item.id === calendarId) ?? null,
    [calendars, calendarId],
  );
  const showCalendarSelect = calendars.length > 1;

  const calendarOptions = useMemo<SelectOption[]>(
    () => calendars.map((item) => ({ value: item.id, label: item.label || item.jurisdiction })),
    [calendars],
  );

  const years = useMemo(
    () => (calendar ? yearWindow(calendar, fiscalYearOfMoment(calendar, Date.now())) : []),
    [calendar],
  );
  const yearOptions = useMemo<SelectOption[]>(
    () => years.map((year) => ({ value: String(year), label: `FY${year}` })),
    [years],
  );

  const periodsForYear = useMemo(
    () =>
      calendar !== null && fiscalYear !== null
        ? calendar.periods.filter((period) => period.fiscal_year === fiscalYear)
        : [],
    [calendar, fiscalYear],
  );
  const periodOptions = useMemo<SelectOption[]>(
    () =>
      periodsForYear.map((period) => {
        const beyond = isBeyondFutureWindow(period);
        const label = fiscalPeriodLabelSafe(period);
        return {
          value: boundaryKey(period),
          label: beyond ? `${label}${FUTURE_PERIOD_SUFFIX}` : label,
          description: beyond ? 'Future periods are outside the reporting window' : undefined,
          disabled: beyond,
        };
      }),
    [periodsForYear],
  );
  const periodSelectLabel =
    calendar === null
      ? 'Period'
      : calendar.periods.length > 0 && calendar.periods.every((period) => period.quarter == null)
        ? 'Fiscal month'
        : 'Fiscal quarter';

  const { customMin, customMax } = useMemo(() => {
    let min: string | null = null;
    let max: string | null = null;
    for (const period of calendar?.periods ?? []) {
      const start = toUtcDateOr(period.start_utc);
      const end = toUtcDateOr(period.end_utc);
      if (start !== null && (min === null || start < min)) min = start;
      if (end !== null && (max === null || end > max)) max = end;
    }
    return { customMin: min ?? undefined, customMax: max ?? undefined };
  }, [calendar]);

  const resolved = useMemo<PeriodSelection | null>(() => {
    if (calendar === null) return null;
    if (mode === 'custom') {
      if (customStart === null || customEnd === null) return null;
      return pairToSelection(
        calendar,
        snapBoundary(calendar.periods, customStart, 'start'),
        snapBoundary(calendar.periods, customEnd, 'end'),
      );
    }
    const boundary = periodsForYear.find((period) => boundaryKey(period) === selectedBoundaryKey);
    return boundary ? boundaryToSelection(calendar, boundary) : null;
  }, [calendar, mode, customStart, customEnd, periodsForYear, selectedBoundaryKey]);

  const computeValidity = useCallback(
    (selection: PeriodSelection | null): PeriodValidityErrors => {
      if (selection === null) return { period: 'Reporting period is required.' };
      // `GenerateRequest` lives in types/report; only the period fields feed these rules.
      const params = {
        period_start: selection.periodStart,
        period_end: selection.periodEnd,
        fiscal_calendar_id: selection.calendarId,
      } as Parameters<typeof validateParameters>[0];
      const errors = validateParameters(params, { maxYears: maxSpan });
      const range = errors.period_range ?? errors.period_end ?? errors.period_start;
      return range ? { range } : {};
    },
    [maxSpan],
  );

  const validity = useMemo(() => computeValidity(resolved), [computeValidity, resolved]);
  const displayError = error ?? (touched ? validity.range : undefined);
  const softBand =
    resolved !== null &&
    !validity.range &&
    !isWithinMaxRange(
      {
        period_start: resolved.periodStart,
        period_end: resolved.periodEnd,
        calendar_ref: resolved.calendarId,
      },
      1,
    );

  const emit = useCallback(
    (next: PeriodSelection | null) => {
      onChange(next);
      onValidityChange?.(computeValidity(next));
    },
    [computeValidity, onChange, onValidityChange],
  );

  useEffect(() => {
    onValidityChange?.(computeValidity(value));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Calendars typically arrive after mount; keep the selection pointed at a calendar that exists.
  useEffect(() => {
    setCalendarId((current) =>
      calendars.some((item) => item.id === current)
        ? current
        : calendars.length === 1
          ? calendars[0].id
          : null,
    );
  }, [calendars]);

  // Restores an externally provided selection (wizard state, sessionStorage recovery).
  useEffect(() => {
    if (!value) return;
    const matched = calendars.find((item) => item.id === value.calendarId);
    if (!matched) return;
    setCalendarId(matched.id);
    setFiscalYear(value.fiscalYear);
    const boundary = matched.periods.find(
      (period) =>
        toUtcDateOr(period.start_utc) === value.periodStart &&
        toUtcDateOr(period.end_utc) === value.periodEnd,
    );
    setSelectedBoundaryKey(boundary ? boundaryKey(boundary) : null);
  }, [calendars, value]);

  useEffect(() => {
    if (snapNotice === null) return;
    const timer = window.setTimeout(() => setSnapNotice(null), SNAP_NOTICE_DISMISS_MS);
    return () => window.clearTimeout(timer);
  }, [snapNotice]);

  useEffect(() => {
    if (mode === 'custom') startInputRef.current?.focus();
  }, [mode]);

  const handleCalendarChange = (next: string | string[]) => {
    setTouched(true);
    if (typeof next !== 'string') return;
    setCalendarId(next);
    setFiscalYear(null);
    setSelectedBoundaryKey(null);
    setCustomStart(null);
    setCustomEnd(null);
    setSnapNotice(null);
    emit(null);
  };

  const handleYearChange = (next: string | string[]) => {
    setTouched(true);
    if (typeof next !== 'string') return;
    setFiscalYear(Number(next));
    setSelectedBoundaryKey(null);
    emit(null);
  };

  const handlePeriodChange = (next: string | string[]) => {
    setTouched(true);
    if (typeof next !== 'string') return;
    setSelectedBoundaryKey(next);
    const boundary = periodsForYear.find((period) => boundaryKey(period) === next);
    emit(calendar && boundary ? boundaryToSelection(calendar, boundary) : null);
  };

  const handleToggleCustom = () => {
    setTouched(true);
    const nextMode = mode === 'custom' ? 'cascade' : 'custom';
    setMode(nextMode);
    setSnapNotice(null);
    if (nextMode === 'custom') {
      emit(null);
      return;
    }
    const boundary = periodsForYear.find((period) => boundaryKey(period) === selectedBoundaryKey);
    emit(calendar && boundary ? boundaryToSelection(calendar, boundary) : null);
  };

  const handleCustomDateChange =
    (edge: 'start' | 'end') => (event: ChangeEvent<HTMLInputElement>) => {
      setTouched(true);
      const raw = event.currentTarget.value || null;
      const nextStart = edge === 'start' ? raw : customStart;
      const nextEnd = edge === 'end' ? raw : customEnd;
      if (edge === 'start') setCustomStart(raw);
      else setCustomEnd(raw);

      let nextSelection: PeriodSelection | null = null;
      if (calendar !== null && nextStart !== null && nextEnd !== null) {
        const startBoundary = snapBoundary(calendar.periods, nextStart, 'start');
        const endBoundary = snapBoundary(calendar.periods, nextEnd, 'end');
        nextSelection = pairToSelection(calendar, startBoundary, endBoundary);
        const snapped =
          edge === 'start'
            ? startBoundary && toUtcDateOr(startBoundary.start_utc)
            : endBoundary && toUtcDateOr(endBoundary.end_utc);
        if (raw !== null && snapped !== null && snapped !== raw) {
          setSnapNotice(`Adjusted to fiscal-period boundary: ${snapped}.`);
        } else {
          setSnapNotice(null);
        }
      } else {
        setSnapNotice(null);
      }
      emit(nextSelection);
    };

  const handleClear = () => {
    setTouched(true);
    setMode('cascade');
    setFiscalYear(null);
    setSelectedBoundaryKey(null);
    setCustomStart(null);
    setCustomEnd(null);
    setSnapNotice(null);
    emit(null);
    document.getElementById(showCalendarSelect ? `${baseId}-calendar` : `${baseId}-year`)?.focus();
  };

  const handleRegionKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Escape') {
      setMode('cascade');
      toggleRef.current?.focus();
    }
  };

  const previewText = resolved
    ? `${resolved.boundaryLabel}${
        calendars.length === 1 && calendar ? ` \u00B7 ${calendar.jurisdiction}` : ''
      }`
    : 'Select a period to preview the date range';

  const cascadeError = mode === 'cascade' ? displayError ?? null : null;
  const customError = mode === 'custom' ? displayError ?? undefined : undefined;

  return (
    <fieldset
      id={baseId}
      className="fiscal-period-picker"
      disabled={disabled}
      style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
        gap: 16,
        padding: 24,
        margin: 0,
        border: '1px solid #CBD5E1',
        borderRadius: 12,
        minWidth: 0,
        maxWidth: 640,
      }}
    >
      <legend
        className="fiscal-period-picker__legend"
        style={{ fontSize: 18, fontWeight: 600, lineHeight: 1.25, marginBottom: 16, padding: 0 }}
      >
        Reporting period
      </legend>

      {calendars.length === 0 ? (
        <p
          role="status"
          className="fiscal-period-picker__empty"
          style={{ gridColumn: '1 / -1', margin: 0, fontSize: 14, color: '#475569' }}
        >
          No fiscal calendar is configured for your jurisdiction. Contact your Application
          Administrator.
        </p>
      ) : (
        <>
          {showCalendarSelect && (
            <Select
              id={`${baseId}-calendar`}
              label="Fiscal calendar"
              options={calendarOptions}
              value={calendarId}
              onChange={handleCalendarChange}
              searchable={calendars.length > 7}
              disabled={disabled}
              required
              placeholder="Select a fiscal calendar"
            />
          )}

          <Select
            id={`${baseId}-year`}
            label="Fiscal year"
            options={yearOptions}
            value={fiscalYear === null ? null : String(fiscalYear)}
            onChange={handleYearChange}
            disabled={disabled || calendar === null}
            required
            placeholder="Select a fiscal year"
            emptyMessage="No fiscal years are defined for this calendar."
          />

          <Select
            id={`${baseId}-period`}
            label={periodSelectLabel}
            options={periodOptions}
            value={selectedBoundaryKey}
            onChange={handlePeriodChange}
            disabled={disabled || calendar === null || fiscalYear === null || mode === 'custom'}
            required
            error={cascadeError}
            hint="Periods outside the configured reporting window are unavailable."
            placeholder="Select a period"
            emptyMessage="No periods are defined for this fiscal year."
          />

          <p
            id={`${baseId}-preview`}
            className="fiscal-period-picker__preview"
            role="status"
            aria-live="polite"
            aria-atomic="true"
            style={{
              gridColumn: '1 / -1',
              margin: 0,
              minHeight: 44,
              display: 'flex',
              alignItems: 'center',
              padding: '8px 12px',
              background: '#F8FAFC',
              borderLeft: '3px solid #2563EB',
              borderRadius: 8,
              fontSize: 16,
              fontWeight: resolved ? 600 : 400,
              color: resolved ? '#0F172A' : '#64748B',
              letterSpacing: '0.01em',
              opacity: displayError && resolved ? 0.4 : 1,
              transition: 'opacity 150ms ease-out',
            }}
          >
            {previewText}
          </p>

          {touched && validity.period ? (
            <p
              id={`${baseId}-period-error`}
              className="fiscal-period-picker__error"
              role="alert"
              style={{ gridColumn: '1 / -1', margin: 0, fontSize: 14, color: '#DC2626' }}
            >
              {validity.period}
            </p>
          ) : null}

          {softBand ? (
            <p
              id={`${baseId}-async-notice`}
              className="fiscal-period-picker__notice"
              role="status"
              style={{
                gridColumn: '1 / -1',
                margin: 0,
                fontSize: 14,
                color: '#2563EB',
                background: 'rgba(37,99,235,0.06)',
                borderLeft: '3px solid #2563EB',
                padding: '8px 12px',
                borderRadius: 8,
              }}
            >
              Large ranges are processed in the background
            </p>
          ) : null}

          <div
            className="fiscal-period-picker__actions"
            style={{
              gridColumn: '1 / -1',
              display: 'flex',
              gap: 8,
              flexWrap: 'wrap',
              alignItems: 'center',
            }}
          >
            <button
              type="button"
              ref={toggleRef}
              className="fiscal-period-picker__button"
              aria-expanded={mode === 'custom'}
              aria-controls={`${baseId}-custom-range`}
              onClick={handleToggleCustom}
              disabled={disabled || calendar === null}
              style={{
                minHeight: 44,
                minWidth: 44,
                padding: '0 16px',
                borderRadius: 8,
                border: '1px solid #CBD5E1',
                background: '#FFFFFF',
                color: '#0F172A',
                fontSize: 14,
                fontWeight: 500,
                cursor: 'pointer',
              }}
            >
              {mode === 'custom' ? 'Use fiscal period' : 'Custom range'}
            </button>
            {resolved !== null ? (
              <button
                type="button"
                aria-label="Clear selected reporting period"
                onClick={handleClear}
                disabled={disabled}
                style={{
                  minHeight: 44,
                  minWidth: 44,
                  padding: '0 16px',
                  borderRadius: 8,
                  border: '1px solid transparent',
                  background: 'transparent',
                  color: '#475569',
                  fontSize: 14,
                  cursor: 'pointer',
                }}
              >
                Clear
              </button>
            ) : null}
            {snapNotice ? (
              <span
                className="fiscal-period-picker__snap"
                role="status"
                style={{ fontSize: 14, color: '#475569' }}
              >
                {snapNotice}
              </span>
            ) : null}
          </div>

          <div
            id={`${baseId}-custom-range`}
            className="fiscal-period-picker__custom-range"
            role="region"
            aria-label="Custom reporting range"
            onKeyDown={handleRegionKeyDown}
            style={{
              gridColumn: '1 / -1',
              display: mode === 'custom' ? 'grid' : 'none',
              gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
              gap: 16,
            }}
          >
            <FormRow
              id={`${baseId}-custom-start`}
              label="Start date"
              hint="Values snap to the nearest declared fiscal-period boundary."
            >
              <input
                ref={startInputRef}
                type="date"
                value={customStart ?? ''}
                min={customMin}
                max={customMax}
                disabled={disabled || calendar === null}
                onChange={handleCustomDateChange('start')}
                style={{
                  minHeight: 44,
                  fontSize: 16,
                  padding: '8px 12px',
                  border: '1px solid #CBD5E1',
                  borderRadius: 8,
                  width: '100%',
                  boxSizing: 'border-box',
                }}
              />
            </FormRow>
            <FormRow
              id={`${baseId}-custom-end`}
              label="End date"
              error={customError}
            >
              <input
                type="date"
                value={customEnd ?? ''}
                min={customMin}
                max={customMax}
                disabled={disabled || calendar === null}
                onChange={handleCustomDateChange('end')}
                style={{
                  minHeight: 44,
                  fontSize: 16,
                  padding: '8px 12px',
                  border: '1px solid #CBD5E1',
                  borderRadius: 8,
                  width: '100%',
                  boxSizing: 'border-box',
                }}
              />
            </FormRow>
          </div>
        </>
      )}
    </fieldset>
  );
}
