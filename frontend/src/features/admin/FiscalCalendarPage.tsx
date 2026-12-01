/**
 * Admin fiscal-calendar editor (/admin/fiscal-calendars).
 *
 * Period edges for every report are resolved against this configuration and never
 * against the viewer's host timezone, so every date here is read and written
 * through `parseUtc`/`toUtcIso` only — a leaked local getter would shift a
 * jurisdiction's whole calendar with no visible symptom. Month and cutoff-zone
 * choices are closed allowlists (no free text), server strings reach the DOM only
 * as JSX text, and calendar identity is never editable: the save payload carries
 * the id the server issued (CWE-20, CWE-79, OWASP A01).
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent, ReactElement } from 'react';

import { useFiscalCalendars, useSaveFiscalCalendar } from '../../api/hooks/useConfiguration';
import FilterChips from '../../components/forms/FilterChips';
import type { FilterChipsProps } from '../../components/forms/FilterChips';
import { FormRow } from '../../components/forms/FormRow';
import { Select } from '../../components/forms/Select';
import type { SelectOption } from '../../components/forms/Select';
import { Button } from '../../components/ui/Button';
import { Modal, useModalTrigger } from '../../components/ui/Modal';
import { toastBus } from '../../components/ui/Toast';
import type { FiscalCalendar, PeriodBoundary } from '../../types/config';
import { fiscalPeriodLabel, parseUtc, toUtcIso } from '../../utils/dates';

type ChipCriterion = FilterChipsProps['value'][number];

// The configuration hooks expose derived view-models plus a query-state bag rather
// than raw DTOs, so both seams are read through a local contract: only the fields
// this editor needs are consumed and anything malformed degrades to an empty field.
type CalendarSource = Partial<FiscalCalendar> & Record<string, unknown>;

interface FiscalCalendarQueryState {
  calendars: CalendarSource[];
  isEmpty: boolean;
  isLoading?: boolean;
  isError?: boolean;
  error?: { title?: string; message?: string; retryable?: boolean; correlationId?: string | null } | null;
  refetch?: () => unknown;
}

interface FiscalCalendarPatch {
  label: string;
  fiscal_year_start_month: number;
  cutoff_timezone: string;
  periods: PeriodBoundary[];
  holiday_dates: string[];
}

interface SaveFiscalCalendarResult {
  mutateAsync: (variables: { id: string; patch: FiscalCalendarPatch }) => Promise<unknown>;
  isPending: boolean;
  error?: { title?: string; message?: string } | null;
}

interface DraftPeriod {
  key: string;
  label: string;
  quarter: 1 | 2 | 3 | 4 | null;
  /** `YYYY-MM-DD` calendar day; empty string means "not set". */
  start: string;
  end: string;
}

interface CalendarDraft {
  id: string;
  jurisdiction: string;
  label: string;
  fiscal_year_start_month: number;
  cutoff_timezone: string;
  periods: DraftPeriod[];
  holidays: string[];
}

interface DraftValidation {
  rowErrors: Record<string, string>;
  holidayErrors: string[];
  cutoffInvalid: boolean;
  issues: string[];
}

const MAX_PERIOD_ROWS = 60;
const MAX_LABEL_LENGTH = 120;
const MIN_FISCAL_YEAR = 1900;
const MAX_FISCAL_YEAR = 2100;
const LISTBOX_ID = 'fc-calendar-listbox';
const ERROR_SUMMARY_ID = 'fc-error-summary';
const PERIODS_HELP_ID = 'fc-periods-help';
const SAVE_HINT_ID = 'fc-save-hint';
const AUDIT_NOTICE_ID = 'fc-audit-notice';
const DAY_MS = 86_400_000;
const MAX_COPY_LENGTH = 280;

const MONTH_NAMES: readonly string[] = Object.freeze([
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
]);

// Short forms carry the preview and chip text ("Jul 1", "Dec 25, 2024") — the admin
// reads finance language here, not ISO strings.
const MONTH_SHORT: readonly string[] = Object.freeze([
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
]);

const MONTH_BANDS: readonly string[] = Object.freeze(['Jan – Mar', 'Apr – Jun', 'Jul – Sep', 'Oct – Dec']);

const MONTH_OPTIONS: SelectOption[] = MONTH_NAMES.map((name, index) => ({
  value: String(index + 1),
  label: name,
  group: MONTH_BANDS[Math.floor(index / 3)],
}));

// Curated IANA allowlist: a closed set closes the injection vector and the
// downstream `Intl` failure mode, and regional grouping keeps each decision small.
const CUTOFF_TIMEZONE_OPTIONS: SelectOption[] = Object.freeze([
  { value: 'UTC', label: 'UTC — no offset', group: 'Universal' },
  { value: 'America/New_York', label: 'New York (America/New_York)', group: 'Americas' },
  { value: 'America/Chicago', label: 'Chicago (America/Chicago)', group: 'Americas' },
  { value: 'America/Los_Angeles', label: 'Los Angeles (America/Los_Angeles)', group: 'Americas' },
  { value: 'America/Mexico_City', label: 'Mexico City (America/Mexico_City)', group: 'Americas' },
  { value: 'America/Sao_Paulo', label: 'São Paulo (America/Sao_Paulo)', group: 'Americas' },
  { value: 'Europe/London', label: 'London (Europe/London)', group: 'Europe & Africa' },
  { value: 'Europe/Dublin', label: 'Dublin (Europe/Dublin)', group: 'Europe & Africa' },
  { value: 'Europe/Paris', label: 'Paris (Europe/Paris)', group: 'Europe & Africa' },
  { value: 'Europe/Berlin', label: 'Berlin (Europe/Berlin)', group: 'Europe & Africa' },
  { value: 'Europe/Madrid', label: 'Madrid (Europe/Madrid)', group: 'Europe & Africa' },
  { value: 'Europe/Warsaw', label: 'Warsaw (Europe/Warsaw)', group: 'Europe & Africa' },
  { value: 'Africa/Lagos', label: 'Lagos (Africa/Lagos)', group: 'Europe & Africa' },
  { value: 'Africa/Johannesburg', label: 'Johannesburg (Africa/Johannesburg)', group: 'Europe & Africa' },
  { value: 'Asia/Dubai', label: 'Dubai (Asia/Dubai)', group: 'Asia Pacific' },
  { value: 'Asia/Kolkata', label: 'Kolkata (Asia/Kolkata)', group: 'Asia Pacific' },
  { value: 'Asia/Shanghai', label: 'Shanghai (Asia/Shanghai)', group: 'Asia Pacific' },
  { value: 'Asia/Singapore', label: 'Singapore (Asia/Singapore)', group: 'Asia Pacific' },
  { value: 'Asia/Tokyo', label: 'Tokyo (Asia/Tokyo)', group: 'Asia Pacific' },
  { value: 'Australia/Sydney', label: 'Sydney (Australia/Sydney)', group: 'Asia Pacific' },
  { value: 'Pacific/Auckland', label: 'Auckland (Pacific/Auckland)', group: 'Asia Pacific' },
]);

const CUTOFF_TIMEZONE_VALUES: ReadonlySet<string> = new Set(
  CUTOFF_TIMEZONE_OPTIONS.map((option) => option.value),
);

const INPUT_STYLE: CSSProperties = {
  background: 'var(--color-surface-raised, #FFFFFF)',
  border: '1px solid var(--color-ink-muted, #6B7280)',
  borderRadius: 'var(--radius-md, 8px)',
  boxSizing: 'border-box',
  color: 'var(--color-ink, #1F2937)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-base, 16px)',
  height: 'var(--touch-target, 44px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  padding: '0 var(--space-3, 12px)',
  width: '100%',
};

const CELL_INPUT_STYLE: CSSProperties = {
  ...INPUT_STYLE,
  fontVariantNumeric: 'tabular-nums',
  minWidth: '11rem',
};

const READONLY_STYLE: CSSProperties = {
  ...INPUT_STYLE,
  background: 'var(--color-surface-sunken, #F1F5F9)',
  color: 'var(--color-ink-muted, #6B7280)',
  cursor: 'default',
};

const BODY_COPY_STYLE: CSSProperties = {
  color: 'var(--color-ink, #1F2937)',
  fontSize: 'var(--text-base, 16px)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
  maxWidth: '65ch',
};

const MUTED_COPY_STYLE: CSSProperties = {
  ...BODY_COPY_STYLE,
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-sm, 14px)',
};

const ERROR_COPY_STYLE: CSSProperties = {
  ...MUTED_COPY_STYLE,
  alignItems: 'flex-start',
  color: 'var(--color-danger-text, #B91B1B)',
  display: 'flex',
  gap: 'var(--space-1, 4px)',
  maxWidth: '65ch',
};

const HEADING2_STYLE: CSSProperties = {
  color: 'var(--color-ink, #1F2937)',
  fontSize: 'var(--text-lg, 18px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
};

const GROUP_STYLE: CSSProperties = {
  border: 'none',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3, 12px)',
  margin: 0,
  padding: 0,
};

const PANEL_STYLE: CSSProperties = {
  alignSelf: 'start',
  background: 'var(--color-surface-raised, #FFFFFF)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-lg, 12px)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-8, 32px)',
  padding: 'var(--space-6, 24px)',
  width: '100%',
};

const SKELETON_BLOCK_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #F1F5F9)',
  borderRadius: 'var(--radius-md, 8px)',
  width: '100%',
};

const LIST_STYLE: CSSProperties = {
  border: '1px solid var(--color-border, #D1D5DB)',
  borderRadius: 'var(--radius-md, 8px)',
  boxShadow: 'var(--shadow-sm, 0 1px 2px rgba(0,0,0,0.05))',
  listStyle: 'none',
  margin: 0,
  // 7 rows of 44px visible before the list scrolls (Miller's Law).
  maxHeight: '308px',
  overflowY: 'auto',
  padding: 0,
};

const LIST_ITEM_STYLE: CSSProperties = {
  border: 'none',
  borderInlineStart: '3px solid transparent',
  borderRadius: 'var(--radius-sm, 4px)',
  color: 'var(--color-ink, #1F2937)',
  cursor: 'pointer',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-1, 4px)',
  justifyContent: 'center',
  minHeight: 'var(--touch-target, 44px)',
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
};

const TABLE_STYLE: CSSProperties = {
  borderCollapse: 'collapse',
  width: '100%',
};

const TH_STYLE: CSSProperties = {
  borderBottom: '2px solid var(--color-border, #D1D5DB)',
  color: 'var(--color-ink-muted, #6B7280)',
  fontSize: 'var(--text-sm, 14px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
  textAlign: 'start',
};

const TD_STYLE: CSSProperties = {
  borderBottom: '1px solid var(--color-border, #D1D5DB)',
  padding: 'var(--space-2, 8px) var(--space-3, 12px)',
  verticalAlign: 'middle',
};

const PREVIEW_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #F1F5F9)',
  border: '1px solid var(--color-border, #D1D5DB)',
  borderInlineStart: '3px solid var(--color-info, #0891B2)',
  borderRadius: 'var(--radius-md, 8px)',
  boxShadow: 'var(--shadow-sm, 0 1px 2px rgba(0,0,0,0.05))',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-1, 4px)',
  minHeight: '72px',
  padding: 'var(--space-5, 20px)',
};

const PREVIEW_LABEL_STYLE: CSSProperties = {
  color: 'var(--color-ink, #1F2937)',
  fontFamily: 'var(--font-sans)',
  fontVariantNumeric: 'tabular-nums',
  fontSize: 'var(--text-lg, 18px)',
  fontWeight: 'var(--font-semibold, 600)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
};

const ACTIONS_ROW_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-raised, #FFFFFF)',
  borderTop: '1px solid var(--color-border, #D1D5DB)',
  bottom: 0,
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3, 12px)',
  justifyContent: 'flex-end',
  paddingBottom: 'var(--space-2, 8px)',
  paddingTop: 'var(--space-3, 12px)',
  position: 'sticky',
};

function safeCopy(value: unknown, maxLength: number): string {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, maxLength);
}

/** Strict `YYYY-MM-DD` gate — nothing else may ever enter draft state (CWE-20). */
function isIsoDay(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  return !Number.isNaN(parseUtc(value).getTime());
}

function isoDayFrom(value: unknown): string {
  if (typeof value !== 'string') return '';
  const instant = parseUtc(value);
  if (Number.isNaN(instant.getTime())) return '';
  try {
    return toUtcIso(instant);
  } catch {
    return '';
  }
}

function isQuarter(value: unknown): value is 1 | 2 | 3 | 4 {
  return value === 1 || value === 2 || value === 3 || value === 4;
}

let rowKeyCounter = 0;
function nextRowKey(prefix: string): string {
  rowKeyCounter += 1;
  return `${prefix}-${rowKeyCounter}`;
}

/** Keeps a declared quarter; otherwise reads a "Q3"-style label the admin typed. */
function inferQuarter(label: string, declared: unknown): 1 | 2 | 3 | 4 | null {
  if (isQuarter(declared)) return declared;
  const match = /^Q([1-4])$/i.exec(label.trim());
  return match !== null && isQuarter(Number(match[1])) ? (Number(match[1]) as 1 | 2 | 3 | 4) : null;
}

/**
 * Fiscal-year attribution convention: the fiscal year is named for the calendar year
 * in which it *ends*, so a January-start calendar maps to its own year and an
 * April-start calendar maps Oct 2023 to FY2024.
 */
function fiscalYearOf(isoDay: string, startMonth: number): number {
  const instant = parseUtc(isoDay);
  if (Number.isNaN(instant.getTime())) return Number.NaN;
  const year = instant.getUTCFullYear();
  if (startMonth === 1) return year;
  return instant.getUTCMonth() + 1 >= startMonth ? year + 1 : year;
}

function addOneDay(isoDay: string): string {
  const instant = parseUtc(isoDay);
  if (Number.isNaN(instant.getTime())) return '';
  try {
    return toUtcIso(new Date(instant.getTime() + DAY_MS));
  } catch {
    return '';
  }
}

function holidayLabel(isoDay: string): string {
  const instant = parseUtc(isoDay);
  if (Number.isNaN(instant.getTime())) return isoDay;
  return `${MONTH_SHORT[instant.getUTCMonth()]} ${instant.getUTCDate()}, ${instant.getUTCFullYear()}`;
}

function sortedUniqueDates(values: readonly string[]): string[] {
  return Array.from(new Set(values)).sort((a, b) => a.localeCompare(b));
}

function toDraftPeriod(raw: unknown, index: number): DraftPeriod {
  const record = (raw ?? {}) as Record<string, unknown>;
  const label = safeCopy(record.label, MAX_LABEL_LENGTH);
  return {
    key: `srv-${index}-${isoDayFrom(record.start_utc) || 'unset'}`,
    label,
    quarter: inferQuarter(label, record.quarter),
    start: isoDayFrom(record.start_utc),
    end: isoDayFrom(record.end_utc),
  };
}

/** Server record → editable draft. A calendar without id/jurisdiction is not editable. */
function draftFromCalendar(source: CalendarSource | null | undefined): CalendarDraft | null {
  if (typeof source !== 'object' || source === null) return null;
  const record = source as Record<string, unknown>;
  const id = typeof record.id === 'string' ? safeCopy(record.id, 64) : '';
  const jurisdiction = typeof record.jurisdiction === 'string' ? safeCopy(record.jurisdiction, 64) : '';
  if (id.length === 0 || jurisdiction.length === 0) return null;

  const declaredMonth = Number(record.fiscal_year_start_month);
  const rawPeriods = Array.isArray(record.periods) ? record.periods : [];
  const rawHolidays = Array.isArray(record.holiday_dates) ? record.holiday_dates : [];

  return {
    id,
    jurisdiction,
    label: safeCopy(record.label, MAX_LABEL_LENGTH) || jurisdiction,
    fiscal_year_start_month:
      Number.isInteger(declaredMonth) && declaredMonth >= 1 && declaredMonth <= 12 ? declaredMonth : 1,
    cutoff_timezone: typeof record.cutoff_timezone === 'string' ? safeCopy(record.cutoff_timezone, 64) : '',
    periods: rawPeriods.slice(0, MAX_PERIOD_ROWS).map(toDraftPeriod),
    holidays: sortedUniqueDates(rawHolidays.map((date) => safeCopy(date, 10)).filter(isIsoDay)),
  };
}

function draftSignature(draft: CalendarDraft): string {
  return JSON.stringify({
    fiscal_year_start_month: draft.fiscal_year_start_month,
    cutoff_timezone: draft.cutoff_timezone,
    periods: draft.periods.map((row) => [row.label, row.quarter, row.start, row.end]),
    holidays: draft.holidays,
  });
}

function copyDraft(draft: CalendarDraft): CalendarDraft {
  return {
    ...draft,
    periods: draft.periods.map((row) => ({ ...row })),
    holidays: [...draft.holidays],
  };
}

function boundaryFromDraft(draft: CalendarDraft, row: DraftPeriod): PeriodBoundary | null {
  if (!isIsoDay(row.start) || !isIsoDay(row.end)) return null;
  const fiscalYear = fiscalYearOf(row.start, draft.fiscal_year_start_month);
  if (!Number.isInteger(fiscalYear) || fiscalYear < MIN_FISCAL_YEAR || fiscalYear > MAX_FISCAL_YEAR) {
    return null;
  }
  return {
    // `label` intentionally empty: `fiscalPeriodLabel` echoes a non-empty label
    // verbatim, and the composed form ("FY2024 Q3 (Jul 1 – Sep 30, 2024)") is what
    // the preview and the period picker must show. The row's own text stays in the draft.
    label: '',
    fiscal_year: fiscalYear,
    quarter: row.quarter,
    start_utc: `${row.start}T00:00:00Z`,
    end_utc: `${row.end}T23:59:59Z`,
    cutoff_utc: `${row.end}T23:59:59Z`,
  };
}

function toPatch(draft: CalendarDraft): FiscalCalendarPatch {
  return {
    label: draft.label,
    fiscal_year_start_month: draft.fiscal_year_start_month,
    cutoff_timezone: draft.cutoff_timezone,
    periods: draft.periods
      .map((row) => boundaryFromDraft(draft, row))
      .filter((boundary): boundary is PeriodBoundary => boundary !== null),
    holiday_dates: [...draft.holidays],
  };
}

function periodName(row: DraftPeriod, index: number): string {
  return row.label.trim().length > 0 ? row.label.trim() : `Period ${index + 1}`;
}

function labelForDraft(draft: CalendarDraft, row: DraftPeriod | null): string {
  if (row === null) {
    return 'Add a period with valid dates to preview the label finance users will see.';
  }
  const boundary = boundaryFromDraft(draft, row);
  if (boundary === null) {
    return 'Period label unavailable — give this period a valid start and end date.';
  }
  try {
    return fiscalPeriodLabel(boundary);
  } catch {
    return 'Period label unavailable — the fiscal year implied by these dates is out of range.';
  }
}

/**
 * Keystroke-cost validation of the whole draft: ordered non-overlapping periods,
 * `start <= end`, a supported cutoff zone, holidays that are real days inside the
 * configured span. Messages name the offending periods and the fix (Nielsen #9), and
 * overlap/ordering errors are set on *both* conflicting rows.
 */
function validateDraft(draft: CalendarDraft): DraftValidation {
  const rowErrors: Record<string, string> = {};
  const issues: string[] = [];

  if (draft.periods.length === 0) {
    issues.push('Add at least one period boundary.');
  }

  const dated: Array<{ key: string; name: string; start: string; end: string }> = [];
  draft.periods.forEach((row, index) => {
    const name = periodName(row, index);
    if (!isIsoDay(row.start) || !isIsoDay(row.end)) {
      rowErrors[row.key] = `${name}: enter a valid start and end date.`;
      return;
    }
    if (row.start > row.end) {
      rowErrors[row.key] = `${name} starts (${row.start}) after it ends (${row.end}). Move the start date earlier.`;
      return;
    }
    const fiscalYear = fiscalYearOf(row.start, draft.fiscal_year_start_month);
    if (!Number.isInteger(fiscalYear) || fiscalYear < MIN_FISCAL_YEAR || fiscalYear > MAX_FISCAL_YEAR) {
      rowErrors[row.key] = `${name}: the fiscal year implied by ${row.start} is outside the supported range (1900–2100).`;
      return;
    }
    dated.push({ key: row.key, name, start: row.start, end: row.end });
  });

  dated.forEach((current, position) => {
    const previous = dated[position - 1];
    if (previous === undefined) return;
    if (current.start < previous.start || current.end < previous.end) {
      const message = `${current.name} (${current.start} – ${current.end}) is out of chronological order relative to ${previous.name}. List periods earliest first.`;
      rowErrors[previous.key] = rowErrors[previous.key] ?? message;
      rowErrors[current.key] = message;
      return;
    }
    if (current.start <= previous.end) {
      const message = `${previous.name} (${previous.start} – ${previous.end}) overlaps ${current.name} (${current.start} – ${current.end}). Move the start of ${current.name} after ${previous.end}, or shorten ${previous.name}.`;
      rowErrors[previous.key] = rowErrors[previous.key] ?? message;
      rowErrors[current.key] = message;
    }
  });

  const spanStart = dated.length > 0 ? dated[0].start : '';
  const spanEnd = dated.length > 0 ? dated[dated.length - 1].end : '';
  const holidayErrors: string[] = [];
  if (draft.holidays.length > 0 && spanStart.length > 0 && spanEnd.length > 0) {
    const outside = draft.holidays.filter((date) => date < spanStart || date > spanEnd);
    if (outside.length > 0) {
      const shown = outside.slice(0, 3).map(holidayLabel).join(', ');
      const suffix = outside.length > 3 ? `, and ${outside.length - 3} more` : '';
      holidayErrors.push(
        `Holiday ${shown}${suffix} falls outside the configured periods (${spanStart} – ${spanEnd}). Remove the holiday or extend the periods.`,
      );
    }
  }

  const cutoffInvalid = !CUTOFF_TIMEZONE_VALUES.has(draft.cutoff_timezone);

  issues.push(...Object.values(rowErrors), ...holidayErrors);
  if (cutoffInvalid) {
    issues.push('Select a cutoff timezone from the supported list — period edges resolve against it.');
  }

  return { rowErrors, holidayErrors, cutoffInvalid, issues };
}

function periodIdentity(row: DraftPeriod): string {
  return `${row.label}|${row.quarter ?? ''}|${row.start}|${row.end}`;
}

function countBy(values: readonly string[]): Map<string, number> {
  const counts = new Map<string, number>();
  values.forEach((value) => counts.set(value, (counts.get(value) ?? 0) + 1));
  return counts;
}

function multisetDelta(server: readonly string[], draft: readonly string[]): { added: number; removed: number } {
  const counts = countBy(server);
  let added = 0;
  let removed = 0;
  draft.forEach((value) => {
    const remaining = counts.get(value) ?? 0;
    if (remaining > 0) counts.set(value, remaining - 1);
    else added += 1;
  });
  counts.forEach((remaining) => {
    removed += remaining;
  });
  return { added, removed };
}

/** ≤ 6-line "what you are committing" summary shown in the confirmation modal. */
function buildDiffSummary(server: CalendarDraft, draft: CalendarDraft): string[] {
  const lines: string[] = [];

  if (server.fiscal_year_start_month !== draft.fiscal_year_start_month) {
    lines.push(
      `Fiscal year start month: ${MONTH_NAMES[server.fiscal_year_start_month - 1] ?? 'Not set'} → ${
        MONTH_NAMES[draft.fiscal_year_start_month - 1] ?? 'Not set'
      }`,
    );
  }
  if (server.cutoff_timezone !== draft.cutoff_timezone) {
    lines.push(`Cutoff timezone: ${server.cutoff_timezone || 'Not set'} → ${draft.cutoff_timezone || 'Not set'}`);
  }

  const periodDelta = multisetDelta(
    server.periods.map(periodIdentity),
    draft.periods.map(periodIdentity),
  );
  const changedPeriods = Math.min(periodDelta.added, periodDelta.removed);
  const netAdded = periodDelta.added - changedPeriods;
  const netRemoved = periodDelta.removed - changedPeriods;
  if (changedPeriods > 0) {
    lines.push(`${changedPeriods} period ${changedPeriods === 1 ? 'boundary' : 'boundaries'} adjusted`);
  }
  if (netAdded > 0) lines.push(`${netAdded} period ${netAdded === 1 ? 'boundary' : 'boundaries'} added`);
  if (netRemoved > 0) lines.push(`${netRemoved} period ${netRemoved === 1 ? 'boundary' : 'boundaries'} removed`);

  const holidayDelta = multisetDelta(server.holidays, draft.holidays);
  if (holidayDelta.added > 0) lines.push(`${holidayDelta.added} holiday${holidayDelta.added === 1 ? '' : 's'} added`);
  if (holidayDelta.removed > 0) {
    lines.push(`${holidayDelta.removed} holiday${holidayDelta.removed === 1 ? '' : 's'} removed`);
  }

  return lines;
}

/** Button renders its own <button>; a wrapper span gives the focus target for ref plumbing. */
function focusButtonIn(wrapper: HTMLElement | null): void {
  wrapper?.querySelector('button')?.focus();
}

function WarningIcon() {
  return (
    <svg
      aria-hidden="true"
      fill="none"
      focusable="false"
      height={16}
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={1.75}
      viewBox="0 0 20 20"
      width={16}
    >
      <path d="M10 3 18 16.5H2Z" />
      <path d="M10 8v4" />
      <path d="M10 14.5h.01" />
    </svg>
  );
}

/** Layout-stable skeleton (shimmer is the stylesheet's job); never a bare spinner. */
function CalendarSkeleton(): ReactElement {
  return (
    <div
      aria-label="Loading fiscal calendars"
      role="status"
      style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-6, 24px)' }}
    >
      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          flex: '0 1 280px',
          gap: 'var(--space-3, 12px)',
          minWidth: '240px',
        }}
      >
        {[0, 1, 2].map((index) => (
          <div key={index} style={{ ...SKELETON_BLOCK_STYLE, minHeight: 'var(--touch-target, 44px)' }} />
        ))}
      </div>
      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          flex: '1 1 420px',
          gap: 'var(--space-6, 24px)',
          minWidth: '280px',
        }}
      >
        {[0, 1, 2].map((index) => (
          <div key={index} style={{ ...SKELETON_BLOCK_STYLE, minHeight: '80px' }} />
        ))}
      </div>
    </div>
  );
}

/**
 * Fiscal-calendar editor: left jurisdiction listbox, right draft editor, live
 * period-label preview, confirmation-gated save. The draft lives in component memory
 * only — configuration must not be copied into browser storage.
 */
export default function FiscalCalendarPage(): ReactElement {
  const query = useFiscalCalendars() as unknown as FiscalCalendarQueryState;
  const save = useSaveFiscalCalendar() as unknown as SaveFiscalCalendarResult;
  const confirmModal = useModalTrigger();

  const calendars = useMemo(
    () => (query.calendars ?? []).map(draftFromCalendar).filter((c): c is CalendarDraft => c !== null),
    [query.calendars],
  );

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [draft, setDraft] = useState<CalendarDraft | null>(null);
  const [confirmingRowKey, setConfirmingRowKey] = useState<string | null>(null);
  const [holidayInput, setHolidayInput] = useState('');
  const [holidayInputError, setHolidayInputError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [pendingRowFocus, setPendingRowFocus] = useState<string | null>(null);

  const optionRefs = useRef(new Map<string, HTMLLIElement | null>());
  const removeRefs = useRef(new Map<string, HTMLSpanElement | null>());
  const rowLabelRefs = useRef(new Map<string, HTMLInputElement | null>());
  const addPeriodRef = useRef<HTMLSpanElement | null>(null);
  const addHolidayRef = useRef<HTMLInputElement | null>(null);
  const confirmNoRef = useRef<HTMLSpanElement | null>(null);

  const selected = useMemo(() => calendars.find((c) => c.id === selectedId) ?? null, [calendars, selectedId]);
  const serverSignature = selected === null ? '' : draftSignature(selected);

  // Re-seed on jurisdiction change or when the *saved* content changed (our own save
  // invalidates the query); a background refetch with identical content must not
  // throw away the admin's in-progress draft.
  useEffect(() => {
    if (selected === null) {
      setDraft(null);
      return;
    }
    setDraft(copyDraft(selected));
    setConfirmingRowKey(null);
    setHolidayInput('');
    setHolidayInputError(null);
    setSaveError(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected?.id, serverSignature]);

  useEffect(() => {
    if (selectedId !== null && calendars.some((c) => c.id === selectedId)) return;
    const first = calendars[0];
    setSelectedId(first ? first.id : null);
  }, [calendars, selectedId]);

  useEffect(() => {
    if (pendingRowFocus === null) return;
    rowLabelRefs.current.get(pendingRowFocus)?.focus();
    setPendingRowFocus(null);
  }, [pendingRowFocus]);

  useEffect(() => {
    if (confirmingRowKey === null) return;
    // Focus the safe branch; Escape reverts (WCAG: no destructive default focus).
    focusButtonIn(confirmNoRef.current);
  }, [confirmingRowKey]);

  const dirty = draft !== null && serverSignature !== '' && draftSignature(draft) !== serverSignature;
  const validation = useMemo<DraftValidation>(
    () =>
      draft === null
        ? { rowErrors: {}, holidayErrors: [], cutoffInvalid: false, issues: [] }
        : validateDraft(draft),
    [draft],
  );
  const canSave = dirty && validation.issues.length === 0 && !save.isPending;

  const previewRow = useMemo(() => {
    if (draft === null) return null;
    const valid = draft.periods.filter((row) => isIsoDay(row.start) && isIsoDay(row.end));
    if (valid.length > 0) return [...valid].sort((a, b) => a.start.localeCompare(b.start))[0] ?? null;
    return draft.periods[0] ?? null;
  }, [draft]);

  const previewText = draft === null ? '' : labelForDraft(draft, previewRow);

  const chipValue: ChipCriterion[] = useMemo(
    () =>
      (draft?.holidays ?? []).map((date) => ({
        dimension: 'account_range',
        op: 'in',
        values: [holidayLabel(date)],
      })),
    [draft],
  );

  const patchDraft = useCallback((patch: Partial<CalendarDraft>): void => {
    setDraft((prev) => (prev === null ? prev : { ...prev, ...patch }));
  }, []);

  const handleListKeyDown = useCallback(
    (event: KeyboardEvent<HTMLLIElement>, index: number): void => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        const target = calendars[index + (event.key === 'ArrowDown' ? 1 : -1)];
        if (target === undefined) return;
        setSelectedId(target.id);
        optionRefs.current.get(target.id)?.focus();
        return;
      }
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        setSelectedId(calendars[index].id);
      }
    },
    [calendars],
  );

  const handlePeriodChange = useCallback((key: string, patch: Partial<DraftPeriod>): void => {
    setDraft((prev) => {
      if (prev === null) return prev;
      return { ...prev, periods: prev.periods.map((row) => (row.key === key ? { ...row, ...patch } : row)) };
    });
  }, []);

  // Auto-continue the previous period (Tesler: the system constructs, the admin adjusts).
  const handleAddPeriod = useCallback((): void => {
    if (draft === null || draft.periods.length >= MAX_PERIOD_ROWS) return;
    const last = draft.periods[draft.periods.length - 1];
    const key = nextRowKey('new');
    const start = last !== undefined && isIsoDay(last.end) ? addOneDay(last.end) : '';
    patchDraft({ periods: [...draft.periods, { key, label: '', quarter: null, start, end: '' }] });
    setPendingRowFocus(key);
  }, [draft, patchDraft]);

  const handleRemovePeriod = useCallback(
    (key: string): void => {
      if (draft === null) return;
      patchDraft({ periods: draft.periods.filter((row) => row.key !== key) });
      setConfirmingRowKey(null);
      focusButtonIn(addPeriodRef.current);
    },
    [draft, patchDraft],
  );

  const handleAddHoliday = useCallback((): void => {
    const value = holidayInput.trim();
    if (!isIsoDay(value)) {
      setHolidayInputError(
        value.length === 0
          ? 'Pick a holiday date with the date picker before adding it.'
          : `${value} is not a valid calendar date. Use the date picker (YYYY-MM-DD).`,
      );
      return;
    }
    setHolidayInputError(null);
    patchDraft({ holidays: sortedUniqueDates([...(draft?.holidays ?? []), value]) });
    setHolidayInput('');
    addHolidayRef.current?.focus();
  }, [draft, holidayInput, patchDraft]);

  // Undo toast instead of a confirm modal: chip removal is far too frequent for friction.
  const handleRemoveHoliday = useCallback(
    (index: number): void => {
      if (draft === null) return;
      const previous = draft.holidays;
      const removed = previous[index];
      if (removed === undefined) return;

      patchDraft({ holidays: previous.filter((_, position) => position !== index) });
      toastBus.push({
        tone: 'info',
        title: 'Holiday removed',
        description: holidayLabel(removed),
        durationMs: 5000,
        action: { label: 'Undo', onClick: () => patchDraft({ holidays: previous }) },
      });
      addHolidayRef.current?.focus();
    },
    [draft, patchDraft],
  );

  const handleDiscard = useCallback((): void => {
    if (selected === null) return;
    setDraft(copyDraft(selected));
    setConfirmingRowKey(null);
    setHolidayInput('');
    setHolidayInputError(null);
    setSaveError(null);
  }, [selected]);

  const openConfirm = useCallback((): void => {
    if (!canSave) return;
    setSaveError(null);
    confirmModal.open();
  }, [canSave, confirmModal]);

  const handleConfirmSave = useCallback((): void => {
    if (draft === null || selected === null || !canSave) return;
    // Identity comes from the loaded record, never from an editable field.
    const id = selected.id;
    const jurisdiction = selected.jurisdiction;
    void save
      .mutateAsync({ id, patch: toPatch(draft) })
      .then(() => {
        confirmModal.close();
        toastBus.push({
          tone: 'success',
          title: `Fiscal calendar for ${jurisdiction} saved`,
          description: 'Period resolution updated for all future report generations.',
        });
      })
      .catch(() => {
        confirmModal.close();
        setSaveError(
          'Save failed. The calendar was not updated — your edits are preserved. Review the summary and try again, or contact IT Support if this persists.',
        );
        toastBus.push({
          tone: 'error',
          title: `Could not save the fiscal calendar for ${jurisdiction}`,
          description: safeCopy(save.error?.message, MAX_COPY_LENGTH) || 'The configuration service rejected the save.',
          durationMs: 10000,
        });
      });
  }, [canSave, confirmModal, draft, save, selected]);

  const handleMainKeyDown = useCallback(
    (event: KeyboardEvent<HTMLElement>): void => {
      if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
        event.preventDefault();
        openConfirm();
      }
    },
    [openConfirm],
  );

  const diffLines = useMemo(
    () => (draft !== null && selected !== null ? buildDiffSummary(selected, draft) : []),
    [draft, selected],
  );

  const isLoading =
    query.isLoading === true || (query.isError !== true && calendars.length === 0 && query.isEmpty !== true);
  const isError = query.isError === true;

  return (
    <main
      aria-label="Fiscal calendars"
      onKeyDown={handleMainKeyDown}
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: 'var(--space-6, 24px)',
        margin: '0 auto',
        maxWidth: 'var(--content-max-width, 1280px)',
        padding: 'var(--space-6, 24px)',
        width: '100%',
      }}
    >
      <header style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1, 4px)' }}>
        <h1
          style={{
            color: 'var(--color-ink, #1F2937)',
            fontSize: 'var(--text-2xl, 24px)',
            fontWeight: 'var(--font-bold, 700)',
            lineHeight: 'var(--leading-tight, 1.25)',
            margin: 0,
          }}
        >
          Fiscal Calendars
        </h1>
        <p style={MUTED_COPY_STYLE}>
          Period boundaries configured here decide every report period. They are evaluated against each
          jurisdiction&apos;s cutoff, never the viewer&apos;s local time.
        </p>
      </header>

      {isLoading ? <CalendarSkeleton /> : null}

      {isError && !isLoading ? (
        <section aria-label="Fiscal calendars unavailable" role="alert" style={{ ...PANEL_STYLE, gap: 'var(--space-3, 12px)' }}>
          <h2 style={HEADING2_STYLE}>Unable to load fiscal calendars.</h2>
          <p style={BODY_COPY_STYLE}>
            {safeCopy(query.error?.message, MAX_COPY_LENGTH) ||
              'The configuration service may be unavailable. Your calendars are unchanged.'}
          </p>
          <div>
            <Button variant="secondary" size="md" onClick={() => void query.refetch?.()}>
              Retry
            </Button>
          </div>
          {query.error?.correlationId ? (
            <small style={MUTED_COPY_STYLE}>Reference: {safeCopy(query.error.correlationId, 64)}</small>
          ) : null}
        </section>
      ) : null}

      {!isLoading && !isError && calendars.length === 0 ? (
        <section
          aria-label="No fiscal calendars configured"
          style={{
            ...PANEL_STYLE,
            alignItems: 'center',
            gap: 'var(--space-4, 16px)',
            padding: 'var(--space-12, 48px) var(--space-6, 24px)',
            textAlign: 'center',
          }}
        >
          <svg
            aria-hidden="true"
            fill="none"
            focusable="false"
            height={64}
            stroke="var(--color-ink-muted, #6B7280)"
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            viewBox="0 0 64 64"
            width={64}
          >
            <rect x="8" y="14" width="48" height="42" rx="4" />
            <path d="M8 26h48M20 8v10M44 8v10" />
          </svg>
          <h2 style={HEADING2_STYLE}>No fiscal calendars configured</h2>
          <p style={{ ...BODY_COPY_STYLE, maxWidth: '44ch' }}>
            Every report period is resolved against a fiscal calendar. Create the first calendar for a jurisdiction
            to enable period selection for finance users.
          </p>
        </section>
      ) : null}

      {!isLoading && !isError && calendars.length > 0 ? (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-6, 24px)' }}>
          <nav
            aria-label="Fiscal calendar selector"
            style={{
              display: 'flex',
              flexDirection: 'column',
              flex: '0 1 280px',
              gap: 'var(--space-2, 8px)',
              minWidth: '240px',
            }}
          >
            <h2 style={HEADING2_STYLE}>Jurisdictions</h2>
            <ul aria-label="Jurisdictions" id={LISTBOX_ID} role="listbox" style={LIST_STYLE}>
              {calendars.map((calendar, index) => {
                const active = calendar.id === selectedId;
                return (
                  <li
                    aria-label={`${calendar.jurisdiction}, fiscal year starts ${
                      MONTH_NAMES[calendar.fiscal_year_start_month - 1] ?? 'January'
                    }`}
                    aria-selected={active}
                    id={`${LISTBOX_ID}-opt-${index}`}
                    key={calendar.id}
                    onClick={() => setSelectedId(calendar.id)}
                    onKeyDown={(event) => handleListKeyDown(event, index)}
                    ref={(node) => {
                      optionRefs.current.set(calendar.id, node);
                    }}
                    role="option"
                    style={{
                      ...LIST_ITEM_STYLE,
                      background: active ? 'var(--color-primary-subtle, #EFF6FF)' : 'transparent',
                      borderInlineStart: active ? '3px solid var(--color-primary, #1A56DB)' : '3px solid transparent',
                    }}
                    tabIndex={active ? 0 : -1}
                  >
                    <span style={{ fontWeight: 'var(--font-semibold, 600)' }}>{calendar.jurisdiction}</span>
                    <span style={MUTED_COPY_STYLE}>
                      FY starts {MONTH_NAMES[calendar.fiscal_year_start_month - 1] ?? 'January'}
                    </span>
                    {active && dirty ? (
                      <span
                        style={{
                          alignItems: 'center',
                          color: 'var(--color-warning-text, #92400E)',
                          display: 'inline-flex',
                          fontSize: 'var(--text-sm, 14px)',
                          gap: 'var(--space-1, 4px)',
                        }}
                      >
                        <WarningIcon />
                        Unsaved changes
                      </span>
                    ) : null}
                  </li>
                );
              })}
            </ul>
            <p className="visually-hidden" role="status">
              {`Use the up and down arrow keys to move between jurisdictions. ${calendars.length} jurisdiction${
                calendars.length === 1 ? '' : 's'
              } listed.`}
            </p>
          </nav>

          <section aria-label="Fiscal calendar editor" style={{ ...PANEL_STYLE, flex: '1 1 480px', minWidth: '300px' }}>
            {draft === null ? (
              <p style={BODY_COPY_STYLE}>Select a jurisdiction to edit its fiscal calendar.</p>
            ) : (
              <>
                <header style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1, 4px)' }}>
                  <h2 style={HEADING2_STYLE}>{`${draft.jurisdiction} — fiscal calendar`}</h2>
                  <p style={MUTED_COPY_STYLE}>Changes apply to every report generated after they are saved.</p>
                </header>

                {validation.issues.length > 0 ? (
                  <div
                    aria-labelledby={ERROR_SUMMARY_ID}
                    id={ERROR_SUMMARY_ID}
                    role="alert"
                    style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1, 4px)' }}
                  >
                    <p style={{ ...ERROR_COPY_STYLE, fontWeight: 'var(--font-semibold, 600)' }}>
                      <WarningIcon />
                      {`Fix ${validation.issues.length} ${validation.issues.length === 1 ? 'issue' : 'issues'} before saving.`}
                    </p>
                    <ul style={{ listStyle: 'disc', margin: 0, paddingInlineStart: 'var(--space-6, 24px)' }}>
                      {validation.issues.map((issue) => (
                        <li key={issue} style={ERROR_COPY_STYLE}>
                          {issue}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                <fieldset aria-labelledby="fc-general-heading" style={GROUP_STYLE}>
                  <legend id="fc-general-heading" style={HEADING2_STYLE}>
                    General
                  </legend>
                  <FormRow
                    id="fc-jurisdiction"
                    label="Jurisdiction"
                    hint="A calendar always belongs to the jurisdiction it was created for."
                  >
                    <input readOnly style={READONLY_STYLE} tabIndex={-1} value={draft.jurisdiction} />
                  </FormRow>
                  <Select
                    id="fc-start-month"
                    label="Fiscal year start month"
                    hint="Decides how periods are named. The preview below shows the exact label finance users see."
                    onChange={(value) => {
                      const month = Number(Array.isArray(value) ? value[0] : value);
                      if (Number.isInteger(month) && month >= 1 && month <= 12) {
                        patchDraft({ fiscal_year_start_month: month });
                      }
                    }}
                    options={MONTH_OPTIONS}
                    required
                    value={String(draft.fiscal_year_start_month)}
                  />
                </fieldset>

                <fieldset aria-labelledby="fc-cutoff-heading" style={GROUP_STYLE}>
                  <legend id="fc-cutoff-heading" style={HEADING2_STYLE}>
                    Cutoff timezone
                  </legend>
                  <Select
                    error={
                      validation.cutoffInvalid
                        ? 'Choose a cutoff timezone from the supported list — period edges resolve against it.'
                        : null
                    }
                    hint="Period edges use this cutoff, never the viewer's local time."
                    id="fc-cutoff-timezone"
                    label="Cutoff timezone"
                    onChange={(value) =>
                      patchDraft({ cutoff_timezone: String(Array.isArray(value) ? value[0] ?? '' : value) })
                    }
                    options={[...CUTOFF_TIMEZONE_OPTIONS]}
                    required
                    searchable
                    value={draft.cutoff_timezone}
                  />
                </fieldset>

                <fieldset aria-labelledby="fc-periods-heading" style={GROUP_STYLE}>
                  <legend id="fc-periods-heading" style={HEADING2_STYLE}>
                    Period boundaries
                  </legend>
                  <p id={PERIODS_HELP_ID} style={MUTED_COPY_STYLE}>
                    These dates define when each reporting period starts and ends for every report in this
                    jurisdiction. They do not change transaction dates.
                  </p>

                  <div style={{ overflowX: 'auto' }}>
                    <table aria-describedby={PERIODS_HELP_ID} style={TABLE_STYLE}>
                      <caption style={{ ...MUTED_COPY_STYLE, marginBottom: 'var(--space-2, 8px)', textAlign: 'start' }}>
                        {`Fiscal period boundaries for ${draft.jurisdiction}`}
                      </caption>
                      <thead>
                        <tr>
                          <th scope="col" style={TH_STYLE}>
                            Period label
                          </th>
                          <th scope="col" style={TH_STYLE}>
                            Start
                          </th>
                          <th scope="col" style={TH_STYLE}>
                            End
                          </th>
                          <th scope="col" style={{ ...TH_STYLE, width: '20rem' }}>
                            Actions
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {draft.periods.length === 0 ? (
                          <tr>
                            <td colSpan={4} style={{ ...TD_STYLE, color: 'var(--color-ink-muted, #6B7280)' }}>
                              No periods yet. Add one to define the first reporting period.
                            </td>
                          </tr>
                        ) : (
                          draft.periods.map((row, index) => {
                            const rowError = validation.rowErrors[row.key];
                            const name = periodName(row, index);
                            const describing = rowError !== undefined ? `${row.key}-error` : undefined;
                            return (
                              <tr
                                aria-invalid={rowError !== undefined ? true : undefined}
                                key={row.key}
                                style={{
                                  background:
                                    rowError !== undefined ? 'var(--color-danger-subtle, #FEF2F2)' : undefined,
                                  outline:
                                    rowError !== undefined ? '2px solid var(--color-danger-border, #FCA5A5)' : undefined,
                                  outlineOffset: '-2px',
                                }}
                              >
                                <td style={TD_STYLE}>
                                  <input
                                    aria-label={`Label for ${name}`}
                                    maxLength={MAX_LABEL_LENGTH}
                                    onChange={(event) => handlePeriodChange(row.key, { label: event.target.value })}
                                    placeholder="e.g. Q3"
                                    ref={(node) => {
                                      rowLabelRefs.current.set(row.key, node);
                                    }}
                                    style={CELL_INPUT_STYLE}
                                    type="text"
                                    value={row.label}
                                  />
                                </td>
                                <td style={TD_STYLE}>
                                  <input
                                    aria-describedby={describing}
                                    aria-invalid={rowError !== undefined ? true : undefined}
                                    aria-label={`Start date for ${name}`}
                                    onChange={(event) => handlePeriodChange(row.key, { start: event.target.value })}
                                    style={CELL_INPUT_STYLE}
                                    type="date"
                                    value={row.start}
                                  />
                                </td>
                                <td style={TD_STYLE}>
                                  <input
                                    aria-describedby={describing}
                                    aria-invalid={rowError !== undefined ? true : undefined}
                                    aria-label={`End date for ${name}`}
                                    onChange={(event) => handlePeriodChange(row.key, { end: event.target.value })}
                                    style={CELL_INPUT_STYLE}
                                    type="date"
                                    value={row.end}
                                  />
                                </td>
                                <td style={TD_STYLE}>
                                  {confirmingRowKey === row.key ? (
                                    <div
                                      aria-label={`Remove ${name}?`}
                                      onKeyDown={(event) => {
                                        if (event.key === 'Escape') {
                                          event.preventDefault();
                                          setConfirmingRowKey(null);
                                          focusButtonIn(removeRefs.current.get(row.key) ?? null);
                                        }
                                      }}
                                      role="alertdialog"
                                      style={{ alignItems: 'center', display: 'flex', gap: 'var(--space-2, 8px)' }}
                                    >
                                      <span style={MUTED_COPY_STYLE}>Remove this period?</span>
                                      <Button variant="danger" size="sm" onClick={() => handleRemovePeriod(row.key)}>
                                        Yes
                                      </Button>
                                      <span
                                        ref={(node) => {
                                          confirmNoRef.current = node;
                                        }}
                                      >
                                        <Button
                                          size="sm"
                                          variant="secondary"
                                          onClick={() => {
                                            setConfirmingRowKey(null);
                                            focusButtonIn(removeRefs.current.get(row.key) ?? null);
                                          }}
                                        >
                                          No
                                        </Button>
                                      </span>
                                    </div>
                                  ) : (
                                    <span
                                      ref={(node) => {
                                        removeRefs.current.set(row.key, node);
                                      }}
                                    >
                                      <Button
                                        aria-label={`Remove period ${name}`}
                                        size="sm"
                                        variant="ghost"
                                        onClick={() => setConfirmingRowKey(row.key)}
                                      >
                                        Remove
                                      </Button>
                                    </span>
                                  )}
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>

                  {Object.keys(validation.rowErrors).length > 0 ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1, 4px)' }}>
                      {Object.entries(validation.rowErrors).map(([key, message]) => (
                        <p id={`${key}-error`} key={key} style={ERROR_COPY_STYLE}>
                          <WarningIcon />
                          {message}
                        </p>
                      ))}
                    </div>
                  ) : null}

                  <div style={{ alignItems: 'center', display: 'flex', flexWrap: 'wrap', gap: 'var(--space-3, 12px)' }}>
                    <span
                      ref={(node) => {
                        addPeriodRef.current = node;
                      }}
                    >
                      <Button
                        disabled={draft.periods.length >= MAX_PERIOD_ROWS}
                        size="md"
                        variant="secondary"
                        onClick={handleAddPeriod}
                      >
                        Add period
                      </Button>
                    </span>
                    {draft.periods.length >= MAX_PERIOD_ROWS ? (
                      <span style={MUTED_COPY_STYLE}>Maximum of {MAX_PERIOD_ROWS} periods per calendar.</span>
                    ) : null}
                  </div>
                </fieldset>

                <fieldset aria-labelledby="fc-holidays-heading" style={GROUP_STYLE}>
                  <legend id="fc-holidays-heading" style={HEADING2_STYLE}>
                    Holidays
                  </legend>
                  <p style={MUTED_COPY_STYLE}>
                    Non-working days inside these periods. Removing a holiday can be undone for a few seconds.
                  </p>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}>
                    <FormRow
                      error={holidayInputError}
                      hint="One date at a time; stored as a UTC calendar day."
                      id="fc-add-holiday"
                      label="Add holiday"
                    >
                      <input
                        onChange={(event) => {
                          setHolidayInput(event.target.value);
                          if (holidayInputError !== null) setHolidayInputError(null);
                        }}
                        onKeyDown={(event) => {
                          if (event.key === 'Enter') {
                            event.preventDefault();
                            handleAddHoliday();
                          }
                        }}
                        ref={(node) => {
                          addHolidayRef.current = node;
                        }}
                        style={CELL_INPUT_STYLE}
                        type="date"
                        value={holidayInput}
                      />
                    </FormRow>
                    <div>
                      <Button
                        disabled={holidayInput.trim().length === 0}
                        size="md"
                        variant="secondary"
                        onClick={handleAddHoliday}
                      >
                        Add holiday
                      </Button>
                    </div>
                  </div>

                  {chipValue.length > 0 ? (
                    <FilterChips label="Configured holidays" onRemove={handleRemoveHoliday} value={chipValue} />
                  ) : (
                    <p role="status" style={MUTED_COPY_STYLE}>
                      No holidays configured for this jurisdiction yet.
                    </p>
                  )}

                  {validation.holidayErrors.length > 0 ? (
                    <p role="alert" style={ERROR_COPY_STYLE}>
                      <WarningIcon />
                      {validation.holidayErrors.join(' ')}
                    </p>
                  ) : null}
                </fieldset>

                <aside aria-label="Period label preview" aria-live="polite" style={PREVIEW_STYLE}>
                  <p style={{ ...MUTED_COPY_STYLE, margin: 0 }}>What finance users see in the period picker</p>
                  <p style={PREVIEW_LABEL_STYLE}>{previewText}</p>
                </aside>

                {saveError !== null ? (
                  <div role="alert" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3, 12px)' }}>
                    <p style={{ ...ERROR_COPY_STYLE, fontWeight: 'var(--font-semibold, 600)' }}>{saveError}</p>
                    <div>
                      <Button size="md" variant="secondary" onClick={openConfirm}>
                        Retry save
                      </Button>
                    </div>
                  </div>
                ) : null}

                <div style={ACTIONS_ROW_STYLE}>
                  {dirty ? (
                    <>
                      <Button size="md" variant="ghost" onClick={handleDiscard}>
                        Discard changes
                      </Button>
                      <span
                        style={{
                          alignItems: 'center',
                          color: 'var(--color-warning-text, #92400E)',
                          display: 'inline-flex',
                          fontSize: 'var(--text-sm, 14px)',
                          gap: 'var(--space-1, 4px)',
                        }}
                      >
                        <WarningIcon />
                        Unsaved changes
                      </span>
                    </>
                  ) : null}
                  <Button
                    aria-describedby={validation.issues.length > 0 ? ERROR_SUMMARY_ID : SAVE_HINT_ID}
                    disabled={!canSave}
                    loading={save.isPending}
                    size="lg"
                    variant="primary"
                    onClick={openConfirm}
                  >
                    Save fiscal calendar
                  </Button>
                </div>

                <p id={SAVE_HINT_ID} style={MUTED_COPY_STYLE}>
                  {dirty
                    ? 'Review a summary before anything changes. Tip: press Ctrl+Enter to review changes.'
                    : 'Save becomes available once you change something and every period is valid.'}
                </p>
              </>
            )}
          </section>
        </div>
      ) : null}

      <Modal
        onClose={() => confirmModal.close()}
        open={confirmModal.isOpen}
        pending={save.isPending}
        returnFocusTo={confirmModal.returnFocusTo}
        size="md"
        title="Save fiscal calendar"
        titleId="fc-confirm-title"
      >
        <p id={AUDIT_NOTICE_ID} role="note" style={{ ...BODY_COPY_STYLE, fontWeight: 'var(--font-semibold, 600)' }}>
          Changes affect period resolution for all future report generations. Saved as a new audited configuration
          version.
        </p>
        {diffLines.length > 0 ? (
          <ul style={{ listStyle: 'disc', margin: 'var(--space-3, 12px) 0 0', paddingInlineStart: 'var(--space-6, 24px)' }}>
            {diffLines.map((line) => (
              <li key={line} style={BODY_COPY_STYLE}>
                {line}
              </li>
            ))}
          </ul>
        ) : (
          <p style={{ ...BODY_COPY_STYLE, marginTop: 'var(--space-3, 12px)' }}>No field changes were detected.</p>
        )}
      </Modal>
    </main>
  );
}
