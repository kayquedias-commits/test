import type { PeriodBoundary } from '../types/config';

const MONTHS: readonly string[] = Object.freeze([
  'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
  'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec',
]);

const MAX_TIMESTAMP_INPUT_LENGTH = 64;
const MAX_LABEL_LENGTH = 200;
const MIN_FISCAL_YEAR = 1900;
const MAX_FISCAL_YEAR = 2100;
const NULL_SENTINEL = '\u2014';
const EN_DASH_RANGE = ' \u2013 ';
const FALLBACK_LABEL = 'dates unavailable';

const TIMESTAMP_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(Z|[+-]\d{2}:?\d{2})?)?$/;

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

/**
 * Interprets `YYYY-MM-DD[THH:mm[:ss[.SSS]]]` as UTC — never host-local time.
 * An explicit offset (`Z`, `+02:00`, `-1100`) is honored as data; its absence
 * is the fiscal-UTC rule and pins a bare date to T00:00:00Z.
 * Returns an Invalid Date for malformed or out-of-range input rather than
 * throwing, so callers choose their own fallback rendering.
 */
export function parseUtc(s: string): Date {
  if (typeof s !== 'string' || s.length === 0 || s.length > MAX_TIMESTAMP_INPUT_LENGTH) {
    return new Date(NaN);
  }

  const match = TIMESTAMP_PATTERN.exec(s);
  if (match === null) {
    return new Date(NaN);
  }

  const [, yearText, monthText, dayText, hourText, minuteText, secondText, fractionText, offsetText] =
    match;

  const year = Number(yearText);
  const month = Number(monthText);
  const day = Number(dayText);
  const hour = hourText === undefined ? 0 : Number(hourText);
  const minute = minuteText === undefined ? 0 : Number(minuteText);
  const second = secondText === undefined ? 0 : Number(secondText);
  const millisecond =
    fractionText === undefined
      ? 0
      : Number(fractionText.padEnd(3, '0').slice(0, 3));

  if (
    month < 1 || month > 12 ||
    day < 1 || day > 31 ||
    hour > 23 || minute > 59 || second > 59 || millisecond > 999
  ) {
    return new Date(NaN);
  }

  let offsetMinutes = 0;
  if (offsetText !== undefined && offsetText !== 'Z') {
    const sign = offsetText[0] === '-' ? -1 : 1;
    const digits = offsetText.slice(1).replace(':', '');
    const offsetHour = Number(digits.slice(0, 2));
    const offsetMinute = Number(digits.slice(2, 4));
    if (offsetHour > 23 || offsetMinute > 59) {
      return new Date(NaN);
    }
    offsetMinutes = sign * (offsetHour * 60 + offsetMinute);
  }

  const wallClockMs = Date.UTC(year, month - 1, day, hour, minute, second, millisecond);
  const wallClock = new Date(wallClockMs);

  // Date.UTC silently rolls impossible calendar days (2023-02-29 -> Mar 1),
  // so only the round-trip comparison can prove the day actually existed.
  if (
    wallClock.getUTCFullYear() !== year ||
    wallClock.getUTCMonth() !== month - 1 ||
    wallClock.getUTCDate() !== day
  ) {
    return new Date(NaN);
  }

  return new Date(wallClockMs - offsetMinutes * 60000);
}

/**
 * Calendar day (`YYYY-MM-DD`) of an instant, read through UTC getters only.
 * Accepts a Date or any string `parseUtc` understands.
 * Throws TypeError on an invalid value; callers must catch it and render
 * `'\u2014'` rather than letting the throw reach an error boundary.
 */
export function toUtcIso(d: Date | string): string {
  const value = typeof d === 'string' ? parseUtc(d) : d;
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    throw new TypeError('toUtcIso: received an invalid date value');
  }
  return `${value.getUTCFullYear()}-${pad2(value.getUTCMonth() + 1)}-${pad2(value.getUTCDate())}`;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

/**
 * Unambiguous fiscal-period text — `'FY2024 Q3 (Jul 1 \u2013 Sep 30, 2024)'` —
 * identical for every viewer regardless of host timezone, so the period
 * definition never depends on where the report is opened.
 *
 * A non-empty backend `label` wins verbatim (fiscal naming is
 * jurisdiction-configurable and the backend is authoritative); otherwise the
 * label is composed from `fiscal_year`, the optional `quarter` and the UTC
 * boundaries. A cross-year range keeps both years (`Apr 1, 2024 \u2013 Mar 31,
 * 2025`); a same-year range keeps only the trailing year. Unparseable
 * boundaries degrade to `'FY2024 (dates unavailable)'`.
 *
 * Contract for callers:
 * - Output is HTML-escaped; render it with `textContent` / JSX `{value}` only,
 *   never an innerHTML-style sink.
 * - Backend labels are trimmed and capped at 200 chars.
 * - CSV/XLSX export paths must additionally guard a leading `=`, `+`, `-`,
 *   `@`, tab or carriage return in a backend label against spreadsheet formula
 *   injection (prefix with an apostrophe or strip it at write time).
 * - Timezone identifiers (`cutoff_utc`) must never be interpolated into a
 *   label by any layer.
 */
export function fiscalPeriodLabel(b: PeriodBoundary): string {
  const { label, fiscal_year, quarter, start_utc, end_utc } = b;

  const fiscalYear = Number(fiscal_year);
  if (!Number.isInteger(fiscalYear) || fiscalYear < MIN_FISCAL_YEAR || fiscalYear > MAX_FISCAL_YEAR) {
    throw new TypeError('fiscalPeriodLabel: fiscal_year must be an integer between 1900 and 2100');
  }

  if (typeof label === 'string' && label.trim().length > 0) {
    return escapeHtml(label.trim().slice(0, MAX_LABEL_LENGTH));
  }

  const start = parseUtc(start_utc);
  const end = parseUtc(end_utc);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
    return `FY${fiscalYear} (${FALLBACK_LABEL})`;
  }

  const startDay = `${MONTHS[start.getUTCMonth()]} ${start.getUTCDate()}`;
  const endDay = `${MONTHS[end.getUTCMonth()]} ${end.getUTCDate()}`;
  const range =
    start.getUTCFullYear() === end.getUTCFullYear()
      ? `${startDay}${EN_DASH_RANGE}${endDay}, ${end.getUTCFullYear()}`
      : `${startDay}, ${start.getUTCFullYear()}${EN_DASH_RANGE}${endDay}, ${end.getUTCFullYear()}`;

  const quarterToken =
    quarter === 1 || quarter === 2 || quarter === 3 || quarter === 4 ? ` Q${quarter}` : '';

  return `FY${fiscalYear}${quarterToken} (${range})`;
}

/**
 * Canonical audit-display timestamp `'2024-10-01 14:32:05 UTC'`, assembled from
 * UTC getters so it is byte-stable across host locales and timezones.
 * Returns `'\u2014'` for unparseable input instead of NaN leakage.
 */
export function formatTimestampUTC(iso: string): string {
  const value = parseUtc(iso);
  if (Number.isNaN(value.getTime())) {
    return NULL_SENTINEL;
  }
  const date = `${value.getUTCFullYear()}-${pad2(value.getUTCMonth() + 1)}-${pad2(value.getUTCDate())}`;
  const time = `${pad2(value.getUTCHours())}:${pad2(value.getUTCMinutes())}:${pad2(value.getUTCSeconds())}`;
  return `${date} ${time} UTC`;
}

/**
 * Coarse "how recent" text (`'just now'`, `'5 min ago'`, `'2 h ago'`, else the
 * absolute timestamp). `now` is injected so this module owns no timers — the
 * caller re-renders on its own cadence (<= 60 s) or switches to the absolute
 * form once the minute bucket has expired. Negative deltas (clock skew, a
 * timestamp slightly ahead of the caller's clock) read as `'just now'`, never
 * as a negative time.
 */
export function formatRelativeUTC(iso: string, now: number = Date.now()): string {
  const value = parseUtc(iso);
  if (Number.isNaN(value.getTime())) {
    return NULL_SENTINEL;
  }

  const deltaMs = now - value.getTime();
  if (deltaMs < 0) {
    return 'just now';
  }

  const minutes = Math.floor(deltaMs / 60000);
  if (minutes < 1) {
    return 'just now';
  }
  if (minutes < 60) {
    return `${minutes} min ago`;
  }
  if (minutes < 1440) {
    return `${Math.floor(minutes / 60)} h ago`;
  }
  return formatTimestampUTC(iso);
}
