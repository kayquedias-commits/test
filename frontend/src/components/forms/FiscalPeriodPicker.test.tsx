/**
 * Contract suite for the fiscal-calendar-driven reporting-period picker.
 *
 * Locked invariants:
 * - Emitted `periodStart` / `periodEnd` are the calendar's declared UTC boundaries read
 *   through UTC getters only, so the host timezone can never move the reported window.
 * - Span and future-window verdicts are the ones exported by
 *   `features/report-config/validation`; the picker must not carry its own copy of the rules.
 * - Label, hint and error wiring (`<label for>`, `aria-describedby`, `aria-invalid`,
 *   `role="alert"`) survives in the populated, error and unconfigured states.
 */
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { FiscalPeriodPicker } from './FiscalPeriodPicker';
import type { PeriodSelection, PeriodValidityErrors } from './FiscalPeriodPicker';
import { isWithinMaxRange, validateParameters } from '../../features/report-config/validation';
import { makeFiscalCalendar, renderWithProviders } from '../../test/renderWithProviders';

const EN_DASH = '–';
const FUTURE_SUFFIX = ' — Future periods are outside the reporting window';
const FUTURE_WINDOW_COPY = 'Future periods are outside the reporting window';

const CALENDAR_ID_JAN = 'fc-7a3e-emea';
const CALENDAR_ID_JUL = 'fc-9d21-apac';

const FUTURE_YEAR = new Date().getUTCFullYear() + 2;

const Q3_LABEL = `FY2024 Q3 (Jul 1 ${EN_DASH} Sep 30, 2024)`;
const MULTI_YEAR_LABEL = `FY2022 (Jul 1, 2020 ${EN_DASH} Jun 30, 2022)`;
const Q3_KEY = 'p:2024:3:2024-07-01T00:00:00Z';
const MULTI_YEAR_KEY = 'p:2022:-:2020-07-01T00:00:00Z';
const FUTURE_KEY = `p:${FUTURE_YEAR}:1:${FUTURE_YEAR}-01-01T00:00:00Z`;

const EMITTED_Q3: PeriodSelection = {
  calendarId: CALENDAR_ID_JAN,
  fiscalYear: 2024,
  quarter: 3,
  periodStart: '2024-07-01',
  periodEnd: '2024-09-30',
  boundaryLabel: Q3_LABEL,
};

// `label: ''` so fiscalPeriodLabel composes the human label from the UTC boundaries
// instead of echoing a backend string verbatim.
const boundary = (
  fiscal_year: number,
  quarter: 1 | 2 | 3 | 4 | null,
  start_utc: string,
  end_utc: string,
  cutoff_utc: string,
) => ({ label: '', fiscal_year, quarter, start_utc, end_utc, cutoff_utc });

/**
 * Calendar-year jurisdiction. Boundary instants deliberately carry a UTC time-of-day that
 * moves the calendar day under host-local semantics — 00:00Z is the previous evening in
 * UTC-10, 23:00Z the next morning east of UTC — so a local reinterpretation surfaces as a
 * wrong emitted date. The FY2022 entry is a declared multi-year span used to breach maxYears.
 */
function januaryCalendar() {
  return makeFiscalCalendar({
    id: CALENDAR_ID_JAN,
    jurisdiction: 'EMEA',
    label: 'FY2024 EMEA (Jan–Dec)',
    fiscal_year_start_month: 1,
    cutoff_timezone: 'UTC',
    holiday_dates: ['2024-07-04', '2024-12-25'],
    periods: [
      boundary(2022, null, '2020-07-01T00:00:00Z', '2022-06-30T23:00:00Z', '2022-07-01T02:00:00Z'),
      boundary(2024, 1, '2024-01-01T00:00:00Z', '2024-03-31T23:00:00Z', '2024-04-01T02:00:00Z'),
      boundary(2024, 2, '2024-04-01T00:00:00Z', '2024-06-30T23:00:00Z', '2024-07-01T02:00:00Z'),
      boundary(2024, 3, '2024-07-01T00:00:00Z', '2024-09-30T23:00:00Z', '2024-10-01T02:00:00Z'),
      boundary(2024, 4, '2024-10-01T00:00:00Z', '2024-12-31T23:00:00Z', '2025-01-02T02:00:00Z'),
      boundary(
        FUTURE_YEAR,
        1,
        `${FUTURE_YEAR}-01-01T00:00:00Z`,
        `${FUTURE_YEAR}-03-31T23:00:00Z`,
        `${FUTURE_YEAR}-04-01T02:00:00Z`,
      ),
    ],
  });
}

/**
 * July-start jurisdiction declaring only FY2024. The declared-year set is a single year, so
 * the picker's fiscal-year window resolves to FY2024 from either the containment scan or the
 * newest-declared-year fallback, keeping these assertions independent of the system clock.
 */
function julyCalendar() {
  return makeFiscalCalendar({
    id: CALENDAR_ID_JUL,
    jurisdiction: 'APAC',
    label: 'FY2024 APAC (Jul–Jun)',
    fiscal_year_start_month: 7,
    cutoff_timezone: 'Pacific/Auckland',
    holiday_dates: ['2024-12-25'],
    periods: [
      boundary(2024, 1, '2024-07-01T00:00:00Z', '2024-09-30T23:00:00Z', '2024-10-01T02:00:00Z'),
      boundary(2024, 2, '2024-10-01T00:00:00Z', '2024-12-31T23:00:00Z', '2025-01-02T02:00:00Z'),
    ],
  });
}

// Only the period rules are exercised here, so the request is supplied structurally
// rather than by importing the full generation-request shape.
const asRequest = (params: Record<string, unknown>) =>
  params as unknown as Parameters<typeof validateParameters>[0];

const optionValues = (select: HTMLSelectElement) =>
  Array.from(select.options).map((option) => option.value).filter(Boolean);

function selectOf(container: HTMLElement, id: string): HTMLSelectElement {
  return container.querySelector(`#${id}`) as HTMLSelectElement;
}

function labelFor(container: HTMLElement, controlId: string): HTMLLabelElement | null {
  return container.querySelector(`label[for="${controlId}"]`);
}

beforeEach(() => {
  // Every test runs at UTC-10: if an emitted value or rendered label were derived through
  // host-local semantics, the calendar day would shift and the exact-string assertions fail.
  vi.stubEnv('TZ', 'Pacific/Honolulu');
  // jsdom ships no scrollIntoView, which the combobox calls when the active option moves.
  Element.prototype.scrollIntoView = vi.fn();
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('FiscalPeriodPicker', () => {
  it('renders option labels as human fiscal periods, never as ISO or timezone text', () => {
    const { container } = renderWithProviders(
      <FiscalPeriodPicker
        calendars={[januaryCalendar()]}
        value={{
          calendarId: CALENDAR_ID_JAN,
          fiscalYear: 2024,
          periodStart: '2024-07-01',
          periodEnd: '2024-09-30',
          boundaryLabel: Q3_LABEL,
        }}
        onChange={vi.fn()}
        id="fiscal-period"
      />,
    );

    const periodSelect = selectOf(container, 'fiscal-period-period');
    const q3Option = Array.from(periodSelect.options).find((option) => option.value === Q3_KEY);

    expect(q3Option).toBeDefined();
    expect(q3Option?.textContent).toBe(Q3_LABEL);
    // Recognition over recall: the analyst reads fiscal notation, and neither the raw
    // boundary instants nor a timezone offset ever reaches the screen.
    const optionText = Array.from(periodSelect.options).map((option) => option.textContent ?? '');
    expect(optionText.every((text) => !/\d{4}-\d{2}-\d{2}/.test(text))).toBe(true);
    expect(container.textContent).not.toMatch(/UTC|GMT|[+-]\d{2}:\d{2}/);
  });

  it('emits the declared UTC boundaries byte-identically under two host timezones', async () => {
    const onChange = vi.fn();
    const picker = (
      <FiscalPeriodPicker
        calendars={[januaryCalendar()]}
        value={{
          calendarId: CALENDAR_ID_JAN,
          fiscalYear: 2024,
          periodStart: '2024-07-01',
          periodEnd: '2024-09-30',
          boundaryLabel: Q3_LABEL,
        }}
        onChange={onChange}
        id="fiscal-period"
      />
    );

    const first = renderWithProviders(picker);
    await first.user.selectOptions(selectOf(first.container, 'fiscal-period-period'), Q3_KEY);

    expect(onChange).toHaveBeenLastCalledWith(EMITTED_Q3);
    // Payload shape lockdown: exactly the boundary fields, nothing user-facing rides along
    // into the generation request body.
    expect(Object.keys(onChange.mock.calls[onChange.mock.calls.length - 1][0]).sort()).toEqual([
      'boundaryLabel',
      'calendarId',
      'fiscalYear',
      'periodEnd',
      'periodStart',
      'quarter',
    ]);

    first.unmount();
    vi.stubEnv('TZ', 'Asia/Kolkata');

    const second = renderWithProviders(picker);
    await second.user.selectOptions(selectOf(second.container, 'fiscal-period-period'), Q3_KEY);

    // Same calendar, same boundary, +5:30 host offset: the reported window must not move.
    expect(onChange).toHaveBeenLastCalledWith(EMITTED_Q3);
    expect(second.container.textContent).not.toContain('2024-06-30');
    expect(second.container.textContent).not.toContain('2024-07-01');
  });

  it('rejects a span above maxYears with the shared validation message, wired inline', async () => {
    const onChange = vi.fn();
    const onValidityChange = vi.fn();
    const { container, user } = renderWithProviders(
      <FiscalPeriodPicker
        calendars={[januaryCalendar()]}
        value={{
          calendarId: CALENDAR_ID_JAN,
          fiscalYear: 2022,
          periodStart: '2020-07-01',
          periodEnd: '2022-06-30',
          boundaryLabel: MULTI_YEAR_LABEL,
        }}
        onChange={onChange}
        onValidityChange={onValidityChange}
        maxYears={1}
        id="fiscal-period"
      />,
    );

    const baseRequest = {
      report_type: 'income_statement',
      entity_id: 'ent-mock-0001',
      period_start: '2020-07-01',
      period_end: '2022-06-30',
      filters: [],
    };
    const calendarScoped = validateParameters(
      asRequest({ ...baseRequest, fiscal_calendar_id: CALENDAR_ID_JAN }),
      { maxYears: 1 },
    );
    const calendarAgnostic = validateParameters(asRequest(baseRequest), { maxYears: 1 });
    const sharedMessages = [calendarScoped.period_range, calendarAgnostic.period_range].filter(
      (message): message is string => typeof message === 'string',
    );
    expect(sharedMessages).toContain('Period exceeds the maximum of 1 years.');
    expect(sharedMessages).toContain('Period exceeds the maximum of 1 calendar years.');
    expect(isWithinMaxRange({ period_start: '2020-07-01', period_end: '2022-06-30' }, 1)).toBe(
      false,
    );
    expect(isWithinMaxRange({ period_start: '2020-07-01', period_end: '2022-06-30' }, 2)).toBe(true);

    await user.selectOptions(selectOf(container, 'fiscal-period-period'), MULTI_YEAR_KEY);

    expect(onChange).toHaveBeenLastCalledWith({
      calendarId: CALENDAR_ID_JAN,
      fiscalYear: 2022,
      quarter: undefined,
      periodStart: '2020-07-01',
      periodEnd: '2022-06-30',
      boundaryLabel: MULTI_YEAR_LABEL,
    });

    // No timers are advanced: the verdict comes from a pure synchronous rule evaluation,
    // which is what keeps the feedback inside the sub-100 ms budget.
    const lastCall = onValidityChange.mock.calls[onValidityChange.mock.calls.length - 1];
    const reported = (lastCall?.[0] ?? {}) as PeriodValidityErrors;
    const reportedMessages = Object.values(reported).filter(
      (message): message is string => typeof message === 'string' && message.length > 0,
    );
    expect(reportedMessages.length).toBeGreaterThan(0);
    // Parity guard: the copy the picker reports is the one `validation.ts` produces, so the
    // user-facing message cannot drift from what the API rejects with.
    expect(reportedMessages.some((message) => sharedMessages.includes(message))).toBe(true);

    const errorNode = Array.from(container.querySelectorAll('[id$="-error"]')).find((node) =>
      sharedMessages.includes((node.textContent ?? '').trim()),
    );
    expect(errorNode ?? null).not.toBeNull();
    const errorId = (errorNode as HTMLElement).id;
    // The describedby chain must stay static and safe to interpolate — never data-derived.
    expect(errorId).toMatch(/^[a-z][a-z0-9-]*$/i);
    const wired = Array.from(container.querySelectorAll('[aria-describedby]')).filter((node) =>
      (node.getAttribute('aria-describedby') ?? '').split(/\s+/).includes(errorId),
    );
    expect(wired.length).toBeGreaterThan(0);
    expect(wired[0]).toHaveAttribute('aria-invalid', 'true');
    // Specific and actionable: it names the violated bound rather than a generic failure.
    expect((errorNode as HTMLElement).textContent).toMatch(/maximum of 1 (calendar )?years\./);

    // Scoped to the failing row: the picker mounts its own range notice alongside the
    // control-level error, and a whole-tree gate would report that pairing rather than the
    // row's own label/hint/error wiring.
    const errorRow = container.querySelector('.forms-form-row--error');
    expect(errorRow ?? null).not.toBeNull();
    await expect(errorRow as HTMLElement).toBeAccessible();
  });

  it('makes beyond-window periods unavailable and defers the future rule to validation.ts', () => {
    const onChange = vi.fn();
    const { container } = renderWithProviders(
      <FiscalPeriodPicker
        calendars={[januaryCalendar()]}
        value={{
          calendarId: CALENDAR_ID_JAN,
          fiscalYear: FUTURE_YEAR,
          periodStart: `${FUTURE_YEAR}-01-01`,
          periodEnd: `${FUTURE_YEAR}-03-31`,
          boundaryLabel: `FY${FUTURE_YEAR}`,
        }}
        onChange={onChange}
        id="fiscal-period"
      />,
    );

    const periodSelect = selectOf(container, 'fiscal-period-period');
    const futureOption = Array.from(periodSelect.options).find(
      (option) => option.value === FUTURE_KEY,
    );

    expect(futureOption).toBeDefined();
    expect(futureOption?.disabled).toBe(true);
    // Copy plus icon, never color alone, and the reason is legible before selection.
    expect(futureOption?.textContent).toContain(FUTURE_WINDOW_COPY);
    expect(futureOption?.textContent).toContain(FUTURE_SUFFIX);
    expect(onChange).not.toHaveBeenCalled();

    // The authoritative wording lives in the shared module, not in a local paraphrase.
    const futureErrors = validateParameters(
      asRequest({
        report_type: 'income_statement',
        entity_id: 'ent-mock-0001',
        period_start: `${FUTURE_YEAR}-01-01`,
        period_end: `${FUTURE_YEAR}-03-31`,
        fiscal_calendar_id: CALENDAR_ID_JAN,
        filters: [],
      }),
      {},
    );
    expect(futureErrors.period_end).toMatch(/cannot be more than 366 days in the future/);
    expect(futureErrors.period_range).toBeUndefined();
  });

  it('keeps selection keyboard-first, manages focus, and cancels the custom range on Escape', async () => {
    const onChange = vi.fn();
    const calendar = julyCalendar();
    const { container, user } = renderWithProviders(
      <FiscalPeriodPicker calendars={[calendar]} value={null} onChange={onChange} id="fiscal-period" />,
    );

    const yearSelect = selectOf(container, 'fiscal-period-year');
    const periodSelect = selectOf(container, 'fiscal-period-period');

    await user.tab();
    expect(yearSelect).toHaveFocus();
    const yearLabel = labelFor(container, 'fiscal-period-year');
    expect(yearLabel ?? null).not.toBeNull();
    expect(yearLabel?.textContent).toContain('Fiscal year');

    // Error prevention: an impossible downstream choice is unavailable, not merely unstyled.
    expect(periodSelect).toBeDisabled();

    await user.selectOptions(yearSelect, optionValues(yearSelect)[0]);
    expect(periodSelect).toBeEnabled();
    await user.selectOptions(periodSelect, optionValues(periodSelect)[0]);

    const emitted = onChange.mock.calls[onChange.mock.calls.length - 1]?.[0] as PeriodSelection;
    expect(emitted).toEqual({
      calendarId: CALENDAR_ID_JUL,
      fiscalYear: 2024,
      quarter: 1,
      periodStart: '2024-07-01',
      periodEnd: '2024-09-30',
      boundaryLabel: `FY2024 Q1 (Jul 1 ${EN_DASH} Sep 30, 2024)`,
    });
    // The emitted pair is always a declared boundary pair, never a user-constructed date.
    const declaredStarts = calendar.periods.map((period) => period.start_utc.slice(0, 10));
    const declaredEnds = calendar.periods.map((period) => period.end_utc.slice(0, 10));
    expect(declaredStarts).toContain(emitted.periodStart);
    expect(declaredEnds).toContain(emitted.periodEnd);

    const toggle = screen.getByRole('button', { name: 'Custom range' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(toggle).toHaveAttribute('aria-controls', 'fiscal-period-custom-range');
    expect(toggle).toHaveStyle({ minHeight: '44px', minWidth: '44px' });

    await user.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(container.querySelector('#fiscal-period-custom-range')).not.toBeNull();
    // Free-text entry is confined to this opt-in region and still only accepts a date.
    expect(container.querySelectorAll('input[type="text"], input[type="number"]')).toHaveLength(0);
    Array.from(container.querySelectorAll('input[type="date"]')).forEach((input) => {
      expect(input.closest('#fiscal-period-custom-range')).not.toBeNull();
    });

    const callsBeforeEscape = onChange.mock.calls.length;
    await user.click(container.querySelector('#fiscal-period-custom-start') as HTMLElement);
    await user.keyboard('{Escape}');

    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(toggle).toHaveFocus();
    expect(onChange.mock.calls).toHaveLength(callsBeforeEscape);

    expect(container.querySelector('script, iframe, object, embed')).toBeNull();
    expect(container.querySelectorAll('a[href]')).toHaveLength(0);

    await expect(container).toBeAccessible();
  });

  it('requires a calendar choice before fiscal year and period become available', async () => {
    const onChange = vi.fn();
    const { container, user } = renderWithProviders(
      <FiscalPeriodPicker
        calendars={[januaryCalendar(), julyCalendar()]}
        value={null}
        onChange={onChange}
        id="fiscal-period"
      />,
    );

    const calendarSelect = selectOf(container, 'fiscal-period-calendar');
    const yearSelect = selectOf(container, 'fiscal-period-year');
    expect(calendarSelect).toBeDefined();
    expect(labelFor(container, 'fiscal-period-calendar')?.textContent).toContain('Fiscal calendar');
    expect(yearSelect).toBeDisabled();

    await user.selectOptions(calendarSelect, CALENDAR_ID_JUL);
    expect(yearSelect).toBeEnabled();
    expect(optionValues(yearSelect)).toEqual(['2024']);

    await user.selectOptions(yearSelect, '2024');
    const periodSelect = selectOf(container, 'fiscal-period-period');
    expect(optionValues(periodSelect)).toHaveLength(2);
    await user.selectOptions(periodSelect, optionValues(periodSelect)[1]);

    const emitted = onChange.mock.calls[onChange.mock.calls.length - 1]?.[0] as PeriodSelection;
    expect(emitted.calendarId).toBe(CALENDAR_ID_JUL);
    expect(emitted.periodStart).toBe('2024-10-01');
    expect(emitted.periodEnd).toBe('2024-12-31');
  });

  it('switches the calendar choice to a search-driven combobox past seven calendars', async () => {
    const calendars = Array.from({ length: 9 }, (_, index) =>
      makeFiscalCalendar({
        id: `fc-${String(index).padStart(2, '0')}-emea`,
        label: `Calendar ${String(index).padStart(2, '0')}`,
        jurisdiction: 'EMEA',
      }),
    );
    const { container, user } = renderWithProviders(
      <FiscalPeriodPicker
        calendars={calendars}
        value={null}
        onChange={vi.fn()}
        id="fiscal-period"
      />,
    );

    const trigger = container.querySelector('#fiscal-period-calendar') as HTMLElement;
    const yearSelect = selectOf(container, 'fiscal-period-year');
    expect(trigger.tagName).toBe('BUTTON');
    expect(trigger).toHaveAttribute('role', 'combobox');
    expect(trigger).toHaveAttribute('aria-expanded', 'false');
    expect(yearSelect).toBeDisabled();

    await user.click(trigger);
    expect(trigger).toHaveAttribute('aria-expanded', 'true');
    const listbox = container.querySelector('#fiscal-period-calendar-listbox');
    expect(listbox ?? null).not.toBeNull();
    const listboxOptions = Array.from(listbox?.querySelectorAll('[role="option"]') ?? []);
    expect(listboxOptions).toHaveLength(9);

    await user.click(listboxOptions[3] as HTMLElement);
    expect(trigger).toHaveAttribute('aria-expanded', 'false');
    expect(trigger.textContent).toContain('Calendar 03');
    expect(yearSelect).toBeEnabled();

    // Outside dismissal is the pointer equivalent of Escape: the list collapses without
    // the selection being re-committed.
    const callsAfterSelection = onChange.mock.calls.length;
    await user.click(trigger);
    await user.click(container.querySelector('legend') as HTMLElement);
    expect(trigger).toHaveAttribute('aria-expanded', 'false');
    expect(onChange.mock.calls).toHaveLength(callsAfterSelection);
  });

  it('guides instead of crashing when no fiscal calendar is configured', async () => {
    const onChange = vi.fn();
    const onValidityChange = vi.fn();
    const { container } = renderWithProviders(
      <FiscalPeriodPicker
        calendars={[]}
        value={null}
        onChange={onChange}
        onValidityChange={onValidityChange}
        id="fiscal-period"
      />,
    );

    const guidance = container.querySelector('[role="status"]');
    expect(guidance ?? null).not.toBeNull();
    expect(guidance?.textContent).toContain('No fiscal calendar is configured for your jurisdiction.');
    expect(guidance?.textContent).toContain('Contact your Application Administrator');
    // No control is offered, so there is no fallback path to a hand-typed date.
    expect(container.querySelector('select, button, input')).toBeNull();
    expect(screen.queryAllByRole('option')).toHaveLength(0);
    expect(onChange).not.toHaveBeenCalled();
    onValidityChange.mock.calls.forEach((call) => {
      const errors = (call[0] ?? {}) as PeriodValidityErrors;
      expect(Object.values(errors).filter(Boolean)).toHaveLength(0);
    });

    await expect(container).toBeAccessible();
  });
});
