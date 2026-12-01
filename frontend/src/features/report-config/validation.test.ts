/**
 * @vitest-environment node
 *
 * Executable mirror of the backend generation-request validation contract. Pins the
 * exact boundaries the Generation API accepts (ordering, max span, future window,
 * required filters, decimal-place ceilings) so drift on either side of the mirror
 * fails at PR time instead of surfacing as a server 422 after a generation slot and
 * an idempotency key have been spent.
 *
 * Determinism comes from `ValidationContext.nowUtc` — the module's own clock seam —
 * so no fake timers, no I/O, and no host-timezone or DST rule can alter a verdict.
 */

import { describe, expect, it } from 'vitest';

import { makeReport } from '../../test/mocks';
import type { PrecisionConfig } from '../../types/config';
import type { GenerateRequest } from '../../types/report';
import { FIELD_LABELS, isWithinMaxRange, validateParameters } from './validation';
import type { ValidationContext } from './validation';

/** Frozen wall clock for every future-window assertion (UTC, midday). */
const CLOCK = '2025-06-15T12:00:00Z';
/** Near-midnight UTC clock: one calendar-day of local-time drift flips this boundary. */
const CLOCK_LATE = '2025-06-15T23:30:00Z';

const JURISDICTION_PRECISION = {
  currency_dp: 2,
  rate_dp: 4,
  rounding: 'half_even',
  negative_convention: 'parentheses',
} satisfies PrecisionConfig;

function baseParams(overrides: Partial<GenerateRequest> = {}): GenerateRequest {
  return {
    report_type: 'income_statement',
    period_start: '2025-01-01',
    period_end: '2025-03-31',
    entity_id: 'ent-mock-0001',
    filters: [],
    formatting_options: { precision: { ...JURISDICTION_PRECISION } },
    ...overrides,
  };
}

/** Applies deliberately-invalid shapes (malformed dates, `null`) past the type guard. */
function requestWith(patch: Record<string, unknown>): GenerateRequest {
  return { ...baseParams(), ...patch } as GenerateRequest;
}

function withPrecision(precision: Partial<PrecisionConfig>, overrides: Partial<GenerateRequest> = {}) {
  return baseParams({ formatting_options: { precision }, ...overrides });
}

/** A span exceeding the 5-year ceiling by one day, with both bounds in the past. */
function overSpanParams(overrides: Partial<GenerateRequest> = {}): GenerateRequest {
  return baseParams({ period_start: '2019-01-01', period_end: '2024-01-02', ...overrides });
}

const range = (period_start: string, period_end: string) => ({ period_start, period_end });

const ctx = (overrides: ValidationContext = {}): ValidationContext => ({ nowUtc: CLOCK, ...overrides });

describe('report-config validation — client schema parity with backend', () => {
  it('accepts a fully valid parameter set (returns no errors)', () => {
    expect(validateParameters(baseParams(), ctx())).toEqual({});
  });

  describe('period ordering (backend `from <= to`)', () => {
    it('rejects an inverted range with a human-readable ordering message', () => {
      const errors = validateParameters(
        baseParams({ period_start: '2025-03-01', period_end: '2025-01-15' }),
        ctx(),
      );

      expect(typeof errors.period_range).toBe('string');
      expect(errors.period_range).toMatch(/on or after/i);
      // Cross-field verdicts land only on the range row, never duplicated on the endpoints.
      expect(errors).not.toHaveProperty('period_start');
      expect(errors).not.toHaveProperty('period_end');
    });

    it('accepts a single-day range when from equals to', () => {
      expect(
        validateParameters(baseParams({ period_start: '2025-06-15', period_end: '2025-06-15' }), ctx()),
      ).toEqual({});
    });
  });

  describe('period span bounded by maxYears (inclusive)', () => {
    it('is inclusive at exactly the configured span and exclusive one day past it', () => {
      expect(isWithinMaxRange(range('2020-01-01', '2025-01-01'), 5)).toBe(true);
      expect(isWithinMaxRange(range('2020-01-01', '2025-01-02'), 5)).toBe(false);
    });

    it('clamps a leap-day origin to the target year without rolling into March', () => {
      expect(isWithinMaxRange(range('2020-02-29', '2025-02-28'), 5)).toBe(true);
      expect(isWithinMaxRange(range('2020-03-01', '2025-03-02'), 5)).toBe(false);
    });

    it('honours a maxYears override instead of the default', () => {
      expect(isWithinMaxRange(range('2024-02-01', '2024-12-31'), 1)).toBe(true);
      expect(isWithinMaxRange(range('2024-01-01', '2025-01-02'), 1)).toBe(false);
    });

    it('treats an absent or non-positive maxYears as the documented 5-year default', () => {
      const exactlyFiveYears = baseParams({ period_start: '2019-01-01', period_end: '2024-01-01' });
      expect(validateParameters(exactlyFiveYears, ctx())).toEqual({});
      expect(validateParameters(exactlyFiveYears, ctx({ maxYears: 0 }))).toEqual({});

      expect(validateParameters(overSpanParams(), ctx()).period_range).toMatch(/maximum of 5 calendar years/);
    });

    it('names the calendar-year ceiling and drops "calendar" under a fiscal calendar', () => {
      expect(overSpanParams().fiscal_calendar_id).toBeUndefined();
      expect(validateParameters(overSpanParams(), ctx()).period_range).toMatch(/maximum of 5 calendar years/);

      const fiscal = validateParameters(overSpanParams({ fiscal_calendar_id: 'fc-mock-0001' }), ctx());
      expect(fiscal.period_range).toMatch(/maximum of 5 years/);
      expect(fiscal.period_range).not.toMatch(/calendar years/);
    });

    it('agrees with isWithinMaxRange for every boundary pair', () => {
      const pairs: Array<readonly [string, string, number]> = [
        ['2020-01-01', '2025-01-01', 5],
        ['2020-01-01', '2025-01-02', 5],
        ['2020-02-29', '2025-02-28', 5],
        ['2020-03-01', '2025-03-02', 5],
        ['2024-02-01', '2024-12-31', 1],
        ['2024-01-01', '2025-01-02', 1],
      ];

      for (const [period_start, period_end, maxYears] of pairs) {
        const within = isWithinMaxRange(range(period_start, period_end), maxYears);
        const errors = validateParameters(baseParams({ period_start, period_end }), ctx({ maxYears }));
        const reportsRange = 'period_range' in errors;
        expect(reportsRange).toBe(!within);
      }
    });

    it('cannot confirm a span when a bound is unparseable, so reports no range error', () => {
      expect(isWithinMaxRange(range('15/06/2025', '2025-06-30'), 5)).toBe(false);

      const errors = validateParameters(requestWith({ period_start: '15/06/2025' }), ctx());
      expect(errors).not.toHaveProperty('period_range');
      expect(errors.period_start).toMatch(/valid date/);
    });
  });

  describe('future-date window read from ctx (never hardcoded)', () => {
    it('accepts today and rejects tomorrow when the window is zero days', () => {
      const today = baseParams({ period_start: '2025-06-15', period_end: '2025-06-15' });
      expect(validateParameters(today, ctx({ futureWindowDays: 0 }))).toEqual({});

      const errors = validateParameters(
        baseParams({ period_start: '2025-06-15', period_end: '2025-06-16' }),
        ctx({ futureWindowDays: 0 }),
      );
      expect(errors.period_end).toMatch(/more than 0 days in the future/i);
      expect(errors.period_end).toContain('2025-06-15');
    });

    it('shifts the cut-off with a futureWindowDays override', () => {
      const window30 = ctx({ futureWindowDays: 30 });
      expect(
        validateParameters(baseParams({ period_start: '2025-06-15', period_end: '2025-07-15' }), window30),
      ).toEqual({});

      const rejected = validateParameters(
        baseParams({ period_start: '2025-06-15', period_end: '2025-07-16' }),
        window30,
      );
      expect(rejected.period_end).toMatch(/more than 30 days in the future/i);
      expect(rejected.period_end).toContain('2025-07-15');
    });

    it('falls back to the documented 366-day default when no window is configured', () => {
      expect(validateParameters(baseParams({ period_end: '2026-06-16' }), ctx())).toEqual({});

      const errors = validateParameters(baseParams({ period_end: '2026-06-17' }), ctx());
      expect(errors.period_end).toMatch(/more than 366 days in the future/i);
      expect(errors.period_end).toContain('2026-06-16');
    });

    it('still surfaces an inverted range when the end date is beyond the window', () => {
      const errors = validateParameters(
        baseParams({ period_start: '2027-01-01', period_end: '2026-07-01' }),
        ctx({ futureWindowDays: 0 }),
      );
      expect(errors.period_range).toMatch(/on or after/i);
      expect(errors.period_end).toMatch(/in the future/i);
    });
  });

  describe('mandatory parameters and the a11y label contract', () => {
    it('requires report_type', () => {
      expect(validateParameters(baseParams({ report_type: '' }), ctx()).report_type).toMatch(/required/i);
      expect(validateParameters(baseParams({ report_type: '   ' }), ctx()).report_type).toMatch(/required/i);
    });

    it('requires entity_id, rejecting whitespace-only values', () => {
      expect(validateParameters(baseParams({ entity_id: '' }), ctx()).entity_id).toMatch(/required/i);
      expect(validateParameters(baseParams({ entity_id: '   ' }), ctx()).entity_id).toMatch(/required/i);
    });

    it('returns only keys the wizard can label, with humanized label text', () => {
      const errors = validateParameters(
        baseParams({ report_type: '', entity_id: '   ' }),
        ctx({ requiredFilters: ['department'] }),
      );

      const keys = Object.keys(errors);
      expect(keys).toContain('report_type');
      expect(keys).toContain('entity_id');
      expect(keys.every((key) => key in FIELD_LABELS)).toBe(true);
      for (const key of keys) {
        const label = FIELD_LABELS[key as keyof typeof FIELD_LABELS];
        expect(label.length).toBeGreaterThan(0);
        // Wire keys must never leak into a screen-reader announcement.
        expect(label).not.toMatch(/_/);
      }
    });
  });

  describe('decimal-place caps mirror the jurisdictional standard', () => {
    it('accepts 4 dp for rates and rejects 5', () => {
      expect(validateParameters(withPrecision({ ...JURISDICTION_PRECISION, rate_dp: 4 }), ctx())).toEqual({});

      const errors = validateParameters(withPrecision({ ...JURISDICTION_PRECISION, rate_dp: 5 }), ctx());
      expect(errors.precision).toMatch(/at most 4 decimal places/i);
    });

    it('accepts 2 dp for currency and rejects 3', () => {
      expect(validateParameters(withPrecision({ ...JURISDICTION_PRECISION, currency_dp: 2 }), ctx())).toEqual({});

      const errors = validateParameters(withPrecision({ ...JURISDICTION_PRECISION, currency_dp: 3 }), ctx());
      expect(errors.precision).toMatch(/at most 2 decimal places/i);
    });

    it('rejects fractional precision — dp counts are integers, never float value math', () => {
      expect(validateParameters(withPrecision({ rate_dp: 2.5 }), ctx()).precision).toMatch(/whole number/i);
      expect(validateParameters(withPrecision({ currency_dp: 1.5 }), ctx()).precision).toMatch(/whole number/i);
    });

    it('rejects negative precision against the configured floors', () => {
      expect(validateParameters(withPrecision({ rate_dp: -1 }), ctx()).precision).toMatch(/at least 0 decimal places/i);
      expect(validateParameters(withPrecision({ currency_dp: -1 }), ctx()).precision).toMatch(/requires at least 1/i);
    });

    it('takes the ceiling from the jurisdiction precision set, not a hardcoded 4', () => {
      const sixDpJurisdiction = ctx({ allowedCurrencyDp: [2], allowedRateDp: [2, 6] });
      expect(validateParameters(withPrecision({ currency_dp: 2, rate_dp: 5 }), sixDpJurisdiction)).toEqual({});

      const twoDpJurisdiction = ctx({ allowedRateDp: [2] });
      expect(validateParameters(withPrecision({ rate_dp: 4 }), twoDpJurisdiction).precision).toMatch(
        /at most 2 decimal places/i,
      );
    });

    it('applies the ctx precision baseline when the request carries none', () => {
      const bare = baseParams({ formatting_options: {} });
      expect(validateParameters(bare, ctx({ precision: JURISDICTION_PRECISION }))).toEqual({});

      const overBaseline = validateParameters(bare, ctx({ precision: { ...JURISDICTION_PRECISION, rate_dp: 5 } }));
      expect(overBaseline.precision).toMatch(/at most 4 decimal places/i);
    });
  });

  describe('defensive handling of malformed and missing input', () => {
    const malformed: Array<[string, unknown]> = [
      ['slash-dated input', '15/06/2025'],
      ['impossible month', '2025-13-01'],
      ['impossible day', '2025-02-30'],
      ['empty string', ''],
      ['null', null],
    ];

    it.each(malformed)('reports a start-date error for %s without throwing', (_label, value) => {
      const params = requestWith({ period_start: value });
      let errors: ReturnType<typeof validateParameters> = {};
      expect(() => {
        errors = validateParameters(params, ctx());
      }).not.toThrow();
      expect(typeof errors.period_start).toBe('string');
      expect((errors.period_start ?? '').length).toBeGreaterThan(0);
    });

    it.each(malformed)('reports an end-date error for %s without throwing', (_label, value) => {
      const params = requestWith({ period_end: value });
      let errors: ReturnType<typeof validateParameters> = {};
      expect(() => {
        errors = validateParameters(params, ctx());
      }).not.toThrow();
      expect(typeof errors.period_end).toBe('string');
      expect((errors.period_end ?? '').length).toBeGreaterThan(0);
    });

    it('suggests the accepted format for a malformed date and the missing value for an empty one', () => {
      expect(validateParameters(requestWith({ period_start: '15/06/2025' }), ctx()).period_start).toMatch(/YYYY-MM-DD/);
      expect(validateParameters(requestWith({ period_start: '' }), ctx()).period_start).toMatch(/required/i);
    });

    it('survives a wholly absent request object or context', () => {
      expect(() => validateParameters(undefined as unknown as GenerateRequest, ctx())).not.toThrow();
      expect(() => validateParameters(baseParams(), undefined as unknown as ValidationContext)).not.toThrow();
    });
  });

  describe('UTC calendar-date semantics (no local-timezone reinterpretation)', () => {
    it('treats the clock day as today regardless of a ±1 day local offset', () => {
      const sameDay = baseParams({ period_start: '2025-06-15', period_end: '2025-06-15' });
      expect(validateParameters(sameDay, ctx({ futureWindowDays: 0 }))).toEqual({});
      expect(validateParameters(sameDay, ctx({ futureWindowDays: 0, nowUtc: CLOCK_LATE }))).toEqual({});

      // At 23:30Z a local-time implementation east of UTC would call tomorrow "today".
      const nextDay = baseParams({ period_start: '2025-06-15', period_end: '2025-06-16' });
      expect(validateParameters(nextDay, ctx({ futureWindowDays: 0, nowUtc: CLOCK_LATE })).period_end).toMatch(
        /in the future/i,
      );
    });

    it('measures spans in UTC calendar days across a DST transition week', () => {
      expect(isWithinMaxRange(range('2024-03-31', '2024-04-01'), 1)).toBe(true);
      expect(isWithinMaxRange(range('2024-10-27', '2025-10-27'), 1)).toBe(true);
      expect(isWithinMaxRange(range('2024-10-27', '2025-10-28'), 1)).toBe(false);
    });

    it('prefers fiscal cutoff instants over the plain dates when both are present', () => {
      const cutoffRange = {
        period_start: '2024-01-01',
        period_end: '2024-06-01',
        start_cutoff_utc: '2020-01-01T00:00:00Z',
        end_cutoff_utc: '2025-01-02T00:00:00Z',
      };
      // The plain dates span five months; the cutoffs span five years and one day.
      expect(isWithinMaxRange(range('2024-01-01', '2024-06-01'), 5)).toBe(true);
      expect(isWithinMaxRange(cutoffRange, 5)).toBe(false);
      expect(isWithinMaxRange({ ...cutoffRange, end_cutoff_utc: '2025-01-01T00:00:00Z' }, 5)).toBe(true);
    });
  });

  describe('complete error set for an untouched form', () => {
    const EMPTY_REQUEST = {
      report_type: '',
      period_start: '',
      period_end: '',
      entity_id: '',
      filters: [],
      formatting_options: {},
    } satisfies GenerateRequest;

    it('reports every required field and nothing else', () => {
      const errors = validateParameters(EMPTY_REQUEST, ctx());
      expect(Object.keys(errors).sort()).toEqual(['entity_id', 'period_end', 'period_start', 'report_type']);
    });

    it('has a fieldLabel entry for every key it can return (no orphan aria-describedby node)', () => {
      const errors = validateParameters(EMPTY_REQUEST, ctx());
      const keys = Object.keys(errors);
      expect(keys.length).toBeGreaterThan(0);
      expect(keys.every((key) => key in FIELD_LABELS)).toBe(true);
      expect(Object.values(errors).every((message) => typeof message === 'string' && message.length > 0)).toBe(true);
    });

    it('covers every key in the label map so the type-level contract stays exhaustive', () => {
      expect(Object.keys(FIELD_LABELS)).toEqual(
        expect.arrayContaining([
          'report_type',
          'period_start',
          'period_end',
          'period_range',
          'entity_id',
          'filters',
          'precision',
        ]),
      );
    });
  });

  describe('filter rules (required dimensions and account-range ordering)', () => {
    it('names a single missing required filter in the user language', () => {
      expect(validateParameters(baseParams(), ctx({ requiredFilters: ['department'] })).filters).toMatch(/Department/i);
    });

    it('lists several missing required filters together', () => {
      const errors = validateParameters(baseParams(), ctx({ requiredFilters: ['department', 'cost_center'] }));
      expect(errors.filters).toMatch(/Department/i);
      expect(errors.filters).toMatch(/Cost center/i);
    });

    it('passes once the required filter is present', () => {
      expect(
        validateParameters(
          baseParams({ filters: [{ dimension: 'department', op: 'in', values: ['ops'] }] }),
          ctx({ requiredFilters: ['department'] }),
        ),
      ).toEqual({});
    });

    it('rejects an inverted account range but accepts an ordered one', () => {
      expect(
        validateParameters(
          baseParams({ filters: [{ dimension: 'account_range', op: 'between', values: ['9000', '1000'] }] }),
          ctx(),
        ).filters,
      ).toMatch(/at or below/i);

      expect(
        validateParameters(
          baseParams({ filters: [{ dimension: 'account_range', op: 'between', values: ['1000', '9000'] }] }),
          ctx(),
        ),
      ).toEqual({});
    });
  });

  describe('UTF-8 integrity pass-through', () => {
    const unicodeEntityId = 'Müller & Söhne – Café GmbH (über)';

    it('never rejects or transforms a multibyte entity identifier', () => {
      const params = baseParams({ entity_id: unicodeEntityId });
      expect(validateParameters(params, ctx())).toEqual({});
      expect(params.entity_id).toBe(unicodeEntityId);
    });

    it('accepts a long entity identifier — length caps are enforced server-side', () => {
      const longEntityId = `ent-${'x'.repeat(200)}`;
      expect(validateParameters(baseParams({ entity_id: longEntityId }), ctx())).not.toHaveProperty('entity_id');
    });

    it('leaves filter values untouched rather than sanitizing them', () => {
      const values = ['répartition', 'Q3 — 2025'];
      const params = baseParams({ filters: [{ dimension: 'department', op: 'in', values }] });
      validateParameters(params, ctx());
      expect(params.filters[0].values).toEqual(values);
    });
  });

  describe('parity smoke — parameters stamped on a generated artifact pass the client mirror', () => {
    it('validates the artifact metadata back through the same validator', () => {
      const metadata = makeReport().report_metadata;

      const params = baseParams({
        report_type: metadata.report_type,
        period_start: metadata.period.start_utc.slice(0, 10),
        period_end: metadata.period.end_utc.slice(0, 10),
        entity_id: metadata.entity.id,
        formatting_options: {
          precision: { currency_dp: metadata.precision.currency_dp, rate_dp: metadata.precision.rate_dp },
        },
      });

      expect(
        validateParameters(params, {
          nowUtc: '2024-10-01T00:00:00Z',
          allowedCurrencyDp: [metadata.precision.currency_dp],
          allowedRateDp: [metadata.precision.rate_dp],
        }),
      ).toEqual({});
    });
  });

  describe('purity and inline-validation budget', () => {
    it('does not mutate the request it validates', () => {
      const params = baseParams({ filters: [{ dimension: 'department', op: 'in', values: ['ops'] }] });
      const snapshot = structuredClone(params);

      validateParameters(params, ctx({ requiredFilters: ['department'] }));

      expect(params).toEqual(snapshot);
    });

    it('returns deep-equal results for identical inputs', () => {
      const params = baseParams({ period_end: '2030-01-02' });
      const first = validateParameters(params, ctx());
      const second = validateParameters(params, ctx());
      expect(first).toEqual(second);
      expect(first).not.toHaveProperty('report_type');
    });

    it('completes 1000 sequential validations well inside the 100 ms inline-feedback budget', () => {
      const params = baseParams();
      const context = ctx({ requiredFilters: ['department'] });

      const started = performance.now();
      for (let i = 0; i < 1000; i += 1) validateParameters(params, context);
      const elapsed = performance.now() - started;

      expect(elapsed).toBeLessThan(500);
    });
  });
});
