import { memo, useCallback, useMemo, useState } from 'react';
import type { KeyboardEvent as ReactKeyboardEvent } from 'react';

import { Select } from './Select';
import type { SelectOption } from './Select';
import type { PrecisionConfig } from '../../types/config';

// The shared DTO pins `rounding` to the 'half_even' literal; widen locally until config.ts broadens
// the union so the jurisdictional 'half_up' alternative stays selectable.
export type RoundingMode = PrecisionConfig['rounding'] | 'half_up';

export type NegativeConvention = PrecisionConfig['negative_convention'];

/** Admin-configured allowed values per dimension; absent fields fall back to the jurisdictional baseline. */
export interface PrecisionOptionSet {
  currencyDp?: number[];
  rateDp?: number[];
  roundingModes?: RoundingMode[];
  negativeConventions?: NegativeConvention[];
}

/** Partial update emitted on change; the parent merges it immutably into the stored PrecisionConfig. */
export interface PrecisionPatch {
  currency_dp?: number;
  rate_dp?: number;
  rounding?: RoundingMode;
  negative_convention?: NegativeConvention;
}

export interface PrecisionSelectProps {
  value: PrecisionConfig;
  onChange: (patch: PrecisionPatch) => void;
  /** Pass a referentially stable object (useMemo at the parent) so React.memo stays effective. */
  options?: PrecisionOptionSet;
  /** Read-only presentation only — server-side RBAC remains the authoritative permission gate. */
  disabled?: boolean;
  idPrefix?: string;
}

// Client mirror of the §5.3 hard cap ("≤ 4 decimal places"), enforced independently of admin lists.
const MAX_DP = 4;
// Mirrors Select's internal Hick's-Law threshold for grouped option lists.
const GROUPING_THRESHOLD = 7;

const DEFAULT_CURRENCY_DP: readonly number[] = [2];
const DEFAULT_RATE_DP: readonly number[] = [0, 1, 2, 3, 4];
const DEFAULT_ROUNDING_MODES: readonly RoundingMode[] = ['half_even', 'half_up'];
const DEFAULT_NEGATIVE_CONVENTIONS: readonly NegativeConvention[] = ['parentheses', 'sign'];

const ROUNDING_MODE_LABELS: Record<RoundingMode, string> = {
  half_even: "Banker's rounding (round half to even)",
  half_up: 'Round half up',
};

// Hard-coded preview notation: the accounting render is never derived from stored values, so a
// tampered `negative_convention` string cannot widen the injection surface (CWE-79).
const NEGATIVE_CONVENTION_LABELS: Record<NegativeConvention, string> = {
  parentheses: 'Negatives in parentheses — ($1,234.56)',
  sign: 'Negatives with minus sign — -$1,234.56',
};

const BANKERS_ROUNDING_HELP =
  "Banker's rounding (round half to even) rounds 2.5 to 2 and 3.5 to 4, eliminating upward bias across large aggregates.";

const OUT_OF_RANGE_ERROR =
  'Stored precision exceeds the current jurisdictional limit — reselect to continue';

/** Sanitize an id fragment to the shape FormRow accepts; ids failing its validation silently drop label wiring. */
function sanitizeIdFragment(fragment: string): string {
  return fragment.replace(/[^A-Za-z0-9_-]/g, '');
}

/** Prefix must also satisfy FormRow's leading-letter requirement for generated ids. */
function sanitizeIdPrefix(prefix: string): string {
  const clean = sanitizeIdFragment(prefix);
  return /^[A-Za-z]/.test(clean) ? clean : `p${clean}`;
}

/** Integer decimal-place count within the jurisdictional bound — no Number() coercion edge cases. */
function isAllowedDp(candidate: unknown): candidate is number {
  return typeof candidate === 'number' && Number.isInteger(candidate) && candidate >= 0 && candidate <= MAX_DP;
}

function isRoundingMode(candidate: string): candidate is RoundingMode {
  return candidate === 'half_even' || candidate === 'half_up';
}

function isNegativeConvention(candidate: string): candidate is NegativeConvention {
  return candidate === 'parentheses' || candidate === 'sign';
}

/** Plain-language option text for a decimal-place count. */
function dpLabel(dp: number): string {
  if (dp === 0) {
    return 'Whole numbers (no decimals)';
  }
  return dp === 1 ? '1 decimal place' : `${dp} decimal places`;
}

function buildDpOptions(values: readonly number[]): SelectOption[] {
  return values.map((dp) => ({ value: String(dp), label: dpLabel(dp) }));
}

function single(raw: string | string[]): string {
  return Array.isArray(raw) ? (raw[0] ?? '') : raw;
}

function labelFor<T extends string>(labels: Record<T, string>, key: string): string {
  // Runtime enum drift (malformed API or restored draft) renders as plain escaped text, never crashes.
  return Object.prototype.hasOwnProperty.call(labels, key) ? labels[key as T] : String(key);
}

function isProduction(): boolean {
  const env = (globalThis as { process?: { env?: { NODE_ENV?: string } } }).process?.env;
  return env?.NODE_ENV === 'production';
}

function PrecisionSelectBase({
  value,
  onChange,
  options,
  disabled = false,
  idPrefix = 'precision',
}: PrecisionSelectProps) {
  const [helpOpen, setHelpOpen] = useState(false);

  if (!isProduction() && options === undefined) {
    console.warn(
      '[PrecisionSelect] `options` not provided — rendering jurisdictional defaults. Pass the admin-configured option set once loaded.',
    );
  }

  const baseId = sanitizeIdPrefix(idPrefix);

  const { currencyDp, rateDp, roundingModes, negativeConventions } = useMemo(() => {
    return {
      // The allow-list filters double as the ≤ 4 dp guard on admin-supplied lists: entries beyond
      // the jurisdictional standard are dropped here and can never be offered.
      currencyDp: (options?.currencyDp ?? DEFAULT_CURRENCY_DP).filter(isAllowedDp),
      rateDp: (options?.rateDp ?? DEFAULT_RATE_DP).filter(isAllowedDp),
      roundingModes: (options?.roundingModes ?? DEFAULT_ROUNDING_MODES).filter((mode) =>
        isRoundingMode(mode),
      ),
      negativeConventions: (options?.negativeConventions ?? DEFAULT_NEGATIVE_CONVENTIONS).filter(
        (convention) => isNegativeConvention(convention),
      ),
    };
  }, [options]);

  const currencyOptions = useMemo(() => buildDpOptions(currencyDp), [currencyDp]);
  const rateOptions = useMemo(() => buildDpOptions(rateDp), [rateDp]);
  const roundingOptions = useMemo(
    () =>
      roundingModes.map((mode) => ({
        value: mode as string,
        label: ROUNDING_MODE_LABELS[mode],
      })),
    [roundingModes],
  );
  const negativeOptions = useMemo(
    () =>
      negativeConventions.map((convention) => ({
        value: convention as string,
        label: NEGATIVE_CONVENTION_LABELS[convention],
      })),
    [negativeConventions],
  );

  const currencyOutOfRange = !currencyDp.includes(value.currency_dp);
  const rateOutOfRange = !rateDp.includes(value.rate_dp);
  const roundingOutOfRange = !roundingModes.includes(value.rounding);
  const negativeOutOfRange = !negativeConventions.includes(value.negative_convention);

  const emitPatch = useCallback((patch: PrecisionPatch) => onChange(patch), [onChange]);

  const handleCurrencyChange = useCallback(
    (raw: string | string[]) => {
      const dp = Number(single(raw));
      if (isAllowedDp(dp)) {
        emitPatch({ currency_dp: dp });
      }
    },
    [emitPatch],
  );

  const handleRateChange = useCallback(
    (raw: string | string[]) => {
      const dp = Number(single(raw));
      if (isAllowedDp(dp)) {
        emitPatch({ rate_dp: dp });
      }
    },
    [emitPatch],
  );

  const handleRoundingChange = useCallback(
    (raw: string | string[]) => {
      const mode = single(raw);
      if (isRoundingMode(mode)) {
        emitPatch({ rounding: mode });
      }
    },
    [emitPatch],
  );

  const handleNegativeChange = useCallback(
    (raw: string | string[]) => {
      const convention = single(raw);
      if (isNegativeConvention(convention)) {
        emitPatch({ negative_convention: convention });
      }
    },
    [emitPatch],
  );

  const groupByDpBand = useCallback(
    (option: SelectOption) => (Number(option.value) <= 1 ? 'Few decimals' : 'Multi-decimal'),
    [],
  );

  const handleHelpKeyDown = useCallback((event: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (event.key === 'Escape') {
      setHelpOpen(false);
    }
  }, []);

  // Read-only path: a static declaration of the active convention, zero focusable elements, so
  // keyboard users tab past the metadata aside instead of into ghostly disabled controls.
  if (disabled) {
    return (
      <fieldset className="precision-select precision-select--readonly">
        <legend className="precision-select__legend">Number formatting</legend>
        <dl className="precision-select__summary">
          <div className="precision-select__summary-item">
            <dt>Currency precision</dt>
            <dd>{dpLabel(value.currency_dp)}</dd>
          </div>
          <div className="precision-select__summary-item">
            <dt>Rate/ratio precision</dt>
            <dd>{dpLabel(value.rate_dp)}</dd>
          </div>
          <div className="precision-select__summary-item">
            <dt>Rounding mode</dt>
            <dd>{labelFor(ROUNDING_MODE_LABELS, value.rounding)}</dd>
          </div>
          <div className="precision-select__summary-item">
            <dt>Negatives convention</dt>
            <dd>{labelFor(NEGATIVE_CONVENTION_LABELS, value.negative_convention)}</dd>
          </div>
        </dl>
      </fieldset>
    );
  }

  // Single-option suppression: a locked dimension is hidden unless the stored value sits outside
  // the lock — then the select must render so the "reselect to continue" error path is reachable.
  const showCurrency = currencyDp.length > 1 || currencyOutOfRange;
  const showRate = rateDp.length > 1 || rateOutOfRange;
  const showRounding = roundingModes.length > 1 || roundingOutOfRange;
  const showNegative = negativeConventions.length > 1 || negativeOutOfRange;

  // A fieldset with no controls is a screen-reader dead zone; a pathological admin config renders nothing.
  if (!showCurrency && !showRate && !showRounding && !showNegative) {
    return null;
  }

  return (
    <fieldset className="precision-select">
      <legend className="precision-select__legend">Number formatting</legend>
      <div className="precision-select__grid">
        {showCurrency && (
          <Select
            id={`${baseId}-currency-dp`}
            label="Currency precision"
            options={currencyOptions}
            value={String(value.currency_dp)}
            onChange={handleCurrencyChange}
            groupBy={currencyOptions.length > GROUPING_THRESHOLD ? groupByDpBand : undefined}
            error={currencyOutOfRange ? OUT_OF_RANGE_ERROR : null}
          />
        )}
        {showRate && (
          <Select
            id={`${baseId}-rate-dp`}
            label="Rate/ratio precision"
            options={rateOptions}
            value={String(value.rate_dp)}
            onChange={handleRateChange}
            groupBy={rateOptions.length > GROUPING_THRESHOLD ? groupByDpBand : undefined}
            error={rateOutOfRange ? OUT_OF_RANGE_ERROR : null}
          />
        )}
        {showRounding && (
          // The help button sits inside the label slot; browsers do not forward clicks on
          // interactive label descendants to the control, so it toggles independently.
          <Select
            id={`${baseId}-rounding-mode`}
            label={
              <span className="precision-select__label">
                {'Rounding mode '}
                <button
                  type="button"
                  className="precision-select__help"
                  aria-label="Explain rounding modes"
                  aria-expanded={helpOpen}
                  onClick={() => setHelpOpen((open) => !open)}
                  onKeyDown={handleHelpKeyDown}
                >
                  ?
                </button>
              </span>
            }
            options={roundingOptions}
            value={value.rounding}
            onChange={handleRoundingChange}
            hint={helpOpen ? BANKERS_ROUNDING_HELP : undefined}
            error={roundingOutOfRange ? OUT_OF_RANGE_ERROR : null}
          />
        )}
        {showNegative && (
          <Select
            id={`${baseId}-negative-convention`}
            label="Negatives convention"
            options={negativeOptions}
            value={value.negative_convention}
            onChange={handleNegativeChange}
            error={negativeOutOfRange ? OUT_OF_RANGE_ERROR : null}
          />
        )}
      </div>
    </fieldset>
  );
}

/**
 * Number-formatting selector (precision dp, rounding mode, negative-display convention) composed
 * from the shared `Select`. Emits partial patches only — no formatting or rounding is computed here.
 *
 * `onChange` should be `useCallback`-stable and `options` referentially stable at the parent for
 * `React.memo` to be effective. `disabled` (read-only display) is a presentation concern only;
 * the server-side RBAC check remains the authoritative gate on who may alter precision settings.
 */
export const PrecisionSelect = memo(PrecisionSelectBase);
