import { useEffect, useRef, useState } from 'react';
import type {
  ChangeEvent,
  CSSProperties,
  FocusEvent,
  KeyboardEvent,
  ReactElement,
  ReactNode,
} from 'react';
import { FormRow } from './FormRow';

type NumericPrecision = 0 | 1 | 2 | 3 | 4;
type NegativeMode = 'allow' | 'deny' | 'parentheses';

/**
 * Controlled decimal input whose client-side rules mirror the backend precision
 * contract (max 4 dp for rates/ratios, 2 for currency), so a precision violation
 * is reported in the same frame it is typed instead of on a 422 round-trip.
 *
 * Parent integration invariants:
 *  1. `onChange` only ever receives a validated canonical decimal string or
 *     `null`. Half-typed text (`"12."`, `"-"`) and rejected values never reach
 *     the parameter store.
 *  2. The string is propagated verbatim — never a `parseFloat`/`toFixed` result.
 *     All arithmetic, rounding and precision application stay in Module A.
 *  3. This field does not compute, format magnitudes, or call the API.
 *  4. A cleared field always emits `null`, required or not: the store must never
 *     hold a figure the input no longer displays.
 */
export interface NumberFieldProps {
  /** DOM id for label pairing; also the base of the `-hint` / `-suffix` / `-error` describedby ids. */
  id: string;
  label: ReactNode;
  value: string | number | null;
  onChange: (value: string | null) => void;
  /** Maximum fraction digits accepted; the spec ceiling is 4. */
  precision?: NumericPrecision;
  /** Inclusive lower bound. */
  min?: number;
  /** Inclusive upper bound. */
  max?: number;
  /** Authoritative message from the parent/validator; shown when the field itself is clean. */
  error?: string | null;
  hint?: string;
  /** Unit adornment rendered inside the field's own border (`%`, `dp`, `years`). */
  suffix?: string;
  required?: boolean;
  disabled?: boolean;
  placeholder?: string;
  /** When false, an empty value is treated as a required-field violation. Defaults to true. */
  allowEmpty?: boolean;
  /** `deny` rejects a leading minus; `parentheses` accepts accounting negatives (`(1,234.56)`). */
  negativeMode?: NegativeMode;
}

/** Mirrors `HTML_ID_PATTERN` in FormRow: a non-conforming id drops the label wiring there. */
const DOM_ID_PATTERN = /^[A-Za-z][A-Za-z0-9_-]*$/;

// Anchored, single-level patterns only: none can backtrack super-linearly on
// adversarial paste input (CWE-1333). `1` + 5000 commas, or 1000 nested
// parentheses, each cost one linear pass followed by one rejection.
const WHITESPACE_RE = /[\s\u00A0]/g;
const PARENTHESES_RE = /^\(([^()]*)\)$/;
const CURRENCY_RE = /[$€£¥]/g;
const GROUPED_RE = /^-?\d{1,3}(?:,\d{3})+(?:\.\d+)?$/;
const DECIMAL_COMMA_RE = /^-?\d+(?:,\d+)?$/;
const THOUSANDS_RE = /,/g;
const TRAILING_SEPARATOR_RE = /^-?\d*\.$/;

/** Announcements are coalesced so a held arrow key does not fire one per repeat. */
const ANNOUNCE_DEBOUNCE_MS = 300;

const REQUIRED_MESSAGE = 'This field is required.';
const INVALID_NUMBER_MESSAGE = 'Enter a valid number.';
const NEGATIVE_DENIED_MESSAGE = 'Negative values are not allowed for this field.';
const PARENTHESIS_EXAMPLE = 'Negative values may be entered as (1,234.56) or -1234.56.';

const VISUALLY_HIDDEN: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

// Input -> suffix spacing comes from the suffix's own margin, not a flex `gap`,
// so the 8px figure stays the single declared value.
const FIELD_BASE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-raised)',
  // --color-border (#D1D5DB) sits under the 3:1 floor for a control's own
  // boundary (SC 1.4.11); ink-muted matches the border choice made in Button.
  border: '1.5px solid var(--color-ink-muted)',
  borderRadius: 'var(--radius-md)',
  boxSizing: 'border-box',
  display: 'flex',
  // Wrap instead of overflowing when a long unit ("years") meets a narrow
  // column: the wrapper grows, the 44px input never shrinks. Inline styles
  // cannot carry a media query, so wrap is the always-on equivalent.
  flexWrap: 'wrap',
  minHeight: 'var(--touch-target)',
  paddingInline: 'var(--space-3)',
  transition: 'border-color var(--transition-fast), box-shadow var(--transition-fast)',
};

const FIELD_ERROR: CSSProperties = {
  borderColor: 'var(--color-danger)',
  boxShadow: '0 0 0 3px rgba(185, 28, 28, 0.1)',
  // No transition on the error appearance: severity must land in the same frame
  // as the keystroke. The return to neutral keeps the base transition (Peak-End).
  transition: 'none',
};

const FIELD_DISABLED: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  borderColor: 'var(--color-disabled-border)',
  cursor: 'not-allowed',
};

const FIELD_PRESSED: CSSProperties = { borderColor: 'var(--color-ink)' };

const FIELD_HOVER: CSSProperties = {
  background: 'var(--color-surface-hover)',
  borderColor: 'var(--color-ink)',
};

const FIELD_FOCUS: CSSProperties = {
  borderColor: 'var(--color-primary)',
  boxShadow: 'var(--focus-ring)',
};

const INPUT_BASE: CSSProperties = {
  background: 'transparent',
  border: 'none',
  // Legitimate `outline: none`: the wrapper owns a two-layer focus ring that is
  // rendered on every keyboard focus, so focus is never left unmarked.
  color: 'var(--color-ink)',
  flex: 1,
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-base)',
  fontWeight: 'var(--font-normal)',
  fontVariantNumeric: 'tabular-nums',
  lineHeight: 'var(--leading-tight)',
  minHeight: 0,
  minWidth: 0,
  outline: 'none',
  paddingBlock: 'var(--space-2)',
};

const INPUT_DISABLED: CSSProperties = {
  color: 'var(--color-ink-muted)',
  cursor: 'not-allowed',
};

const SUFFIX_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  flexShrink: 0,
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-medium)',
  marginLeft: 'var(--space-2)',
  // Decorative in the visual layer only — the accessible copy lives in the
  // sibling `-suffix` node — so it must not steal pointer or selection inside
  // the input's hit area.
  pointerEvents: 'none',
  userSelect: 'none',
};

function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

/** jsdom lacks `:focus-visible`; assume visible focus rather than losing the ring. */
function isFocusVisible(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  try {
    return target.matches(':focus-visible');
  } catch {
    return true;
  }
}

const PATTERN_CACHE = new Map<number, RegExp>();

/**
 * Canonical decimal pattern for `precision`, built once per value. `precision`
 * is clamped to the 0–4 contract before interpolation, so no caller can widen
 * the accepted format or produce a malformed dynamic regex.
 */
function canonicalPattern(precision: number): RegExp {
  const clamped = clampPrecision(precision);
  const cached = PATTERN_CACHE.get(clamped);
  if (cached) return cached;
  const pattern = clamped === 0 ? /^-?\d+$/ : new RegExp(`^-?\\d+(?:\\.\\d{1,${clamped}})?$`);
  PATTERN_CACHE.set(clamped, pattern);
  return pattern;
}

function clampPrecision(precision: number): number {
  const numeric = Number(precision);
  if (!Number.isFinite(numeric)) return 4;
  return Math.max(0, Math.min(4, Math.trunc(numeric)));
}

/** Strips characters that would break a space-separated `aria-describedby` token. */
function sanitizeDomId(raw: string): string {
  const value = typeof raw === 'string' ? raw : '';
  if (DOM_ID_PATTERN.test(value)) return value;
  return `nf-${value.replace(/[^A-Za-z0-9_-]/g, '')}`.slice(0, 64);
}

/**
 * Absorbs locale and accounting formatting into the canonical shape the pattern
 * expects: trims spaces/nbsp, unwraps a single level of parentheses into a
 * leading minus, drops currency glyphs and grouped thousands, and reads a
 * decimal comma as a decimal point. Text it cannot normalize is left untouched
 * for the canonical pattern to reject — never silently repaired.
 */
function normalizeNumeric(raw: string, negativeMode: NegativeMode): string {
  let text = raw.trim().replace(WHITESPACE_RE, '');
  if (negativeMode === 'parentheses' && PARENTHESES_RE.test(text)) {
    text = `-${text.slice(1, -1).replace(WHITESPACE_RE, '')}`;
  }
  text = text.replace(CURRENCY_RE, '');
  if (text.startsWith('+')) text = text.slice(1);
  // Grouped thousands are stripped only when unambiguously grouped, so the
  // European decimal comma in "1,5" cannot be mangled into "15".
  if (GROUPED_RE.test(text)) text = text.replace(THOUSANDS_RE, '');
  if (DECIMAL_COMMA_RE.test(text)) text = text.replace(',', '.');
  return text;
}

/** Reverses the blur-time accounting display (`(1,234.56)` -> `-1,234.56`). */
function unwrapParentheses(text: string): string {
  return PARENTHESES_RE.test(text) ? `-${text.slice(1, -1)}` : text;
}

/** True for text that is mid-typed rather than wrong, so no error is shown yet. */
function isPartialInput(text: string): boolean {
  return text === '-' || TRAILING_SEPARATOR_RE.test(text);
}

interface ValidationRules {
  precision: number;
  required: boolean;
  negativeMode: NegativeMode;
  unit?: string;
  min?: number;
  max?: number;
}

function precisionMessage(precision: number): string {
  const digit = precision === 1 ? 'place' : 'places';
  return `At most ${precision} decimal ${digit} are allowed.`;
}

function boundMessage(bound: number, unit: string | undefined, isMin: boolean): string {
  const compare = isMin ? 'or more' : 'or less';
  return `Value must be ${bound} ${compare}${unit ? ` ${unit}` : ''}.`;
}

/**
 * Verdict for an already-normalized string: a message, or null when acceptable.
 * Ordered cheapest-first, and `Number()` is only reached after the canonical
 * pattern has passed — so `1e999`, `0x1F` and `12abc` can never influence a
 * bound comparison (CWE-704).
 */
function validateNormalized(text: string, rules: ValidationRules): string | null {
  if (text === '') return rules.required ? REQUIRED_MESSAGE : null;

  if (!canonicalPattern(rules.precision).test(text)) {
    const separator = Math.max(text.lastIndexOf('.'), text.lastIndexOf(','));
    if (separator >= 0 && text.length - separator - 1 > rules.precision) {
      return precisionMessage(rules.precision);
    }
    return INVALID_NUMBER_MESSAGE;
  }

  if (rules.negativeMode === 'deny' && text.startsWith('-')) return NEGATIVE_DENIED_MESSAGE;

  const numeric = Number(text);
  if (!Number.isFinite(numeric)) return INVALID_NUMBER_MESSAGE;

  const { min, max, unit } = rules;
  if (typeof min === 'number' && Number.isFinite(min) && numeric < min) {
    return boundMessage(min, unit, true);
  }
  if (typeof max === 'number' && Number.isFinite(max) && numeric > max) {
    return boundMessage(max, unit, false);
  }
  return null;
}

/** Integer-scaled value of a canonical string (5.25 at p=2 -> 525). Null when invalid. */
function toScaled(text: string, precision: number): number | null {
  if (!canonicalPattern(precision).test(text)) return null;
  const negative = text.startsWith('-');
  const unsigned = negative ? text.slice(1) : text;
  const dot = unsigned.indexOf('.');
  const intPart = dot === -1 ? unsigned : unsigned.slice(0, dot);
  const fracPart = dot === -1 ? '' : unsigned.slice(dot + 1);
  const scaled = Number(intPart) * 10 ** precision + Number(fracPart.padEnd(precision, '0'));
  if (!Number.isFinite(scaled)) return null;
  return negative ? -scaled : scaled;
}

/** Canonical string for an integer-scaled value; the inverse of `toScaled`. */
function fromScaled(scaled: number, precision: number): string {
  const rounded = Math.round(scaled);
  const magnitude = Math.abs(rounded);
  const whole = Math.floor(magnitude / 10 ** precision);
  const fraction = magnitude % 10 ** precision;
  const sign = rounded < 0 && magnitude > 0 ? '-' : '';
  if (precision === 0 || fraction === 0) return `${sign}${whole}`;
  let digits = String(fraction).padStart(precision, '0');
  // Below the contract ceiling trailing zeros carry no information; at the 4-dp
  // ceiling they are preserved so a rate never silently loses precision.
  if (precision < 4) digits = digits.replace(/0+$/, '');
  if (digits === '') return `${sign}${whole}`;
  return `${sign}${whole}.${digits}`;
}

/** Bound expressed in the same integer scale as `toScaled`; null when unusable. */
function scaledBound(bound: number | undefined, precision: number): number | null {
  if (typeof bound !== 'number' || !Number.isFinite(bound)) return null;
  return Math.round(bound * 10 ** precision);
}

function displayValueFor(value: string | number | null | undefined): string {
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : '';
  return typeof value === 'string' ? value : '';
}

/** Exact-string equality gates emissions; numeric equality gates prop re-sync. */
function numericallyEquivalent(a: string | null, b: string | null): boolean {
  if (a === b) return true;
  if (a === null || b === null) return false;
  const left = Number(a);
  const right = Number(b);
  return Number.isFinite(left) && Number.isFinite(right) && left === right;
}

/**
 * Canonical numeric field for every numeric parameter surface (wizard
 * formatting step, template editor, precision/retention admin editors, audit
 * bounds). Label/hint/error chrome and their ids come from `FormRow`; this
 * component owns the input, the unit adornment, the in-frame precision feedback
 * and keyboard stepping, and declares `data-manages-wiring` so it can extend the
 * describedby chain with its own `-suffix` unit description.
 *
 * `type="text"` + `inputMode="decimal"` is deliberate: native `type="number"`
 * steppers are sub-44px targets, scroll-hijack the page, and disagree across
 * browsers on locale and exponent syntax.
 */
export function NumberField({
  id,
  label,
  value,
  onChange,
  precision = 4,
  min,
  max,
  error = null,
  hint,
  suffix,
  required = false,
  disabled = false,
  placeholder,
  allowEmpty = true,
  negativeMode = 'allow',
}: NumberFieldProps): ReactElement {
  const clampedPrecision = clampPrecision(precision);
  const enforceRequired = required || allowEmpty === false;
  const inputId = sanitizeDomId(id);
  const hintId = `${inputId}-hint`;
  const suffixId = `${inputId}-suffix`;
  const errorId = `${inputId}-error`;

  const [draft, setDraft] = useState<string>(() => displayValueFor(value));
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [touched, setTouched] = useState(false);
  const [announcement, setAnnouncement] = useState('');
  const [hovered, setHovered] = useState(false);
  const [pressed, setPressed] = useState(false);
  const [focusVisible, setFocusVisible] = useState(false);
  const lastEmittedRef = useRef<string | null>(
    typeof value === 'number' && !Number.isFinite(value)
      ? null
      : displayValueFor(value) || null,
  );
  const announceTimerRef = useRef<number | null>(null);

  // A parent reset (step reset, template load, clear-all) must reach the visible
  // text; the field's own emission is skipped by numeric comparison so the user's
  // verbatim text ("5.50") is never overwritten mid-edit by its own round-trip.
  useEffect(() => {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      lastEmittedRef.current = null;
      setDraft('');
      setFieldError(INVALID_NUMBER_MESSAGE);
      return;
    }
    const incoming = displayValueFor(value) || null;
    if (numericallyEquivalent(incoming, lastEmittedRef.current)) return;
    lastEmittedRef.current = incoming;
    setDraft(incoming ?? '');
    setFieldError(null);
  }, [value]);

  useEffect(
    () => () => {
      if (announceTimerRef.current !== null && typeof window !== 'undefined') {
        window.clearTimeout(announceTimerRef.current);
        announceTimerRef.current = null;
      }
    },
    [],
  );

  const rules: ValidationRules = {
    precision: clampedPrecision,
    required: enforceRequired,
    negativeMode,
    unit: suffix,
    min,
    max,
  };

  const resolvedError = fieldError ?? error ?? null;

  const commit = (canonical: string): void => {
    if (lastEmittedRef.current === canonical) return;
    lastEmittedRef.current = canonical;
    onChange(canonical);
  };

  const clearEmission = (): void => {
    if (lastEmittedRef.current === null) return;
    lastEmittedRef.current = null;
    onChange(null);
  };

  const queueAnnouncement = (text: string): void => {
    if (typeof window === 'undefined' || typeof window.setTimeout !== 'function') {
      setAnnouncement(text);
      return;
    }
    if (announceTimerRef.current !== null) window.clearTimeout(announceTimerRef.current);
    announceTimerRef.current = window.setTimeout(() => {
      announceTimerRef.current = null;
      setAnnouncement(text);
    }, ANNOUNCE_DEBOUNCE_MS);
  };

  const handleChange = (event: ChangeEvent<HTMLInputElement>): void => {
    const raw = event.target.value;
    setDraft(raw);

    const normalized = normalizeNumeric(raw, negativeMode);
    if (isPartialInput(normalized)) {
      setFieldError(null);
      return;
    }

    if (normalized === '') {
      // Emitted even when required, so the store cannot keep a figure the input
      // no longer shows. The required message waits for blur (Nielsen #5) — a
      // submit-time parent `error` covers the attempt-to-continue case.
      setFieldError(enforceRequired && touched ? REQUIRED_MESSAGE : null);
      clearEmission();
      return;
    }

    const message = validateNormalized(normalized, rules);
    if (message !== null) {
      setFieldError(message);
      return;
    }
    setFieldError(null);
    commit(normalized);
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>): void => {
    if (disabled) return;
    if (event.key !== 'ArrowUp' && event.key !== 'ArrowDown') return;
    if (event.ctrlKey || event.metaKey || event.altKey) return;

    // Stepping is integer arithmetic on the scaled value: float addition would
    // reintroduce exactly the representation drift this field keeps out.
    event.preventDefault();
    const direction = event.key === 'ArrowUp' ? 1 : -1;
    const stepUnits = event.shiftKey ? 10 : 1;
    const lower = scaledBound(min, clampedPrecision);
    const upper = scaledBound(max, clampedPrecision);
    const current = toScaled(normalizeNumeric(draft, negativeMode), clampedPrecision);
    let next = (current ?? lower ?? 0) + direction * stepUnits;
    if (lower !== null) next = Math.max(next, lower);
    if (upper !== null) next = Math.min(next, upper);

    const stepped = fromScaled(next, clampedPrecision);
    setDraft(stepped);
    setFieldError(null);
    commit(stepped);
    queueAnnouncement(stepped);
  };

  const handleFocus = (event: FocusEvent<HTMLInputElement>): void => {
    setFocusVisible(isFocusVisible(event.currentTarget));
    // Editing always happens on the raw value; the parenthetical form is a
    // reading format applied on blur, never something to type against.
    const unwrapped = negativeMode === 'parentheses' ? unwrapParentheses(draft) : draft;
    if (unwrapped !== draft) setDraft(unwrapped);
  };

  const handleBlur = (): void => {
    setHovered(false);
    setPressed(false);
    setFocusVisible(false);
    setTouched(true);

    const normalized = normalizeNumeric(draft, negativeMode);
    const settled = normalized.endsWith('.') ? normalized.slice(0, -1) : normalized;

    if (settled === '-') {
      setFieldError(negativeMode === 'deny' ? NEGATIVE_DENIED_MESSAGE : REQUIRED_MESSAGE);
      return;
    }

    if (settled === '') {
      setDraft('');
      setFieldError(enforceRequired ? REQUIRED_MESSAGE : null);
      clearEmission();
      return;
    }

    const message = validateNormalized(settled, rules);
    setFieldError(message);
    if (message !== null) return;

    commit(settled);
    const display =
      negativeMode === 'parentheses' && settled.startsWith('-')
        ? `(${settled.slice(1)})`
        : settled;
    if (display !== draft) setDraft(display);
  };

  const wrapperStyle: CSSProperties = { ...FIELD_BASE };
  if (!disabled) {
    if (focusVisible) Object.assign(wrapperStyle, FIELD_FOCUS);
    if (pressed) Object.assign(wrapperStyle, FIELD_PRESSED);
    else if (hovered) Object.assign(wrapperStyle, FIELD_HOVER);
  }
  if (resolvedError) Object.assign(wrapperStyle, FIELD_ERROR);
  if (disabled) Object.assign(wrapperStyle, FIELD_DISABLED);

  // hint -> suffix -> error: the error is read last, so it is the freshest
  // context, and every token names a node that is actually mounted.
  const describedBy =
    [hint ? hintId : null, suffix ? suffixId : null, resolvedError ? errorId : null]
      .filter(Boolean)
      .join(' ') || undefined;

  const rangeText =
    typeof min === 'number' && Number.isFinite(min)
      ? typeof max === 'number' && Number.isFinite(max)
        ? `Range: ${min} – ${max}.`
        : `Minimum: ${min}.`
      : typeof max === 'number' && Number.isFinite(max)
        ? `Maximum: ${max}.`
        : '';

  const unitDescription =
    [
      suffix ? `Unit: ${suffix}.` : '',
      precisionMessage(clampedPrecision),
      rangeText,
      negativeMode === 'parentheses' ? PARENTHESIS_EXAMPLE : '',
    ]
      .filter(Boolean)
      .join(' ');

  return (
    <FormRow error={resolvedError} hint={hint} id={inputId} label={label} required={required}>
      <div
        className={cx(
          'number-field',
          resolvedError && 'number-field--error',
          disabled && 'number-field--disabled',
          required && 'number-field--required',
        )}
        data-manages-wiring=""
        style={wrapperStyle}
      >
        <input
          aria-describedby={describedBy}
          aria-invalid={resolvedError ? true : undefined}
          aria-required={required ? true : undefined}
          autoComplete="off"
          className="number-field__input"
          disabled={disabled}
          id={inputId}
          inputMode="decimal"
          placeholder={placeholder}
          spellCheck={false}
          style={disabled ? { ...INPUT_BASE, ...INPUT_DISABLED } : INPUT_BASE}
          type="text"
          value={draft}
          onBlur={handleBlur}
          onFocus={handleFocus}
          onChange={handleChange}
          onKeyDown={handleKeyDown}
          onPointerCancel={() => setPressed(false)}
          onPointerDown={() => {
            if (!disabled) setPressed(true);
          }}
          onPointerEnter={(event) => {
            // pointerType guard reproduces `@media (hover: hover)` so a tap on a
            // touchscreen cannot leave the field stuck in its hover state.
            if (!disabled && event.pointerType !== 'touch') setHovered(true);
          }}
          onPointerLeave={() => {
            setHovered(false);
            setPressed(false);
          }}
          onPointerUp={() => setPressed(false)}
        />

        {suffix && (
          <span aria-hidden="true" className="number-field__suffix" style={SUFFIX_STYLE}>
            {suffix}
          </span>
        )}

        {/* The visible adornment is hidden from assistive tech and duplicated here
            with its full unit/precision context, so it is read once, completely. */}
        {suffix && (
          <span
            className="visually-hidden number-field__unit-description"
            id={suffixId}
            style={VISUALLY_HIDDEN}
          >
            {unitDescription}
          </span>
        )}

        <span
          aria-atomic="true"
          aria-live="polite"
          className="visually-hidden number-field__announcement"
          role="status"
          style={VISUALLY_HIDDEN}
        >
          {announcement}
        </span>
      </div>
    </FormRow>
  );
}
