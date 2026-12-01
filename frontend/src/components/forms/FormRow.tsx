import { cloneElement, isValidElement, useMemo } from 'react';
import type { ReactElement, ReactNode } from 'react';

// SECURITY: an id containing whitespace, quotes or angle brackets splits into extra
// tokens once interpolated into `for` / `aria-describedby`, silently breaking the chain.
const HTML_ID_PATTERN = /^[A-Za-z][A-Za-z0-9_-]*$/;

interface ChildWiringProps {
  id?: unknown;
  'aria-describedby'?: unknown;
  'data-manages-wiring'?: unknown;
}

function warnDev(message: string): void {
  if (typeof process !== 'undefined' && process.env?.NODE_ENV === 'production') {
    return;
  }
  console.warn(`[FormRow] ${message}`);
}

export interface FormRowProps {
  /** DOM id of the nested control; also the base for the `-hint` / `-error` describedby ids. */
  id: string;
  label: ReactNode;
  hint?: ReactNode;
  error?: ReactNode;
  required?: boolean;
  /** `inline` gives a two-column label/control grid at >=768px; `stacked` is always single column. */
  orientation?: 'stacked' | 'inline';
  children: ReactElement;
}

/**
 * Labelled field row that guarantees identical label/hint/error wiring at every usage site.
 *
 * Derives `${id}-hint` / `${id}-error` and forwards `id`, `aria-describedby` and `aria-invalid`
 * to the nested control. A child setting `data-manages-wiring` is left untouched — in that case
 * `id` is used only for the label's `for` and must match the id the child renders itself.
 *
 * @security `label`, `hint` and `error` render as text-only ReactNodes and must come from the
 * client validation module (`features/report-config/validation`). Never pass a raw backend
 * payload — `Response.text()`, an unredacted `detail` field or an `Error.stack` would be both
 * rendered and announced verbatim by `role="alert"`.
 */
export function FormRow({
  id,
  label,
  hint,
  error,
  required = false,
  orientation = 'stacked',
  children,
}: FormRowProps) {
  const childProps = (isValidElement(children) ? children.props : {}) as ChildWiringProps;
  const managesWiring = Boolean(childProps['data-manages-wiring']);
  // An explicit child id wins so the label's `for` targets the node that actually renders.
  const controlId = typeof childProps.id === 'string' ? childProps.id : id;
  const childDescribedBy =
    typeof childProps['aria-describedby'] === 'string' ? childProps['aria-describedby'] : undefined;

  const hintId = `${controlId}-hint`;
  const errorId = `${controlId}-error`;

  const describedBy = useMemo(() => {
    // Only ids of nodes that will actually be mounted may be referenced (WCAG SC 4.1.2).
    const tokens = [childDescribedBy, hint ? hintId : undefined, error ? errorId : undefined];
    const deduped = Array.from(
      new Set(tokens.flatMap((token) => (token ? token.trim().split(/\s+/) : []))),
    );
    return deduped.length > 0 ? deduped.join(' ') : undefined;
  }, [childDescribedBy, error, errorId, hint, hintId]);

  if (!HTML_ID_PATTERN.test(controlId)) {
    warnDev(`"${controlId}" is not a valid HTML id; label and describedby wiring were skipped.`);
    return <div className="forms-form-row">{children}</div>;
  }

  if (!isValidElement(children)) {
    warnDev('expected a single React element child; the control was left unwired.');
    return (
      <div
        className={`forms-form-row${orientation === 'inline' ? ' forms-form-row--inline' : ''}`}
      >
        <label className="forms-form-row__label" htmlFor={controlId}>
          {label}
        </label>
        <div className="forms-form-row__control">{children}</div>
      </div>
    );
  }

  const control = managesWiring
    ? children
    : cloneElement(children, {
        id: controlId,
        'aria-describedby': describedBy,
        'aria-invalid': error ? true : undefined,
      });

  const rowClasses = [
    'forms-form-row',
    orientation === 'inline' ? 'forms-form-row--inline' : null,
    error ? 'forms-form-row--error' : null,
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={rowClasses}>
      <label className="forms-form-row__label" htmlFor={controlId}>
        {label}
        {required && (
          <span className="forms-form-row__required">
            {' '}
            (required)
            <span className="forms-form-row__required-asterisk" aria-hidden="true">
              *
            </span>
          </span>
        )}
      </label>

      <div className="forms-form-row__control">{control}</div>

      {hint && (
        // Stays in flow next to an error: a node hidden from assistive tech cannot be read
        // back through the describedby chain that still points at it.
        <p id={hintId} className="forms-form-row__hint">
          {hint}
        </p>
      )}

      {error && (
        // Mounted, never text-swapped in place, so the message is announced on appearance.
        <p id={errorId} className="forms-form-row__error" role="alert">
          <AlertTriangleIcon />
          {error}
        </p>
      )}
    </div>
  );
}

function AlertTriangleIcon() {
  return (
    <svg
      className="forms-form-row__error-icon"
      aria-hidden="true"
      focusable="false"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z" />
      <line x1="12" y1="9" x2="12" y2="13" />
      <line x1="12" y1="17" x2="12.01" y2="17" />
    </svg>
  );
}
