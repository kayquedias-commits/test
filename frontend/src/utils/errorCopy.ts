/**
 * Single source of truth for user-facing error copy.
 *
 * Translates the backend's RFC 7807 `error_code` taxonomy (and HTTP status
 * classes when no code is present) into humanized, solution-oriented strings.
 * Every surface that can fail — toasts, ErrorBoundary, ExportMenu degradation,
 * the 408 timeout notice, the 429 peak-load banner, audit exports — renders
 * through this module so terminology never drifts.
 *
 * SECURITY CONTRACT: all returned strings are HTML-safe plain text containing
 * no markup and no server-supplied text. Consumers MUST render them via JSX
 * text children / `textContent` only — never `dangerouslySetInnerHTML`,
 * `innerHTML`, `v-html` or `document.write`. Server `title`/`detail`/`message`
 * bodies are deliberately never read.
 *
 * This module imports types only — never the API client (which imports this
 * file); the dependency graph stays acyclic.
 */

import type { ErrorCode, ProblemDetails } from '@/types/api';

/**
 * Structural shape of the client's `ApiError` plus the raw wire shape. Kept
 * local so this file does not depend on `utils/apiClient`.
 */
interface ApiErrorLike {
  status?: number;
  errorCode?: ErrorCode | string;
  correlationId?: string | null;
  retryAfter?: number | null;
  message?: string;
  detail?: string;
}

/** Humanized error message ready for direct rendering. */
export interface ErrorCopy {
  /** Headline: what went wrong, stated without blame or jargon. */
  title: string;
  /** One-sentence explanation; ends with a reassuring note where one applies. */
  detail: string;
  /** Ordered resolution path, 1–3 items; never empty. */
  nextSteps: string[];
  /** Whether re-submitting can plausibly succeed — gates the Retry affordance. */
  retryable: boolean;
}

/**
 * ExportMenu's degradation notice. Asserted byte-for-byte by `client.test.ts`
 * and `ExportMenu.test.tsx`; the separator is an em dash (U+2014), not a hyphen.
 */
export const PDF_DEGRADED_MESSAGE =
  'PDF export unavailable — you can still view and download CSV/Excel';

/** Opaque tokens only (UUIDv4/ULID). Anything else is dropped, never displayed. */
const CORRELATION_ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/;

/** Server error codes are SCREAMING_SNAKE; anything else is not safe to echo. */
const DISPLAYABLE_CODE_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;

/**
 * Copy for every declared `ErrorCode`. Typing this as `Record<ErrorCode, ErrorCopy>`
 * makes the mapping a compile-time gate: a new code in `types/api.ts` without a
 * copy entry fails the build instead of surfacing a raw code to the user.
 */
const COPY_BY_CODE: Record<ErrorCode, ErrorCopy> = {
  VALIDATION_FAILED: {
    title: 'Some inputs need attention',
    detail: 'The report request was not accepted because some of the values you entered need to be corrected.',
    nextSteps: [
      'Review the fields highlighted in the form and correct the values marked.',
      "Check the 'Period End' date — it must be on or after the 'Period Start' date.",
    ],
    retryable: false,
  },
  INVALID_DATE_RANGE: {
    title: 'The selected period is not valid',
    detail: 'The period you selected falls outside the bounds allowed by the fiscal calendar configured for your jurisdiction.',
    nextSteps: [
      'Check the fiscal period boundaries configured for your jurisdiction.',
      'Choose a period within the allowed range and submit again.',
    ],
    retryable: false,
  },
  EMPTY_RESULT: {
    title: 'No records match these filters',
    detail: 'No financial records match the selected period and filters, so the report contains zero-value rows.',
    nextSteps: [
      'Widen the period or remove some filters, then generate again.',
      'Confirm the entity and account range you selected.',
    ],
    retryable: false,
  },
  PRECISION_OVERFLOW: {
    title: 'Figures exceed the supported precision',
    detail: 'The calculation produced values beyond the precision this report type supports, so the report was not completed.',
    nextSteps: [
      'Narrow the period or filters and generate again.',
      'If this persists, contact your administrator with the reference code.',
    ],
    retryable: false,
  },
  INSUFFICIENT_PERMISSION: {
    title: "You don't have permission for this action",
    detail: 'Your role does not include the capability this action requires.',
    nextSteps: ['Ask your administrator to review the access you need for this report.'],
    retryable: false,
  },
  SEGREGATION_OF_DUTIES: {
    title: 'Separation-of-duties rule applies',
    detail: 'The user who generated this report cannot approve it. A different reviewer is required.',
    nextSteps: ['Request review from a different approver.'],
    retryable: false,
  },
  REPORT_SEALED: {
    title: 'This report is sealed',
    detail: 'Approved reports are immutable and can no longer be changed.',
    nextSteps: ['Request a new version from the report owner if a change is needed.'],
    retryable: false,
  },
  CONCURRENT_GENERATION_CONFLICT: {
    title: 'A report for this entity and period is being generated',
    detail: 'Only one report is generated at a time for the same entity and period, so your request waits with it.',
    nextSteps: ['You will be notified when the report is ready — no action needed.'],
    retryable: false,
  },
  IDEMPOTENCY_CONFLICT: {
    title: 'The request parameters changed',
    detail: 'The parameters changed since this request was first submitted, so the new version was not processed.',
    nextSteps: ['Submit a new report request with the updated parameters.'],
    retryable: false,
  },
  SOURCE_UNAVAILABLE: {
    title: 'Financial data source unavailable',
    detail: 'The financial data source could not be reached, so this report was not generated. Previously generated reports remain viewable.',
    nextSteps: [
      'Try again in a few minutes.',
      'If this persists, contact IT Support with the reference code.',
    ],
    retryable: true,
  },
  PARTIAL_DATA_INCOMPLETE: {
    title: 'Some financial data is incomplete',
    detail: 'The data source returned incomplete figures, so this report was not saved. Previously generated reports remain viewable.',
    nextSteps: [
      'Try again in a few minutes.',
      'If this persists, contact IT Support with the reference code.',
    ],
    retryable: true,
  },
  PDF_SERVICE_UNAVAILABLE: {
    title: 'PDF export unavailable',
    detail: PDF_DEGRADED_MESSAGE,
    nextSteps: ['Choose CSV or Excel in the export menu instead.', 'Try the PDF export again later.'],
    retryable: true,
  },
  RATE_LIMITED: {
    title: 'System processing peak load',
    detail: 'Many reports are being generated at once. Your request is queued — no action needed.',
    nextSteps: ['Wait for the time shown, then check on the report.', 'You do not need to submit the request again.'],
    retryable: true,
  },
  TIMEOUT: {
    title: 'Generation timed out',
    detail: 'The report generation timed out; no partial report was saved.',
    nextSteps: ['Try again — your report parameters are saved.'],
    retryable: true,
  },
  AUDIT_STORE_UNAVAILABLE: {
    title: 'Audit records are temporarily unavailable',
    detail: 'This action could not be recorded in the audit trail, so it was not completed.',
    nextSteps: [
      'Try again in a few minutes.',
      'If this persists, contact IT Support with the reference code.',
    ],
    retryable: true,
  },
  NOT_FOUND: {
    title: "We couldn't find that item",
    detail: 'The report or record you requested may have been removed, or the link may be out of date.',
    nextSteps: ['Return to report history and open the report from there.'],
    retryable: false,
  },
  UNAUTHORIZED: {
    title: 'Your session expired',
    detail: 'Sign in again to resume — your report parameters are saved.',
    nextSteps: ['Sign in again to continue where you left off.'],
    retryable: false,
  },
  // Placeholder only: an `'UNKNOWN'` code on the wire falls through to the
  // status-class lookup below, which can say more than this generic entry.
  UNKNOWN: {
    title: 'Something went wrong',
    detail: 'Something went wrong while processing your request.',
    nextSteps: ['Try again, or contact IT Support with the reference code.'],
    retryable: false,
  },
};

const GENERIC_CLIENT_ERROR: ErrorCopy = {
  title: 'We could not complete that request',
  detail: 'The request was rejected before it could be completed.',
  nextSteps: [
    'Check your selections and try again.',
    'If this persists, contact IT Support with the reference code.',
  ],
  retryable: false,
};

const SERVER_ERROR: ErrorCopy = {
  title: 'Unexpected server error',
  detail: 'The server encountered an unexpected error while processing your request. This is not caused by anything you entered.',
  nextSteps: [
    'Try again in a few minutes.',
    'Include the reference code when contacting IT Support.',
  ],
  retryable: true,
};

const NETWORK_ERROR: ErrorCopy = {
  title: 'Network connection lost',
  detail: 'The connection to the server was lost, so the request may not have completed.',
  nextSteps: ['Check your connection and try again — your report parameters are saved.'],
  retryable: true,
};

/**
 * Reads only the four safe scalar fields off an unknown thrown value.
 * `title`, `detail` and `message` are untrusted server text and are never read.
 */
function readWireFields(err: unknown): {
  status: number | undefined;
  code: string | undefined;
  correlationId: string | undefined;
} {
  if (typeof err !== 'object' || err === null) {
    return { status: undefined, code: undefined, correlationId: undefined };
  }
  const source = err as Partial<ProblemDetails> & Partial<ApiErrorLike>;

  const rawStatus = source.status;
  const status = typeof rawStatus === 'number' && Number.isFinite(rawStatus) ? rawStatus : undefined;

  const rawCode = source.error_code ?? source.errorCode;
  const code = typeof rawCode === 'string' ? rawCode : undefined;

  const rawId = source.correlation_id ?? source.correlationId;
  const correlationId = typeof rawId === 'string' ? rawId : undefined;

  return { status, code, correlationId };
}

/** HTTP-status-class copy, used when no usable `error_code` is present. */
function copyForStatus(status: number | undefined): ErrorCopy {
  if (status === undefined) return NETWORK_ERROR;
  if (status === 401) return COPY_BY_CODE.UNAUTHORIZED;
  if (status === 403) return COPY_BY_CODE.INSUFFICIENT_PERMISSION;
  if (status === 408) return COPY_BY_CODE.TIMEOUT;
  if (status === 409) return COPY_BY_CODE.CONCURRENT_GENERATION_CONFLICT;
  if (status === 422) return COPY_BY_CODE.VALIDATION_FAILED;
  if (status === 429) return COPY_BY_CODE.RATE_LIMITED;
  if (status >= 500) return SERVER_ERROR;
  if (status >= 400) return GENERIC_CLIENT_ERROR;
  return NETWORK_ERROR;
}

/** Appends the ticket reference on its own line, and only for opaque token shapes. */
function withReference(base: ErrorCopy, correlationId: string | undefined): ErrorCopy {
  if (correlationId === undefined || !CORRELATION_ID_PATTERN.test(correlationId)) {
    return base;
  }
  return { ...base, detail: `${base.detail}\nReference: ${correlationId}` };
}

/**
 * Translates a wire error into `ErrorCopy`.
 *
 * Accepts the client's `ApiError` (camelCase), a raw `ProblemDetails`
 * (snake_case), or any thrown value — including primitives, `null` and
 * `Symbol`. Never throws, and never echoes server text, stack traces or
 * financial values into the result; only `status`, `error_code`,
 * `correlation_id` and (via the caller) `retry_after` are read, and only to
 * select or format static copy. The raw `retry_after` number stays on the
 * error object for the banner that renders the wait-time countdown.
 *
 * Render the result exclusively as text (`<p>{copy.detail}</p>`).
 */
export function describeError(err: ApiErrorLike | ProblemDetails | unknown): ErrorCopy {
  const { status, code, correlationId } = readWireFields(err);

  const known =
    code !== undefined &&
    code !== 'UNKNOWN' &&
    Object.prototype.hasOwnProperty.call(COPY_BY_CODE, code)
      ? COPY_BY_CODE[code as ErrorCode]
      : undefined;

  if (known) return withReference(known, correlationId);

  const base = copyForStatus(status);

  if (!code || !DISPLAYABLE_CODE_PATTERN.test(code)) return withReference(base, correlationId);

  return withReference(
    { ...base, title: `${base.title} (code ${code})` },
    correlationId,
  );
}
