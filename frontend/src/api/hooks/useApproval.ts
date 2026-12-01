/**
 * TanStack Query hooks for the approver workflow (§4.2): pending-review queue,
 * annotation thread, approve, and reject-with-feedback. This module owns cache
 * keys, staleness policy, the optimistic approve patch/rollback, and
 * invalidation; request construction, auth headers, idempotency keys, CSRF and
 * transport errors stay in `api/reports.ts` + apiClient.
 *
 * SECURITY CONTRACT (server is authoritative on permission):
 * - Approve's optimistic flip is a purely visual badge transition. It never
 *   enables a button, unlocks a field, or feeds a route guard: permission comes
 *   from JWT claims parsed at session-auth time, never from cache entries
 *   written here. A 401/403 rolls the badge back to its exact prior state.
 * - Annotation and rejection-feedback text travel as raw UTF-8 in the JSON
 *   body — never `encodeURIComponent`- or entity-encoded (double-encoding
 *   corrupts legitimate text such as `$5,000 < $10,000`), and only in length-
 *   capped form. On the read path every returned string (annotation text,
 *   author names) is untrusted and renderable as JSX text / `textContent` only
 *   — never `dangerouslySetInnerHTML`, `innerHTML` or `v-html` (CWE-79).
 * - Error copy comes exclusively from `errorCopy` static strings; raw server
 *   `title`/`detail`/`message` and role claims are never interpolated into a
 *   toast (CWE-209). Only the opaque `correlationId` accompanies the copy.
 * - `retry: false` on every mutation: a 429 must not auto-resubmit an approval.
 *   A malformed `reportId` short-circuits to a typed error before the wire trip
 *   so the hook cannot be used to probe report existence.
 * - Cache is memory-only. Invalidation is always targeted at
 *   `['reports', reportId]` and `['reports', 'pending']`; the broad
 *   `['reports']` wildcard is never issued, so Viewer/CFO aggregates survive.
 */

import { useCallback, useMemo } from 'react';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { QueryClient, QueryKey } from '@tanstack/react-query';

import {
  DEFAULT_PAGE_SIZE,
  annotateReport,
  approveReport,
  getReport,
  listReports,
  rejectReport,
  ValidationError,
} from '@/api/reports';
import { useReportStore } from '@/app/store';
import { toastBus } from '@/components/ui/Toast';
import type { Annotation, ApprovalState } from '@/types/report';
import { describeError } from '@/utils/errorCopy';
import type { ErrorCopy } from '@/utils/errorCopy';

/** Queue membership moves with other reviewers' decisions: 15 s fresh, no more. */
const PENDING_STALE_MS = 15 * 1000;
/** Return-to-queue from a report detail paints instantly for the rest of the session. */
const PENDING_GC_MS = 30 * 60 * 1000;
/** Annotation threads change only through this client's own appends. */
const ANNOTATION_STALE_MS = 60 * 1000;
/** Mirrors the server page cap in `api/reports.ts`; clamped here so the query key stays deterministic. */
const MAX_PENDING_PAGE_SIZE = 200;

/** Caps on approver free text — bounded before the wire trip, re-validated by the server. */
export const MAX_ANNOTATION_LENGTH = 500;
export const MAX_FEEDBACK_LENGTH = 2000;

/** Same opaque-identifier shape `api/reports.ts` accepts; checked here to avoid the wire trip. */
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * Canonical approval-workflow cache keys; nothing outside this file builds them.
 * `'pending'` is reserved as the first list segment under `'reports'`, and
 * report ids are opaque server-assigned tokens, so a detail-prefix invalidation
 * can never collide with the queue. Invalidating `['reports', reportId]` also
 * refreshes every sub-key of that artifact — annotations and any version-lineage
 * consumer keyed beneath it.
 */
export const approvalKeys = {
  pendingPrefix: ['reports', 'pending'] as const,
  pending: (params: { cursor: string | null; limit: number }) =>
    ['reports', 'pending', params.cursor, params.limit] as const,
  detail: (reportId: string) => ['reports', reportId] as const,
  annotations: (reportId: string) => ['reports', reportId, 'annotations'] as const,
};

/** Pending-queue page envelope, taken from the service signature (never re-declared). */
type PendingQueuePage = Awaited<ReturnType<typeof listReports>>['data'];
type PendingQueueItem = PendingQueuePage['items'][number];
/** Post-transition artifact returned by approve. */
type ApprovedReport = Awaited<ReturnType<typeof approveReport>>['data'];
/** Rejection outcome carrying the new revision-required version. */
type RejectWire = Awaited<ReturnType<typeof rejectReport>>['data'];

/** Finite, documented codes so each maps 1:1 to alert copy + tone (WCAG 4.1.3 pairing). */
export type ApprovalErrorCode =
  | 'SOD_VIOLATION'
  | 'FORBIDDEN'
  | 'SESSION_EXPIRED'
  | 'ALREADY_ACTED'
  | 'FEEDBACK_REQUIRED'
  | 'TEXT_TOO_LONG'
  | 'INVALID_IDENTIFIER'
  | 'RATE_LIMITED'
  | 'NETWORK'
  | 'UNKNOWN';

/**
 * Error surfaced to components: `errorCopy` display fields plus a code for
 * targeted UI, the opaque ticket reference, and the 429 wait time in seconds.
 */
export interface ApprovalError extends ErrorCopy {
  code: ApprovalErrorCode;
  /** Opaque token, safe to render; `undefined` when the wire carried none. */
  correlationId?: string;
  /** `Retry-After` seconds for the peak-load countdown; `undefined` otherwise. */
  retryAfterSeconds?: number;
}

/**
 * Concrete error thrown inside query/mutation functions and caught by TanStack,
 * so a 403 becomes typed `error` state instead of crashing an error boundary.
 * Display fields are always static `errorCopy` strings.
 */
export class ApprovalOperationError extends Error implements ApprovalError {
  readonly code: ApprovalErrorCode;
  readonly title: string;
  readonly detail: string;
  readonly nextSteps: string[];
  readonly retryable: boolean;
  readonly correlationId?: string;
  readonly retryAfterSeconds?: number;

  constructor(
    code: ApprovalErrorCode,
    copy: ErrorCopy,
    options: { correlationId?: string; retryAfterSeconds?: number } = {},
  ) {
    super(copy.title);
    this.name = 'ApprovalOperationError';
    this.code = code;
    this.title = copy.title;
    this.detail = copy.detail;
    this.nextSteps = copy.nextSteps;
    this.retryable = copy.retryable;
    this.correlationId = options.correlationId;
    this.retryAfterSeconds = options.retryAfterSeconds;
  }
}

const ANNOTATION_EMPTY_COPY: ErrorCopy = {
  title: 'The annotation is empty',
  detail: 'A note needs some text before it can be added to the review thread.',
  nextSteps: ['Write the comment or discrepancy you want to flag, then add it again.'],
  retryable: false,
};

const ANNOTATION_TOO_LONG_COPY: ErrorCopy = {
  title: 'The annotation is too long',
  detail: `Annotations are limited to ${MAX_ANNOTATION_LENGTH} characters so the review thread stays readable.`,
  nextSteps: ['Shorten the note to the key discrepancy and add it again.'],
  retryable: false,
};

const FEEDBACK_EMPTY_COPY: ErrorCopy = {
  title: 'Feedback is required',
  detail: 'The analyst needs to know what to change before a new version is generated.',
  nextSteps: ['Describe the discrepancy or correction in the feedback field, then confirm.'],
  retryable: false,
};

const FEEDBACK_TOO_LONG_COPY: ErrorCopy = {
  title: 'The feedback is too long',
  detail: `Rejection feedback is limited to ${MAX_FEEDBACK_LENGTH} characters.`,
  nextSteps: ['Summarize the required changes, or attach the detail as an annotation instead.'],
  retryable: false,
};

const INVALID_ID_COPY: ErrorCopy = {
  title: "We couldn't open that report",
  detail: 'The report reference in this view is not valid, so no request was sent.',
  nextSteps: ['Return to report history and open the report from there.'],
  retryable: false,
};

const NOT_PENDING_COPY: ErrorCopy = {
  title: 'This report is no longer awaiting review',
  detail: 'The report has already been approved, sent back, or archived, so this decision was not recorded.',
  nextSteps: ['Refresh the report to see its current status.'],
  retryable: false,
};

/** Reads only the safe scalar fields off a thrown value, mirroring errorCopy's discipline. */
function readErrorFields(err: unknown): {
  status?: number;
  errorCode?: string;
  correlationId?: string;
  retryAfterSeconds?: number;
} {
  if (typeof err !== 'object' || err === null) {
    return {};
  }
  const src = err as {
    status?: unknown;
    errorCode?: unknown;
    error_code?: unknown;
    correlationId?: unknown;
    correlation_id?: unknown;
    retryAfter?: unknown;
    retry_after?: unknown;
  };
  const rawRetry =
    typeof src.retryAfter === 'number'
      ? src.retryAfter
      : typeof src.retry_after === 'number'
        ? src.retry_after
        : undefined;
  return {
    status: typeof src.status === 'number' && Number.isFinite(src.status) ? src.status : undefined,
    errorCode:
      typeof src.errorCode === 'string'
        ? src.errorCode
        : typeof src.error_code === 'string'
          ? src.error_code
          : undefined,
    correlationId:
      typeof src.correlationId === 'string'
        ? src.correlationId
        : typeof src.correlation_id === 'string'
          ? src.correlation_id
          : undefined,
    retryAfterSeconds:
      rawRetry !== undefined && Number.isFinite(rawRetry) && rawRetry > 0
        ? Math.ceil(rawRetry)
        : undefined,
  };
}

/**
 * `ValidationError` arrives as a class instance from `api/reports.ts`; the
 * duck-type check keeps the mapping correct when two module instances hand us
 * their own constructor identity.
 */
function validationCodeOf(err: unknown): string | undefined {
  if (err instanceof ValidationError) return err.code;
  if (typeof err !== 'object' || err === null) return undefined;
  const src = err as { name?: unknown; code?: unknown };
  return src.name === 'ValidationError' && typeof src.code === 'string' ? src.code : undefined;
}

/** Collapses the wire taxonomy into the codes the approval UI can act on. */
function classifyError(status: number | undefined, errorCode: string | undefined): ApprovalErrorCode {
  if (errorCode === 'SEGREGATION_OF_DUTIES') return 'SOD_VIOLATION';
  if (status === 401 || errorCode === 'UNAUTHORIZED') return 'SESSION_EXPIRED';
  if (status === 403 || errorCode === 'INSUFFICIENT_PERMISSION') return 'FORBIDDEN';
  if (
    status === 409 ||
    errorCode === 'REPORT_SEALED' ||
    errorCode === 'CONCURRENT_GENERATION_CONFLICT' ||
    errorCode === 'IDEMPOTENCY_CONFLICT'
  ) {
    return 'ALREADY_ACTED';
  }
  if (status === 429 || errorCode === 'RATE_LIMITED') return 'RATE_LIMITED';
  // No status means the request never completed; upstream and timeout failures
  // read the same way to the approver and both stay retryable.
  if (
    status === undefined ||
    status === 408 ||
    errorCode === 'TIMEOUT' ||
    errorCode === 'SOURCE_UNAVAILABLE' ||
    errorCode === 'PARTIAL_DATA_INCOMPLETE' ||
    errorCode === 'AUDIT_STORE_UNAVAILABLE'
  ) {
    return 'NETWORK';
  }
  return 'UNKNOWN';
}

/** Normalizes any thrown value (local guard or wire error) into a typed error. */
function toApprovalError(err: unknown): ApprovalOperationError {
  if (err instanceof ApprovalOperationError) return err;
  const { status, errorCode, correlationId, retryAfterSeconds } = readErrorFields(err);
  const guardCode = validationCodeOf(err);
  const code: ApprovalErrorCode =
    guardCode === 'FEEDBACK_REQUIRED'
      ? 'FEEDBACK_REQUIRED'
      : guardCode === 'INVALID_IDENTIFIER'
        ? 'INVALID_IDENTIFIER'
        : classifyError(status, errorCode);
  // Copy selection stays in errorCopy so terminology never drifts elsewhere;
  // the SoD case resolves to its dedicated static strings.
  return new ApprovalOperationError(code, describeError(err), { correlationId, retryAfterSeconds });
}

function isValidOpaqueId(value: string): boolean {
  return typeof value === 'string' && OPAQUE_ID_PATTERN.test(value);
}

/** Local clamp only — `api/reports.ts` clamps again before sending. */
function normalizeLimit(limit: number | undefined): number {
  if (typeof limit !== 'number' || !Number.isFinite(limit) || limit < 1) return DEFAULT_PAGE_SIZE;
  return Math.min(MAX_PENDING_PAGE_SIZE, Math.floor(limit));
}

/**
 * Approve/reject pre-flight, raised inside `mutationFn` so a programmatic
 * `.mutate()` is blocked exactly like a disabled button (and so the failure
 * still lands in `mutation.error` instead of throwing at the call site).
 * A cached report outside `pending_review` is refused client-side as a
 * double-decision guard; the server remains authoritative either way.
 */
function preflightDecision(reportId: string): void {
  if (!isValidOpaqueId(reportId)) {
    throw new ApprovalOperationError('INVALID_IDENTIFIER', INVALID_ID_COPY);
  }
  const cached = useReportStore.getState().reportsById[reportId];
  if (cached && cached.lifecycle_state !== 'pending_review') {
    throw new ApprovalOperationError('ALREADY_ACTED', NOT_PENDING_COPY);
  }
}

/**
 * Mirrors the approval badge in the normalized report cache. Skipped when the
 * artifact is not cached yet — writing a partial `CachedReport` would poison
 * `useReportStore.select`. The optimistic path touches only the lifecycle
 * fields; the authoritative `upsertReport` write happens on success.
 */
function mirrorLifecycle(reportId: string, lifecycle: ApprovalState): void {
  const state = useReportStore.getState();
  const cached = state.reportsById[reportId];
  if (!cached) return;
  useReportStore.setState({
    reportsById: {
      ...state.reportsById,
      [reportId]: {
        ...cached,
        lifecycle_state: lifecycle,
        metadata: { ...cached.metadata, lifecycle_state: lifecycle },
      },
    },
  });
}

/** Flips the badge on every cached queue page holding this report. */
function patchPendingBadge(queryClient: QueryClient, reportId: string, lifecycle: ApprovalState): void {
  queryClient.setQueriesData<PendingQueuePage>({ queryKey: approvalKeys.pendingPrefix }, (page) =>
    page
      ? {
          ...page,
          items: page.items.map((item) =>
            item.report_id === reportId ? { ...item, lifecycle_state: lifecycle } : item,
          ),
        }
      : page,
  );
}

/** Drops the row from cached queue pages once the decision is server-confirmed. */
function removePendingItem(queryClient: QueryClient, reportId: string): void {
  queryClient.setQueriesData<PendingQueuePage>({ queryKey: approvalKeys.pendingPrefix }, (page) =>
    page ? { ...page, items: page.items.filter((item) => item.report_id !== reportId) } : page,
  );
}

type PendingSnapshot = Array<[QueryKey, PendingQueuePage | undefined]>;

function snapshotPendingPages(queryClient: QueryClient): PendingSnapshot {
  return queryClient.getQueriesData<PendingQueuePage>({
    queryKey: approvalKeys.pendingPrefix,
  }) as PendingSnapshot;
}

/** Writes every snapshotted page back in one pass — no partially-reverted list. */
function restorePendingPages(queryClient: QueryClient, snapshot: PendingSnapshot): void {
  for (const [key, data] of snapshot) {
    queryClient.setQueryData(key, data);
  }
}

/** Report ids with a decision in flight — the cross-instance double-fire guard. */
const decisionsInFlight = new Set<string>();

/**
 * Ordered post-decision invalidation, awaited from `onSettled` (never
 * `onSuccess`) so a refetch can never re-render the queue row the detail view
 * has just retired. Detail first, then queue — the reverse order flashes a
 * stale queue item. Sub-keys of the artifact (annotations, version lineage)
 * refresh under the detail prefix.
 */
async function invalidateAfterDecision(queryClient: QueryClient, reportId: string): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: approvalKeys.detail(reportId) });
  await queryClient.invalidateQueries({ queryKey: approvalKeys.pendingPrefix });
}

/** Ephemeral list key for the optimistic annotation entry — never a security identifier. */
function tempAnnotationId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `annot-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

/** Wire-shape gate: an entry missing any required string never reaches the thread. */
function isAnnotationLike(value: unknown): value is Annotation {
  if (typeof value !== 'object' || value === null) return false;
  const src = value as Record<string, unknown>;
  return (
    isNonEmptyString(src.id) &&
    isNonEmptyString(src.author_name) &&
    typeof src.text === 'string' &&
    isNonEmptyString(src.created_at_utc)
  );
}

function normalizeAnnotation(value: Annotation): Annotation {
  return { ...value, kind: value.kind === 'flag' ? 'flag' : 'comment' };
}

/**
 * Reads the thread off a retrieved artifact. `getReport` is the only source
 * (the service layer exposes no dedicated annotations endpoint), so the paged
 * arm and any malformed payload degrade to an empty list rather than a throw.
 * Server order is preserved verbatim — re-sorting here would move entries under
 * a screen reader mid-announcement.
 */
function annotationsOf(data: unknown): Annotation[] {
  if (typeof data !== 'object' || data === null) return [];
  const raw = (data as { annotations?: unknown }).annotations;
  if (!Array.isArray(raw)) return [];
  return raw.filter(isAnnotationLike).map(normalizeAnnotation);
}

/** Replaces the optimistic entry in place and drops any duplicate of the server id. */
function reconcileAnnotation(list: Annotation[], tempId: string, confirmed: Annotation): Annotation[] {
  const index = list.findIndex((item) => item.id === tempId);
  if (index === -1) {
    return list.some((item) => item.id === confirmed.id) ? list : [...list, confirmed];
  }
  const next = list.map((item) => (item.id === tempId ? confirmed : item));
  const firstConfirmed = next.findIndex((item) => item.id === confirmed.id);
  return next.filter((item, position) => item.id !== confirmed.id || position === firstConfirmed);
}

/** Query retry policy: only a transport-shaped failure is worth a second attempt. */
function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  if (failureCount >= 2) return false;
  return toApprovalError(error).code === 'NETWORK';
}

export interface UsePendingQueueParams {
  /** Opaque `next_cursor` from a prior page; `null`/absent requests the first page. */
  cursor?: string | null;
  limit?: number;
  /** Pass `false` to mount without firing (e.g. while a role guard resolves). */
  enabled?: boolean;
}

/** Trimmed read model — no cache internals, query keys, or observer objects leak (Nielsen H8). */
export interface UsePendingQueueResult {
  /** Pending-review rows in server order; `[]` while loading or when the queue is empty. */
  items: PendingQueueItem[];
  nextCursor: string | null;
  /** Backed by `has_more`, so an empty last page is unambiguous. */
  hasNextPage: boolean;
  status: 'pending' | 'error' | 'success';
  isPending: boolean;
  /** First load only — the signal for skeleton rows and `aria-busy`. */
  isLoading: boolean;
  isFetching: boolean;
  /** Prior page still shown while the next one loads; render as stale, never as fresh. */
  isPlaceholderData: boolean;
  isError: boolean;
  error: ApprovalError | null;
  /** `true` when the cached page needs revalidation — drives the freshness chip. */
  isStale: boolean;
  /** Epoch ms of the last completed fetch. */
  dataUpdatedAt: number;
  refetch: () => void;
  /** Echoes the clamped page size so the list can reserve skeleton-row height (CLS). */
  limit: number;
}

function selectPendingOnly(page: PendingQueuePage): PendingQueuePage {
  return {
    ...page,
    items: page.items.filter((item) => item.lifecycle_state === 'pending_review'),
  };
}

/**
 * Pending-Review queue — the approver's landing list.
 *
 * `listReports` has no server-side status filter, so `pending_review` is
 * selected client-side over the page envelope while server order is preserved
 * (no re-sorting: DOM order must stay screen-reader order). `keepPreviousData`
 * keeps cursor paging from flashing a skeleton, which is why the page is
 * labelled stale rather than cleared. Empty (`items.length === 0` with
 * `status === 'success'`) and error are distinct states, and the consumer
 * renders its own empty-state CTA or retry banner for each. The consumer owns
 * the >=150 ms filter debounce; this hook does not debounce.
 */
export function usePendingQueue(params: UsePendingQueueParams = {}): UsePendingQueueResult {
  const queryClient = useQueryClient();
  const cursor = params.cursor ?? null;
  const limit = normalizeLimit(params.limit);

  const query = useQuery({
    queryKey: approvalKeys.pending({ cursor, limit }),
    queryFn: () =>
      listReports({ cursor, limit })
        .then((result) => result.data)
        .catch((err) => {
          throw toApprovalError(err);
        }),
    select: selectPendingOnly,
    placeholderData: keepPreviousData,
    staleTime: PENDING_STALE_MS,
    gcTime: PENDING_GC_MS,
    enabled: params.enabled ?? true,
    retry: shouldRetryQuery,
  });

  const refetch = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: approvalKeys.pendingPrefix });
  }, [queryClient]);

  const error = useMemo(() => (query.error ? toApprovalError(query.error) : null), [query.error]);

  return {
    items: query.data?.items ?? [],
    nextCursor: query.data?.next_cursor ?? null,
    hasNextPage: query.data?.has_more ?? false,
    status: query.status,
    isPending: query.isPending,
    isLoading: query.isLoading,
    isFetching: query.isFetching,
    isPlaceholderData: query.isPlaceholderData,
    isError: query.isError,
    error,
    isStale: query.isStale,
    dataUpdatedAt: query.dataUpdatedAt,
    refetch,
    limit,
  };
}

export interface UseAnnotationsResult {
  /** Server-ordered thread; optimistic entries appear here before confirmation. */
  annotations: Annotation[];
  status: 'pending' | 'error' | 'success';
  isPending: boolean;
  isLoading: boolean;
  isFetching: boolean;
  isError: boolean;
  error: ApprovalError | null;
  refetch: () => void;
}

/**
 * The append-only annotation thread for one report version. `getReport` embeds
 * the thread, so there is no cursor paging here — `hasNextPage`/`fetchNextPage`
 * intentionally do not exist on this result. A malformed `reportId` is refused
 * by the service layer before any request leaves the client and surfaces as
 * `code: 'INVALID_IDENTIFIER'`.
 */
export function useAnnotations(
  reportId: string,
  options: { enabled?: boolean } = {},
): UseAnnotationsResult {
  const queryClient = useQueryClient();

  const query = useQuery({
    queryKey: approvalKeys.annotations(reportId),
    queryFn: () =>
      getReport(reportId)
        .then((result) => annotationsOf(result.data))
        .catch((err) => {
          throw toApprovalError(err);
        }),
    enabled: (options.enabled ?? true) && reportId.trim().length > 0,
    staleTime: ANNOTATION_STALE_MS,
    gcTime: PENDING_GC_MS,
    retry: shouldRetryQuery,
  });

  const refetch = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: approvalKeys.annotations(reportId) });
  }, [queryClient, reportId]);

  const error = useMemo(() => (query.error ? toApprovalError(query.error) : null), [query.error]);

  return {
    annotations: query.data ?? [],
    status: query.status,
    isPending: query.isPending,
    isLoading: query.isLoading,
    isFetching: query.isFetching,
    isError: query.isError,
    error,
    refetch,
  };
}

export interface AnnotateVariables {
  text: string;
  /**
   * Labels the optimistic entry only. The service contract posts `{ text }`
   * alone, so the server-assigned `kind` wins on reconciliation.
   */
  kind?: Annotation['kind'];
}

interface AnnotateContext {
  tempId: string;
  previous: Annotation[];
}

/**
 * Adds an annotation to the thread, optimistically appended (append-only, so
 * the new entry is last and `aria-relevant="additions"` reads it correctly).
 * The empty-text and length guards live here, in `mutationFn`, so a
 * programmatic `.mutate({ text: '  ' })` never reaches the network — the
 * disabled button is a convenience, not the control. On success the temp entry
 * is replaced in place by the server-confirmed one (client UUID keyed, so a
 * retried submit deduplicates instead of duplicating), then the thread is
 * invalidated so server order becomes authoritative. Text is sent unmodified:
 * the backend validates authoritatively and pre-encoding would corrupt
 * legitimate Unicode.
 */
export function useAnnotate(reportId: string) {
  const queryClient = useQueryClient();
  const threadKey = approvalKeys.annotations(reportId);

  const mutation = useMutation({
    mutationKey: ['reports', reportId, 'annotate'],
    mutationFn: ({ text, kind }: AnnotateVariables) => {
      if (!isValidOpaqueId(reportId)) {
        throw new ApprovalOperationError('INVALID_IDENTIFIER', INVALID_ID_COPY);
      }
      const trimmed = typeof text === 'string' ? text.trim() : '';
      if (trimmed === '') {
        throw new ApprovalOperationError('FEEDBACK_REQUIRED', ANNOTATION_EMPTY_COPY);
      }
      if (trimmed.length > MAX_ANNOTATION_LENGTH) {
        throw new ApprovalOperationError('TEXT_TOO_LONG', ANNOTATION_TOO_LONG_COPY);
      }
      return annotateReport(reportId, trimmed)
        .then((result) => result.data)
        .catch((err) => {
          throw toApprovalError(err);
        });
    },
    onMutate: async ({ text, kind }: AnnotateVariables) => {
      await queryClient.cancelQueries({ queryKey: threadKey });
      const previous = queryClient.getQueryData<Annotation[]>(threadKey) ?? [];
      const optimistic: Annotation = {
        id: tempAnnotationId(),
        author_name: 'You',
        text: typeof text === 'string' ? text.trim() : '',
        created_at_utc: new Date().toISOString(),
        kind: kind === 'flag' ? 'flag' : 'comment',
      };
      // A thread not yet fetched is left unbuilt: an entry that cannot be
      // reconciled against the server would strand itself in the cache.
      if (previous.length > 0) {
        queryClient.setQueryData<Annotation[]>(threadKey, [...previous, optimistic]);
      }
      return { tempId: optimistic.id, previous };
    },
    onSuccess: (serverAnnotation, _variables, context) => {
      const confirmed = isAnnotationLike(serverAnnotation) ? normalizeAnnotation(serverAnnotation) : null;
      if (confirmed !== null && context) {
        queryClient.setQueryData<Annotation[]>(threadKey, (current) =>
          reconcileAnnotation(current ?? context.previous, context.tempId, confirmed),
        );
      }
      queryClient.invalidateQueries({ queryKey: threadKey });
      toastBus.push({ tone: 'info', title: 'Annotation added' });
    },
    onError: (err: unknown, _variables, context) => {
      if (context) {
        queryClient.setQueryData<Annotation[]>(threadKey, context.previous);
      }
      const failure = toApprovalError(err);
      // A 401 belongs to the global re-auth flow; announcing it here would
      // stack a toast on top of the session-expiry notice.
      if (failure.code !== 'SESSION_EXPIRED') {
        toastBus.push({
          tone: 'error',
          title: 'Could not add the annotation',
          description: failure.title,
        });
      }
    },
    retry: false,
  });

  const error = useMemo(
    () => (mutation.error ? toApprovalError(mutation.error) : null),
    [mutation.error],
  );

  return {
    mutate: mutation.mutate,
    mutateAsync: mutation.mutateAsync,
    reset: mutation.reset,
    isPending: mutation.isPending,
    isSuccess: mutation.isSuccess,
    isError: mutation.isError,
    error,
    code: error?.code,
    /** 401 surfaced for the consumer's re-auth/resume affordance; no toast fired. */
    sessionExpired: error?.code === 'SESSION_EXPIRED',
    retryAfterSeconds: error?.retryAfterSeconds,
    /** Optimistic entry is visible and not yet server-confirmed. */
    isOptimistic: mutation.isPending,
  };
}

interface DecisionContext {
  previousLifecycle: ApprovalState | undefined;
  previousPendingPages: PendingSnapshot;
}

/**
 * Approve, optimistically. `onMutate` flips both badges (normalized-cache
 * report + every cached queue page holding the row) inside one synchronous
 * paint, so the approver's feedback is <100 ms even when the server takes
 * seconds; confirmation or rejection arrives later. `onError` restores both
 * caches and the prior lifecycle from the snapshot — never an intermediate
 * "unknown" badge. `onSettled` performs the ordered invalidation.
 *
 * `retry: false`, and a module-level in-flight set makes a rapid second
 * `.mutate()` a no-op rather than a second approval POST. A 403 SoD refusal
 * renders errorCopy's dedicated separation-of-duties strings; a 409 means
 * another reviewer got there first and the detail query is refetched so the
 * badge shows the truth. The flip grants nothing: action availability stays a
 * JWT-claim decision.
 */
export function useApprove(reportId: string) {
  const queryClient = useQueryClient();

  const mutation = useMutation({
    mutationKey: ['reports', reportId, 'approve'],
    mutationFn: (): Promise<ApprovedReport> => {
      preflightDecision(reportId);
      return approveReport(reportId)
        .then((result) => result.data)
        .catch((err) => {
          throw toApprovalError(err);
        });
    },
    onMutate: async () => {
      await queryClient.cancelQueries({ queryKey: approvalKeys.pendingPrefix });
      const context: DecisionContext = {
        previousLifecycle: useReportStore.getState().reportsById[reportId]?.lifecycle_state,
        previousPendingPages: snapshotPendingPages(queryClient),
      };
      mirrorLifecycle(reportId, 'approved');
      patchPendingBadge(queryClient, reportId, 'approved');
      return context;
    },
    onSuccess: (approved) => {
      // Server-confirmed write: the slice owns version integrity, so a
      // re-generated version can never interleave rows with the old one.
      useReportStore.getState().upsertReport(approved);
      removePendingItem(queryClient, reportId);
      toastBus.push({
        tone: 'success',
        title: 'Report approved',
        description: 'Approved reports are sealed and immutable — they can now be shared or exported.',
      });
    },
    onError: (err: unknown, _variables, context) => {
      const failure = toApprovalError(err);
      if (context) {
        if (context.previousLifecycle !== undefined) {
          mirrorLifecycle(reportId, context.previousLifecycle);
        }
        restorePendingPages(queryClient, context.previousPendingPages);
      }
      if (failure.code === 'SESSION_EXPIRED') {
        return;
      }
      if (failure.code === 'ALREADY_ACTED') {
        void queryClient.invalidateQueries({ queryKey: approvalKeys.detail(reportId) });
      }
      toastBus.push({ tone: 'error', title: failure.title, description: failure.detail });
    },
    onSettled: async () => {
      decisionsInFlight.delete(reportId);
      await invalidateAfterDecision(queryClient, reportId);
    },
    retry: false,
  });

  const error = useMemo(
    () => (mutation.error ? toApprovalError(mutation.error) : null),
    [mutation.error],
  );

  const mutate = useCallback(() => {
    if (mutation.isPending || decisionsInFlight.has(reportId)) return;
    decisionsInFlight.add(reportId);
    mutation.mutate();
  }, [mutation, reportId]);

  return {
    mutate,
    mutateAsync: mutation.mutateAsync,
    reset: mutation.reset,
    isPending: mutation.isPending,
    isSuccess: mutation.isSuccess,
    isError: mutation.isError,
    data: mutation.data,
    error,
    code: error?.code,
    /** 401: badge already rolled back; the consumer offers sign-in-and-resume. */
    sessionExpired: error?.code === 'SESSION_EXPIRED',
    retryAfterSeconds: error?.retryAfterSeconds,
    /**
     * Optimistic badge is showing and the server has not confirmed. Consumers
     * word the live region "Approval submitted for confirmation" while true and
     * render the distinct optimistic badge token, so a rollback never silently
     * reverses an announcement of "Approved".
     */
    isOptimistic: mutation.isPending,
  };
}

export interface RejectVariables {
  feedback: string;
}

/** The re-generated version this rejection triggered, on the same lineage. */
export interface RevisionPreview {
  report_id: string;
  version_no: number;
  previous_version_id?: string | null;
  lineage_root_id?: string | null;
  lifecycle_state: ApprovalState;
}

/**
 * Reject with mandatory feedback. The blank-feedback guard sits in
 * `mutationFn`, so no call path — disabled button, form submit, or a direct
 * `.mutate({ feedback: '' })` — can fire the POST; `rejectReport`'s own guard
 * stays as the last line before the wire. Feedback is sent as typed (raw
 * UTF-8, length-capped), never encoded or stripped.
 *
 * Pessimistic on purpose: a badge that says "Revision Required" is only ever
 * painted from the server's response, which also carries the new version
 * (`revisionPreview`, linked to the prior version on the same lineage) so the
 * version chain updates before the invalidation refetch lands.
 */
export function useReject(reportId: string) {
  const queryClient = useQueryClient();

  const mutation = useMutation({
    mutationKey: ['reports', reportId, 'reject'],
    mutationFn: ({ feedback }: RejectVariables): Promise<RejectWire> => {
      preflightDecision(reportId);
      const trimmed = typeof feedback === 'string' ? feedback.trim() : '';
      if (trimmed === '') {
        throw new ApprovalOperationError('FEEDBACK_REQUIRED', FEEDBACK_EMPTY_COPY);
      }
      if (trimmed.length > MAX_FEEDBACK_LENGTH) {
        throw new ApprovalOperationError('TEXT_TOO_LONG', FEEDBACK_TOO_LONG_COPY);
      }
      return rejectReport(reportId, trimmed)
        .then((result) => result.data)
        .catch((err) => {
          throw toApprovalError(err);
        });
    },
    onSuccess: (result) => {
      useReportStore.getState().upsertReport(result.report);
      removePendingItem(queryClient, reportId);
      toastBus.push({
        tone: 'warning',
        title: 'Sent back for revision',
        description: 'A new version will be generated with your feedback.',
      });
    },
    onError: (err: unknown) => {
      const failure = toApprovalError(err);
      if (failure.code === 'SESSION_EXPIRED') return;
      toastBus.push({ tone: 'error', title: failure.title, description: failure.detail });
    },
    onSettled: async () => {
      decisionsInFlight.delete(reportId);
      await invalidateAfterDecision(queryClient, reportId);
    },
    retry: false,
  });

  const error = useMemo(
    () => (mutation.error ? toApprovalError(mutation.error) : null),
    [mutation.error],
  );

  const revisionPreview = useMemo<RevisionPreview | null>(() => {
    const metadata = mutation.data?.report.report_metadata;
    if (!metadata) return null;
    return {
      report_id: metadata.report_id,
      version_no: metadata.version_no,
      previous_version_id: metadata.previous_version_id ?? null,
      lineage_root_id: metadata.lineage_root_id ?? null,
      lifecycle_state: metadata.lifecycle_state,
    };
  }, [mutation.data]);

  const mutate = useCallback(
    (variables: RejectVariables) => {
      if (mutation.isPending || decisionsInFlight.has(reportId)) return;
      decisionsInFlight.add(reportId);
      mutation.mutate(variables);
    },
    [mutation, reportId],
  );

  return {
    mutate,
    mutateAsync: mutation.mutateAsync,
    reset: mutation.reset,
    isPending: mutation.isPending,
    isSuccess: mutation.isSuccess,
    isError: mutation.isError,
    revisionPreview,
    error,
    code: error?.code,
    sessionExpired: error?.code === 'SESSION_EXPIRED',
    retryAfterSeconds: error?.retryAfterSeconds,
  };
}
