/**
 * TanStack Query hooks for report-template read/CRUD and per-template schedule
 * attachment. This module owns cache keys, staleness policy and invalidation;
 * request construction, auth headers, CSRF and transport errors stay in
 * `api/templates.ts` + apiClient.
 *
 * SECURITY CONTRACT (server is authoritative):
 * - Mutations are pessimistic: cache writes happen only after a 2xx response.
 *   No optimistic `onMutate` writes — a privilege-escalation or rejected edit
 *   must never leave data in the gallery/wizard cache that other role-gated
 *   consumers render. Sub-100ms feedback is the consumer's job via
 *   `isPending` (button spinner/disable), not a speculative cache write.
 * - No client-side role checks here: every call hits the network and handles
 *   401/403 in `onError`. Hooks never throw outward — failures resolve to
 *   `mutation.error` / `query.error` as `TemplateOperationError` so a 403
 *   cannot crash an error boundary; copy comes exclusively from `errorCopy`
 *   static strings, never raw server `title`/`detail` text.
 * - Cache is memory-only (no query-persistence plugin). Logout paths must
 *   `queryClient.clear()`; template mutations mark `adminConfigSlice` stale.
 * - Values returned here are structured objects only; every string in them is
 *   admin- or server-authored and must be rendered by consumers as JSX text
 *   (never innerHTML / dangerouslySetInnerHTML).
 */

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import {
  createTemplate,
  deleteSchedule,
  getTemplate,
  listTemplates,
  patchTemplate,
  setSchedule,
} from '@/api/templates';
import type { ListTemplatesQuery, TemplateDraft, TemplatePatch } from '@/api/templates';
import { useAdminConfigStore } from '@/app/store';
import { toastBus } from '@/components/ui/Toast';
import type { ReportTemplate, ScheduleConfig, TemplateVersionRef } from '@/types/config';
import { describeError } from '@/utils/errorCopy';
import type { ErrorCopy } from '@/utils/errorCopy';

/** Templates change rarely: 5 min fresh keeps return-to-gallery instant (Doherty). */
const TEMPLATE_STALE_MS = 5 * 60 * 1000;
/** Browser-back from editor to gallery paints instantly for the rest of the session. */
const TEMPLATE_GC_MS = 30 * 60 * 1000;
/** Length cap on the free-text list filter before it reaches the query string. */
const MAX_LIST_FILTER_LEN = 126;

/** Canonical cache-key surface; nothing outside this file builds template keys. */
export const templatesKeys = {
  all: ['templates'] as const,
  list: (query: ListTemplatesQuery = {}) => ['templates', 'list', sanitizeListQuery(query)] as const,
  detail: (id: string) => ['templates', id] as const,
};

/**
 * Sanitizes the list filter for both the query key and the request so a key
 * can never diverge from what is sent. `type` is trimmed and dropped when
 * blank or oversized (UX guard; the server re-validates). `cursor`/`limit`
 * pass through untouched — apiClient URL-encodes query values via
 * URLSearchParams and `templates.ts` clamps `limit`; re-encoding here would
 * double-encode.
 */
function sanitizeListQuery(query: ListTemplatesQuery): ListTemplatesQuery {
  const trimmed = typeof query.type === 'string' ? query.type.trim() : '';
  return {
    type: trimmed.length > 0 && trimmed.length <= MAX_LIST_FILTER_LEN ? trimmed : undefined,
    cursor: query.cursor ?? undefined,
    limit: query.limit,
  };
}

/** Finite, documented error codes so each maps 1:1 to alert copy + tone (WCAG 4.1.3 pairing). */
export type TemplateErrorCode =
  | 'FORBIDDEN'
  | 'SESSION_EXPIRED'
  | 'NOT_FOUND'
  | 'VALIDATION'
  | 'NETWORK'
  | 'CONFLICT'
  | 'UNKNOWN';

/** Error surfaced to components: `errorCopy` display fields + a code for targeted UI. */
export interface TemplateError extends ErrorCopy {
  code: TemplateErrorCode;
  /** Opaque ticket reference, safe to render; `undefined` when the wire had none. */
  correlationId?: string;
}

/**
 * Concrete error thrown inside mutation/query functions and caught by TanStack
 * (so failures arrive as typed `error` state, never an uncaught throw).
 * Display fields are always static `errorCopy` strings.
 */
export class TemplateOperationError extends Error implements TemplateError {
  readonly code: TemplateErrorCode;
  readonly title: string;
  readonly detail: string;
  readonly nextSteps: string[];
  readonly retryable: boolean;
  readonly correlationId?: string;

  constructor(code: TemplateErrorCode, copy: ErrorCopy, correlationId?: string) {
    super(copy.title);
    this.name = 'TemplateOperationError';
    this.code = code;
    this.title = copy.title;
    this.detail = copy.detail;
    this.nextSteps = copy.nextSteps;
    this.retryable = copy.retryable;
    this.correlationId = correlationId;
  }
}

/**
 * Reads only the safe scalar fields off a thrown value, mirroring errorCopy's
 * discipline: server `title`/`detail`/`message` are untrusted and never read.
 * Accepts both the client's camelCase `ApiError` and a raw snake_case problem
 * document, so local guards (INVALID_CRON) and wire errors normalize alike.
 */
function readErrorFields(err: unknown): {
  status?: number;
  errorCode?: string;
  correlationId?: string;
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
  };
  const status = typeof src.status === 'number' && Number.isFinite(src.status) ? src.status : undefined;
  const errorCode =
    typeof src.errorCode === 'string'
      ? src.errorCode
      : typeof src.error_code === 'string'
        ? src.error_code
        : undefined;
  const correlationId =
    typeof src.correlationId === 'string'
      ? src.correlationId
      : typeof src.correlation_id === 'string'
        ? src.correlation_id
        : undefined;
  return { status, errorCode, correlationId };
}

/** Collapses the wire taxonomy into the seven UI-meaningful codes. */
function classifyError(status: number | undefined, errorCode: string | undefined): TemplateErrorCode {
  if (status === 403 || errorCode === 'INSUFFICIENT_PERMISSION' || errorCode === 'SEGREGATION_OF_DUTIES') {
    return 'FORBIDDEN';
  }
  if (status === 401 || errorCode === 'UNAUTHORIZED') return 'SESSION_EXPIRED';
  if (status === 404 || errorCode === 'NOT_FOUND') return 'NOT_FOUND';
  if (status === 409 || errorCode === 'CONCURRENT_GENERATION_CONFLICT' || errorCode === 'IDEMPOTENCY_CONFLICT') {
    return 'CONFLICT';
  }
  if (
    status === 422 ||
    errorCode === 'VALIDATION_FAILED' ||
    errorCode === 'INVALID_CRON' ||
    errorCode === 'INVALID_DATE_RANGE' ||
    errorCode === 'PRECISION_OVERFLOW'
  ) {
    return 'VALIDATION';
  }
  // No status at all means the request never completed (fetch rejection);
  // throttling, upstream and timeout failures all read as "retry later".
  if (
    status === undefined ||
    status === 408 ||
    status === 429 ||
    errorCode === 'SOURCE_UNAVAILABLE' ||
    errorCode === 'PARTIAL_DATA_INCOMPLETE' ||
    errorCode === 'RATE_LIMITED' ||
    errorCode === 'TIMEOUT'
  ) {
    return 'NETWORK';
  }
  return 'UNKNOWN';
}

/** Normalizes any thrown value (service guard or wire error) into a typed error. */
function toTemplateError(err: unknown): TemplateOperationError {
  if (err instanceof TemplateOperationError) return err;
  const { status, errorCode, correlationId } = readErrorFields(err);
  const code = classifyError(status, errorCode);
  // Copy selection stays in errorCopy so terminology never drifts elsewhere.
  return new TemplateOperationError(code, describeError(err), correlationId);
}

/**
 * Gallery/wizard list query. The (sanitized) filter lives in the query key, so
 * `refetch()` never loses the active filter and prior-filter results cannot
 * flash into a filtered view; `keepPreviousData` prevents a skeleton reflash
 * between filters. Returns the full page envelope — `has_more`/`next_cursor`
 * let the gallery cap visible cards (Hick's Law) without assuming an org size.
 *
 * Callers own the >=150 ms search debounce; the hook intentionally does not
 * debounce (separation of concerns). The gallery's text filter maps onto the
 * API's `type` field until the service layer exposes a dedicated search param.
 */
export function useTemplates(query: ListTemplatesQuery = {}) {
  const sanitized = sanitizeListQuery(query);
  return useQuery({
    queryKey: templatesKeys.list(sanitized),
    queryFn: ({ signal }) =>
      listTemplates(sanitized, { signal })
        .then((result) => result.data)
        .catch((err) => {
          throw toTemplateError(err);
        }),
    staleTime: TEMPLATE_STALE_MS,
    gcTime: TEMPLATE_GC_MS,
    placeholderData: keepPreviousData,
  });
}

/** Editor timeline wants a flat newest->oldest list, not a linked-list walk (Tesler). */
function newestFirstVersions(versions: TemplateVersionRef[] | undefined): TemplateVersionRef[] {
  return [...(versions ?? [])].sort((a, b) => b.version_no - a.version_no);
}

/**
 * Full template detail, including the version chain (sorted newest-first in
 * `version_history`) and `schedule` (`null`/absent = not scheduled). Background
 * refetches preserve `data` — `isFetching` signals staleness without nulling
 * the editor (no focus loss, no CLS). Pass `enabled: false` to mount the hook
 * without firing (e.g., wizard steps before template selection).
 */
export function useTemplate(id: string, options: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: templatesKeys.detail(id),
    queryFn: ({ signal }) =>
      getTemplate(id, { signal })
        .then((result) => result.data)
        .catch((err) => {
          throw toTemplateError(err);
        }),
    enabled: options.enabled ?? id.trim().length > 0,
    staleTime: TEMPLATE_STALE_MS,
    gcTime: TEMPLATE_GC_MS,
    select: (template) => ({ ...template, version_history: newestFirstVersions(template.version_history) }),
  });
}

/**
 * After any successful template mutation: write the fresh detail into cache
 * (prevents the gallery flashing a stale version badge between invalidation
 * and refetch), refetch list + detail via the shared prefix, and mark the
 * admin-config mirror stale so config-gated surfaces refetch. No navigation,
 * no focus changes — the consuming component decides (Nielsen #3).
 */
function useTemplateCacheSync() {
  const queryClient = useQueryClient();
  return (template: ReportTemplate) => {
    queryClient.setQueryData(templatesKeys.detail(template.id), template);
    queryClient.invalidateQueries({ queryKey: templatesKeys.all });
    useAdminConfigStore.getState().invalidate();
  };
}

/**
 * Creates a template (Admin/Approver server-side). No optimistic add — the
 * server assigns identity and version; the consumer shows a button spinner via
 * `isPending`. Resolves to the created template (`id`, `name`, `version_no`)
 * for the "created as v1" confirmation; renders no UI and navigates nowhere.
 */
export function useCreateTemplate() {
  const syncCache = useTemplateCacheSync();
  return useMutation({
    mutationFn: (draft: TemplateDraft) =>
      createTemplate(draft)
        .then((result) => result.data)
        .catch((err) => {
          throw toTemplateError(err);
        }),
    onSuccess: (template) => syncCache(template),
  });
}

export interface PatchTemplateVariables {
  id: string;
  /** `patch.expectedVersion` (when supplied) becomes the `If-Match` guard in the service layer. */
  patch: TemplatePatch;
}

/**
 * Saves a new version of a template. Success returns the bumped template —
 * `version_no` plus the updated `version_history` — so the editor renders
 * "Saved as v{n}. Previous version marked as superseded." The payload is sent
 * unmodified (no client-side HTML-encoding; the backend validates
 * authoritatively and double-encoding would corrupt legitimate Unicode).
 *
 * On 409 (`code === 'CONFLICT'`) the expectedVersion guard lost a race: the
 * detail query is invalidated so the editor reloads the authoritative current
 * version; the consumer pairs `error.code === 'CONFLICT'` with
 * "This template was edited since you opened it — showing the latest."
 */
export function usePatchTemplate() {
  const queryClient = useQueryClient();
  const syncCache = useTemplateCacheSync();
  return useMutation({
    mutationFn: ({ id, patch }: PatchTemplateVariables) =>
      patchTemplate(id, patch)
        .then((result) => result.data)
        .catch((err) => {
          throw toTemplateError(err);
        }),
    onSuccess: (template) => syncCache(template),
    onError: (err: unknown, { id }) => {
      if (toTemplateError(err).code === 'CONFLICT') {
        queryClient.invalidateQueries({ queryKey: templatesKeys.detail(id) });
      }
    },
  });
}

export interface SetScheduleVariables {
  id: string;
  schedule: ScheduleConfig;
}

/**
 * Attaches (or replaces) the cron-equivalent recurring generation schedule.
 * `mutationFn` awaits server confirmation before any cache write; the updated
 * template (with `schedule.next_run_at_utc`) is the mutation result so the
 * toggle can flip `aria-pressed` from real data. Success/failure toasts carry
 * static titles plus a text-node description — `toastBus` renders payloads as
 * JSX text only (CWE-79 boundary lives in Toast.tsx).
 */
export function useSetSchedule() {
  const syncCache = useTemplateCacheSync();
  return useMutation({
    mutationFn: ({ id, schedule }: SetScheduleVariables) =>
      setSchedule(id, schedule)
        .then((result) => result.data)
        .catch((err) => {
          throw toTemplateError(err);
        }),
    onSuccess: (template) => {
      syncCache(template);
      toastBus.push({
        tone: 'success',
        title: 'Schedule active',
        description: `Recurring generation for "${template.name}" is enabled.`,
      });
    },
    onError: (err: unknown) => {
      const failure = toTemplateError(err);
      toastBus.push({
        tone: 'error',
        title: 'Could not set the schedule',
        description: failure.title,
      });
    },
  });
}

export interface DeleteScheduleVariables {
  id: string;
}

/**
 * Removes a template's schedule (recurring generation stops). Consequential
 * action: the confirmation toast names the affected template (peak-end) using
 * the server-confirmed template, and the result carries `schedule: null` so
 * the toggle restores its off state from real data, not a guess.
 */
export function useDeleteSchedule() {
  const syncCache = useTemplateCacheSync();
  return useMutation({
    mutationFn: ({ id }: DeleteScheduleVariables) =>
      deleteSchedule(id)
        .then((result) => result.data)
        .catch((err) => {
          throw toTemplateError(err);
        }),
    onSuccess: (template) => {
      syncCache(template);
      toastBus.push({
        tone: 'success',
        title: 'Schedule removed',
        description: `Recurring generation for "${template.name}" has been stopped.`,
      });
    },
    onError: (err: unknown) => {
      const failure = toTemplateError(err);
      toastBus.push({
        tone: 'error',
        title: 'Could not remove the schedule',
        description: failure.title,
      });
    },
  });
}
