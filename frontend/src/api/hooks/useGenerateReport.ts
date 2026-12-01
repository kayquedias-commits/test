// Shared-logic hook bridging `POST /reports/generate` and the client-state
// stores (§4.1, the product's primary action). Owns three contracts that must
// never be delegated to the UI: idempotency-key lifecycle (this hook is the
// sole generation orchestrator over utils/idempotency.ts), the synchronous-
// vs-asynchronous 200/202 handoff, and key retention/release per error class.
// The report cache is deliberately NOT written here — artifacts enter the
// store only through useReportQuery's normalisation, so a report can only
// ever come in through one door.
//
// Invariants:
// - One key per logical submission: submissionId is a pure digest of the
//   request, so a retry or an impatient re-click replays the same key and the
//   server deduplicates; any edited parameter yields a new id, keeping a
//   modified request out of the backend's 409 IdempotencyConflict path.
// - No useEffect, no timers: remounting the wizard (React 18 StrictMode
//   double-invoke) can never fire a duplicate POST.
// - retry: false — apiClient owns 429/timeout queueing; a second retry layer
//   would multiply in-flight generations during month-end peaks.
// - Store writes go exclusively through generationSlice's FSM actions
//   (setSubmitting / setFromJob / setSucceeded / setFailed), never raw
//   setState: a late callback is ignored by the slice, not crash-rendered.
// - Authority stays server-side: nothing here decides whether generation is
//   permitted, and parameters travel unmodified — client-side "sanitizing"
//   would desync the exact bytes the authoritative validation expects.
// - Copy is the UI layer's job: this hook classifies (RETRYABLE_KEY_STATUS)
//   and stores the 4-field envelope built from static errorCopy strings only
//   (server text never enters the store; CWE-79 posture).

import { useCallback } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import type { UseMutationResult } from '@tanstack/react-query';

import { generateReport, isSyncResult } from '@/api/reports';
import { useGenerationStore, useReportParametersStore } from '@/app/store';
import type { GenerationError } from '@/app/store';
import type { GenerateRequest } from '@/types/report';
import { describeError } from '@/utils/errorCopy';
import { createIdempotencyKey, peekIdempotencyKey, resetIdempotencyKey } from '@/utils/idempotency';

/** Successful outcome envelope: ApiResult over the 200 `completed` / 202 `queued` discriminated union. */
type GenerateResponse = Awaited<ReturnType<typeof generateReport>>;

/**
 * Statuses after which a failed submission may safely replay the same key:
 * 408 persisted no artifact, 429 is queued-for-retry, 5xx says nothing was
 * sealed. Mirrors apiClient's retry/queue classes as a safety net if the
 * client's own policy is ever bypassed by a direct service call.
 */
export const RETRYABLE_KEY_STATUS: readonly number[] = Object.freeze([408, 429, 500, 502, 503, 504]);

// Non-cryptographic FNV-1a: this digest is a deduplication key, not a
// security token, and must stay synchronous (crypto.subtle is async). Two
// salted passes shrink the accidental-collision surface of the key registry.
const FNV_OFFSET_BASIS = 0x811c9dc5;
const FNV_PRIME = 0x01000193;

function fnv1a32(input: string): number {
  let hash = FNV_OFFSET_BASIS;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, FNV_PRIME);
  }
  return hash >>> 0;
}

function hex32(value: number): string {
  return value.toString(16).padStart(8, '0');
}

// Distinguishes an absent field from the literal string "null", so a real
// value can never collide with an omitted one in the digest.
const ABSENT = '∅';

function scalar(value: unknown): string {
  if (value === undefined || value === null) return ABSENT;
  return String(value);
}

// Plain Array#sort (code-unit order): a locale-aware comparator would make
// the digest runtime-dependent and could silently rotate an in-flight key.
function sortedJoin(values: readonly string[]): string {
  return [...values].sort().join(',');
}

function canonicalFilters(filters: GenerateRequest['filters'] | undefined): string {
  return (filters ?? [])
    .map((f) => [scalar(f?.dimension), scalar(f?.op), sortedJoin(f?.values ?? [])].join(':'))
    .sort()
    .join(';');
}

function canonicalFormatting(options: GenerateRequest['formatting_options'] | undefined): string {
  if (options === undefined || options === null) return ABSENT;
  const parts: string[] = [];
  const precision = options.precision;
  if (precision !== undefined && precision !== null) {
    for (const key of Object.keys(precision).sort()) {
      parts.push(`${key}=${scalar((precision as Record<string, unknown>)[key])}`);
    }
  }
  if (options.column_visibility !== undefined) {
    parts.push(`column_visibility=${sortedJoin(options.column_visibility)}`);
  }
  return parts.sort().join('&');
}

/**
 * Deterministic, order-stable digest identifying one logical submission:
 * identical parameters ⇒ identical id ⇒ identical idempotency key; any
 * edited parameter yields a new id, so a modified request is correctly a new
 * submission rather than a key-reuse 409. Pure — no clock, no RNG, no
 * locale-sensitive comparison, stable across module reloads.
 */
export function buildSubmissionId(params: GenerateRequest): string {
  const canonical = [
    scalar(params?.report_type),
    scalar(params?.period_start),
    scalar(params?.period_end),
    scalar(params?.entity_id),
    scalar(params?.fiscal_calendar_id),
    `F:${canonicalFilters(params?.filters)}`,
    `O:${canonicalFormatting(params?.formatting_options)}`,
  ].join('|');
  return `${hex32(fnv1a32(canonical))}${hex32(fnv1a32(`${canonical}salt`))}`;
}

// Structural read of ApiError's shape (client.ts is outside this module's
// import surface, and instanceof would couple to it anyway). ApiError
// satisfies this shape exactly; nothing beyond these fields is trusted.
interface ApiErrorLike {
  status?: number;
  errorCode?: string;
  error_code?: string;
  correlationId?: string;
  correlation_id?: string;
}

function readStatus(err: unknown): number | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const { status } = err as ApiErrorLike;
  return typeof status === 'number' && Number.isFinite(status) ? status : undefined;
}

function readCode(err: unknown): string | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const source = err as ApiErrorLike;
  const raw = source.errorCode ?? source.error_code;
  return typeof raw === 'string' ? raw : undefined;
}

function readCorrelationId(err: unknown): string | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const source = err as ApiErrorLike;
  const raw = source.correlationId ?? source.correlation_id;
  return typeof raw === 'string' ? raw : undefined;
}

function isAbortError(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { name?: string }).name === 'AbortError';
}

// The mutation context may or may not carry the signal depending on the
// TanStack minor; reading it structurally keeps cancel-aborts working
// either way, and the fetch simply runs uncanceled when it is absent.
function readSignal(context: unknown): AbortSignal | undefined {
  if (typeof context !== 'object' || context === null) return undefined;
  const { signal } = context as { signal?: unknown };
  return signal instanceof AbortSignal ? signal : undefined;
}

/** Key-retention decision: transport-class failures persisted nothing, so replaying the key is the safe identity. */
function retryableKeyStatus(err: unknown): boolean {
  const status = readStatus(err);
  // Unknown-shape throws (TypeError, offline fetch) keep the key: the draft
  // is already persisted and server-side dedupe makes a resubmit safe.
  if (status === undefined) return true;
  return RETRYABLE_KEY_STATUS.includes(status);
}

const SCREAMING_CODE_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;

/** Builds the 4-field store envelope from closed-map errorCopy only — raw server `message`/`detail` never enter the store. */
function toGenerationError(err: unknown): GenerationError {
  const copy = describeError(err);
  const status = readStatus(err);
  const wireCode = readCode(err);
  const code =
    wireCode !== undefined && SCREAMING_CODE_PATTERN.test(wireCode)
      ? wireCode
      : status !== undefined
        ? `HTTP_${status}`
        : 'GENERATION_FAILED';
  return {
    code,
    message: copy.detail,
    retryable: copy.retryable,
    correlationId: readCorrelationId(err),
  };
}

/** Reuse-on-retry contract: peek first so retries replay the bound UUID; mint (and bind) only once per logical submission. */
function keyForSubmission(submissionId: string): string {
  return peekIdempotencyKey(submissionId) ?? createIdempotencyKey(submissionId);
}

// The registry keys on submissionId while the store holds only the UUID, so
// the most recent submission id is tracked here for the Discard path.
let lastSubmissionId: string | undefined;

/**
 * Wraps `POST /reports/generate` as a TanStack Query mutation. Returns the
 * mutation directly: `isPending` is the single source of truth for the
 * wizard's submit CTA and its Ctrl+Enter gate; `data` carries the
 * discriminated 200/202 outcome. No toast, modal, or navigation is raised
 * here — the hook sets state, the UI speaks.
 */
export function useGenerateReport(): UseMutationResult<GenerateResponse, Error, GenerateRequest, unknown> {
  const queryClient = useQueryClient();

  return useMutation<GenerateResponse, Error, GenerateRequest, unknown>({
    onMutate: (variables) => {
      const submissionId = buildSubmissionId(variables);
      lastSubmissionId = submissionId;
      // Synchronous, no awaits before this call: the store flip and
      // TanStack's isPending land in the same paint (Doherty < 100 ms).
      const generation = useGenerationStore.getState();
      // A prior terminal cycle (succeeded/queued/running) has no legal
      // `submitting` edge; reset() is legal from any state and the registry —
      // not the store's handle — owns key identity, so a deliberate repeat
      // of the same parameters still replays its bound key.
      if (generation.status !== 'idle' && generation.status !== 'failed') {
        generation.reset();
      }
      generation.setSubmitting(keyForSubmission(submissionId));
      // The draft is saved before the response can fail — a session dying
      // mid-flight must find the parameters already in sessionStorage.
      useReportParametersStore.getState().persist();
    },

    mutationFn: (variables, context) =>
      generateReport(variables, keyForSubmission(buildSubmissionId(variables)), readSignal(context)),

    onSuccess: (result, variables) => {
      const res = result.data;
      if (isSyncResult(res)) {
        // Terminal FSM transition plus the opaque id the renderer routes on;
        // the artifact itself reaches the cache via useReportQuery only.
        useGenerationStore.getState().setSucceeded(res.report.report_metadata.report_id);
      } else {
        // 202 handoff: record the job once; useJobStatus takes over and
        // advances queued → running → succeeded|failed via setFromJob.
        // `status_url` is deliberately not stored — requests re-derive from
        // job_id through the validated service path.
        useGenerationStore.getState().setFromJob({ job_id: res.job_id, state: 'queued', progress: 0 });
      }
      // Scoped invalidation: only the history list refetches (INP budget).
      queryClient.invalidateQueries({ queryKey: ['reports'] });
      // A completed submission releases its key: a later, deliberate repeat
      // of identical parameters must create a new version, not replay.
      resetIdempotencyKey(buildSubmissionId(variables));
    },

    onError: (err, variables) => {
      if (isAbortError(err)) {
        // Cancel ≠ failed: no error copy, FSM returns to idle; the registry
        // key stays bound so re-submitting the same parameters replays it.
        useGenerationStore.getState().reset();
        return;
      }
      // 401 keeps status 'failed' + the key + the persisted draft while
      // apiClient redirects with navigation context; the UI suppresses the
      // copy for the UNAUTHORIZED/HTTP_401 code (no failure toast).
      useGenerationStore.getState().setFailed(toGenerationError(err));
      const status = readStatus(err);
      // Release on 400/403/409/422 (the user edits parameters, which yields
      // a new submission id anyway); retain on 408/429/5xx and 401.
      if (status !== 401 && !retryableKeyStatus(err)) {
        resetIdempotencyKey(buildSubmissionId(variables));
      }
      if (status === undefined) {
        // Developer channel only: identifiers alone — never the request
        // body (financial parameters) and never server text (§8.1).
        console.error('[useGenerateReport] Unexpected error', {
          name: err instanceof Error ? err.name : typeof err,
          correlationId: readCorrelationId(err),
        });
      }
    },

    retry: false,
    throwOnError: false,
    // Keeps the terminal result available for back/forward without a refetch.
    gcTime: 5 * 60_000,
  });
}

/**
 * The wizard's Discard: rotates the submission key, clears the generation
 * FSM, and purges the draft. Distinct from `mutation.reset()` — cancelling
 * an in-flight submit aborts the request and keeps the key so the same
 * parameters can be resubmitted; Discard is the intentional "start over" and
 * must never replay the old key.
 */
export function useResetGeneration(): () => void {
  return useCallback(() => {
    if (lastSubmissionId !== undefined) {
      resetIdempotencyKey(lastSubmissionId);
      lastSubmissionId = undefined;
    }
    useGenerationStore.getState().reset();
    // Discard means discard: the sessionStorage draft goes too.
    useReportParametersStore.getState().reset();
  }, []);
}
