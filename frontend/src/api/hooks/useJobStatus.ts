// Shared-logic hook for async generation-job polling (§4.3 async-with-polling).
// `POST /reports/generate` answers 202 + { job_id, status_url } for large-range
// work; WebSocket/SSE are out of scope, so this hook long-polls
// `GET /reports/jobs/{jobId}` through the service layer and mirrors the backend
// job FSM (Queued → Running → Succeeded | Failed | Cancelled) into the Zustand
// generationSlice, which stays the single source of truth for progress UI.
//
// Invariants:
// - Single-flight per job: the stable query key ['job', jobId] makes TanStack
//   Query deduplicate, so at most one poll is ever in flight for a job.
// - Abort-first, write-second: every store write and every onComplete
//   invocation is gated on `signal.aborted` and the current jobId, so an
//   unmount or job switch can never strand a timer, resurrect a ghost state,
//   or fire a toast on a screen the user has left (Nielsen #3).
// - Closed error map: user-facing strings come exclusively from utils/errorCopy
//   static copy — raw `err.message`/`detail` never reach the store (CWE-79).
// - jobId is validated opaque-shaped before any URL is built; nothing but the
//   opaque id travels in the request path (§6.10 sensitive-display rule).

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';

import { getJobStatus } from '@/api/reports';
import {
  useGenerationStore,
  selectGenerationStatus,
  selectGenerationProgress,
  selectGenerationEtaSeconds,
  selectGenerationReportId,
  selectGenerationError,
} from '@/app/store';
import type { GenerationError } from '@/app/store';
import { computeBackoff } from '@/utils/backoff';
import { describeError } from '@/utils/errorCopy';

// Derived from the service signature instead of importing JobStatus from
// '@/types/report' directly: one source of truth, no duplicated wire shape.
type JobWire = Awaited<ReturnType<typeof getJobStatus>>['data'];
type JobStatusResult = Awaited<ReturnType<typeof getJobStatus>>;

/** Exhaustive UI discriminant; `'unavailable'` is the fail-safe for unrecognized backend status values. */
export type JobUiState =
  | 'idle'
  | 'queued'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'cancelled'
  | 'unavailable';

export interface UseJobStatusResult {
  state: JobUiState;
  /** 0–100; while `state === 'queued'`, 0 means unknown (render an indeterminate bar). */
  progress: number;
  /** `-1` is the explicit "estimating…" sentinel — never a blank ETA. */
  etaSeconds: number;
  reportId?: string;
  error: string | null;
  /** True exactly while the backoff scheduler is active; terminal states flip it to false definitively. */
  isPolling: boolean;
  /** Transient throttle ("system busy"), never an error state. */
  isRateLimited: boolean;
  /** 401 mid-poll: polling stopped silently for the global auth guard to handle. */
  sessionExpired: boolean;
  /** Stops watching without a terminal store write; server-side cancellation is the consumer's own dispatch. */
  cancel: () => void;
}

// Defense-in-depth duplicate of the service-layer guard: an id arriving from a
// deep link must never reach the URL builder unvalidated (CWE-22 posture).
const JOB_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

const JOB_WIRE_STATES: ReadonlySet<string> = new Set([
  'queued',
  'running',
  'succeeded',
  'failed',
  'cancelled',
]);

const BACKOFF_BASE_MS = 1000;
const BACKOFF_FACTOR = 2;
// 30 s is acceptable staleness only while Queued (low anxiety); once Running,
// 5 s keeps the progress animation alive (Doherty) and past 75 % the step
// resets to base so the interval tightens as completion nears (Goal Gradient).
const BACKOFF_MAX_MS = 30000;
const RUNNING_MAX_MS = 5000;
// Floor holds even against `Retry-After: 0` — the client never hammers the endpoint.
const POLL_FLOOR_MS = 1000;
const NEAR_COMPLETION_PCT = 75;
// After this much cumulative silent throttle/backoff the user must see an
// acknowledged retry prompt, not a frozen spinner.
const RATE_LIMIT_ESCALATION_MS = 60000;
// Retry-After beyond this is treated as "service effectively down" and
// escalated to 'unavailable' rather than scheduling an absurd timer.
const RETRY_AFTER_MAX_MS = 300000;
const CONSECUTIVE_TRANSIENT_ERRORS_BEFORE_UNAVAILABLE = 3;
const MAX_TRACKED_JOBS = 64;

/** 410 copy: errorCopy has no expired-job entry, so the closed map extends it here with a static, solution-oriented string. */
const JOB_EXPIRED_COPY =
  'This generation job has expired and is no longer available. Please submit a new report request.';

/** Generic copy for a malformed job id; the raw input is never echoed back. */
const INVALID_JOB_ID_COPY = 'Unable to fetch job status. Please retry.';

// Persisted across remounts of the same job (navigate away → back): restarting
// backoff from 1 s per mount would risk a 429 burst (Tesler's Law).
const backoffStepByJob = new Map<string, number>();

function rememberStep(jobId: string, step: number): void {
  // Delete-then-set keeps insertion order meaningful so the eviction below
  // discards the least recently polling job, bounding memory growth.
  backoffStepByJob.delete(jobId);
  backoffStepByJob.set(jobId, step);
  if (backoffStepByJob.size > MAX_TRACKED_JOBS) {
    const oldest = backoffStepByJob.keys().next().value;
    if (oldest !== undefined && oldest !== jobId) {
      backoffStepByJob.delete(oldest);
    }
  }
}

/** Duck-typed against ApiError/ProblemDetails — the same shape utils/backoff.ts relies on. */
interface PollErrorLike {
  status?: number;
  errorCode?: string;
  error_code?: string;
  correlationId?: string;
  correlation_id?: string;
  retryAfter?: number;
  retry_after?: number;
}

function readStatus(err: unknown): number | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const { status } = err as PollErrorLike;
  return typeof status === 'number' && Number.isFinite(status) ? status : undefined;
}

function readRetryAfterMs(err: unknown): number {
  if (typeof err !== 'object' || err === null) return 0;
  const source = err as PollErrorLike;
  const raw = source.retryAfter ?? source.retry_after;
  // Untrusted header value: only finite positive numbers are honored.
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw <= 0) return 0;
  return raw * 1000;
}

function readCode(err: unknown): string | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const source = err as PollErrorLike;
  const raw = source.errorCode ?? source.error_code;
  return typeof raw === 'string' ? raw : undefined;
}

function readCorrelationId(err: unknown): string | undefined {
  if (typeof err === 'object' && err !== null) {
    const source = err as PollErrorLike;
    const raw = source.correlationId ?? source.correlation_id;
    if (typeof raw === 'string') return raw;
  }
  return undefined;
}

function isAbortError(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { name?: string }).name === 'AbortError';
}

const SCREAMING_CODE_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;

/** Builds the 4-field store envelope from closed-map copy; only static strings reach the message. */
function toGenerationError(err: unknown, forcedCode?: string, forcedMessage?: string): GenerationError {
  const copy = describeError(err);
  const status = readStatus(err);
  const wireCode = readCode(err);
  const code =
    forcedCode ??
    (wireCode !== undefined && SCREAMING_CODE_PATTERN.test(wireCode)
      ? wireCode
      : status !== undefined
        ? `HTTP_${status}`
        : 'GENERATION_FAILED');
  return {
    code,
    message: forcedMessage ?? copy.detail,
    retryable: forcedCode === 'JOB_EXPIRED' ? false : copy.retryable,
    correlationId: readCorrelationId(err),
  };
}

/**
 * Polls `GET /reports/jobs/{jobId}` with exponential backoff and mirrors the job
 * into the generation store. Enabled only while `jobId` is a valid opaque id;
 * polling stops on terminal states, session expiry, cancellation, or escalation
 * to `'unavailable'`. `onComplete` fires exactly once per job on confirmed
 * success. Unmount aborts the in-flight request and suppresses all further writes.
 */
export function useJobStatus(
  jobId: string | null,
  opts?: { onComplete?: (reportId: string) => void },
): UseJobStatusResult {
  const validJobId = typeof jobId === 'string' && JOB_ID_PATTERN.test(jobId) ? jobId : null;
  const invalidJobId = jobId !== null && jobId !== undefined && validJobId === null;

  const status = useGenerationStore(selectGenerationStatus);
  const progress = useGenerationStore(selectGenerationProgress);
  const eta = useGenerationStore(selectGenerationEtaSeconds);
  const reportId = useGenerationStore(selectGenerationReportId);
  const genError = useGenerationStore(selectGenerationError);

  const [unavailable, setUnavailable] = useState(false);
  const [isRateLimited, setIsRateLimited] = useState(false);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [stopped, setStopped] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Mirrors so the refetchInterval callback and async continuations read fresh
  // values without re-subscribing the query on every flag change.
  const unavailableRef = useRef(false);
  const sessionExpiredRef = useRef(false);
  const stoppedRef = useRef(false);
  const rateLimitedRef = useRef(false);

  const flagUnavailable = useCallback((copy: string | null) => {
    unavailableRef.current = true;
    setUnavailable(true);
    setNotice(copy);
  }, []);

  const optsRef = useRef(opts);
  useEffect(() => {
    optsRef.current = opts;
  }, [opts]);

  const completedRef = useRef(false);
  const abortRef = useRef<AbortController | null>(null);
  const jobIdRef = useRef<string | null>(validJobId);
  const stepRef = useRef(0);
  const rateLimitedElapsedRef = useRef(0);
  const retryAfterOverrideRef = useRef(0);
  const transientErrorStreakRef = useRef(0);

  useEffect(() => {
    jobIdRef.current = validJobId;
    completedRef.current = false;
    stoppedRef.current = false;
    sessionExpiredRef.current = false;
    unavailableRef.current = false;
    rateLimitedRef.current = false;
    rateLimitedElapsedRef.current = 0;
    retryAfterOverrideRef.current = 0;
    transientErrorStreakRef.current = 0;
    stepRef.current = validJobId !== null ? backoffStepByJob.get(validJobId) ?? 0 : 0;
    setStopped(false);
    setSessionExpired(false);
    setUnavailable(false);
    setIsRateLimited(false);
    setNotice(null);
  }, [validJobId]);

  // Strict cancellation: an unmount must leave no orphaned timer and no late
  // store write; TanStack also cancels its own scheduler on observer teardown.
  useEffect(
    () => () => {
      abortRef.current?.abort();
    },
    [],
  );

  const queryFn = useCallback(
    async ({ signal }: { signal?: AbortSignal }): Promise<JobStatusResult> => {
      const id = validJobId;
      if (id === null) {
        throw new Error('useJobStatus: poll invoked without a valid job id');
      }
      // Own the controller so `cancel()` and unmount can interrupt the wire
      // trip even between TanStack's own scheduler cycles.
      const controller = new AbortController();
      abortRef.current = controller;
      const relayAbort = () => controller.abort();
      if (signal) {
        if (signal.aborted) {
          controller.abort();
        } else {
          signal.addEventListener('abort', relayAbort, { once: true });
        }
      }
      try {
        const result = await getJobStatus(id, controller.signal);
        // Abort-first, write-second: a response that raced an unmount or a job
        // switch is discarded — zero Zustand writes, zero onComplete calls.
        if (controller.signal.aborted || jobIdRef.current !== id) {
          return result;
        }
        const wire = result.data as Partial<JobWire> | null | undefined;
        const wireState = wire !== null && typeof wire === 'object' ? wire.state : undefined;
        if (typeof wireState !== 'string' || !JOB_WIRE_STATES.has(wireState)) {
          // Fail-safe: an unrecognized status must not leave a spinner
          // spinning forever under a false "running" label (Credibility).
          flagUnavailable(describeError({ status: 503 }).detail);
          return result;
        }
        useGenerationStore.getState().setFromJob(wire as JobWire);
        if (wireState === 'succeeded') {
          // Read back post-dispatch: completion is reported only when the
          // store confirmed succeeded AND holds a non-empty opaque reportId.
          const confirmedReportId = useGenerationStore.getState().reportId;
          if (!completedRef.current && typeof confirmedReportId === 'string' && confirmedReportId.length > 0) {
            completedRef.current = true;
            // Peak-End: no artificial delay, no focus operations here.
            optsRef.current?.onComplete?.(confirmedReportId);
          }
        }
        rateLimitedRef.current = false;
        retryAfterOverrideRef.current = 0;
        rateLimitedElapsedRef.current = 0;
        transientErrorStreakRef.current = 0;
        setIsRateLimited(false);
        return result;
      } catch (err) {
        if (isAbortError(err) || controller.signal.aborted || jobIdRef.current !== id) {
          // Caller-initiated cancellation propagates unwrapped (reports.ts
          // contract) and MUST NOT touch the store or surface copy.
          throw err;
        }
        const httpStatus = readStatus(err);
        if (httpStatus === 401) {
          // Session expiry is not a job failure: stop silently, let the global
          // auth guard redirect with navigation context preserved (§7).
          sessionExpiredRef.current = true;
          setSessionExpired(true);
          throw err;
        }
        if (httpStatus === 429) {
          // Transparent throttle, not an error: keep store state, honor
          // Retry-After (even beyond the client policy cap), escalate only
          // when the silent wait outgrows what a user should sit through.
          const retryAfterMs = Math.min(readRetryAfterMs(err), RETRY_AFTER_MAX_MS);
          const stepDelayMs = Math.max(
            POLL_FLOOR_MS,
            computeBackoff(stepRef.current, {
              baseMs: BACKOFF_BASE_MS,
              factor: BACKOFF_FACTOR,
              maxMs: BACKOFF_MAX_MS,
            }),
          );
          rateLimitedElapsedRef.current += Math.max(stepDelayMs, retryAfterMs);
          retryAfterOverrideRef.current = retryAfterMs;
          if (retryAfterMs >= RETRY_AFTER_MAX_MS || rateLimitedElapsedRef.current >= RATE_LIMIT_ESCALATION_MS) {
            flagUnavailable(describeError({ status: 429 }).detail);
          } else {
            rateLimitedRef.current = true;
            setIsRateLimited(true);
          }
          throw err;
        }
        if (httpStatus === 408 || httpStatus === 410 || httpStatus === 404) {
          // Terminal for this job: 408/410 surface the "no artifact was
          // persisted" / expired copy; the slice keeps failed → submitting
          // legal so an explicit Retry starts a fresh cycle.
          const forced = httpStatus === 410 ? { code: 'JOB_EXPIRED', message: JOB_EXPIRED_COPY } : undefined;
          useGenerationStore.getState().setFailed(toGenerationError(err, forced?.code, forced?.message));
          throw err;
        }
        if (httpStatus === 403) {
          useGenerationStore.getState().setFailed(toGenerationError(err));
          throw err;
        }
        if (httpStatus === undefined || httpStatus === 0 || httpStatus >= 500) {
          // Degraded backend / offline: keep trying with backoff and tell the
          // user the wait is acknowledged; escalate only after the streak cap.
          transientErrorStreakRef.current += 1;
          if (transientErrorStreakRef.current >= CONSECUTIVE_TRANSIENT_ERRORS_BEFORE_UNAVAILABLE) {
            flagUnavailable(describeError(httpStatus === undefined ? null : err).detail);
          }
          throw err;
        }
        // Other 4xx: definitive client-side rejection of this job.
        useGenerationStore.getState().setFailed(toGenerationError(err));
        throw err;
      } finally {
        if (signal) {
          signal.removeEventListener('abort', relayAbort);
        }
        if (abortRef.current === controller) {
          abortRef.current = null;
        }
      }
    },
    [validJobId, flagUnavailable],
  );

  const refetchInterval = useCallback((): number | false => {
    if (validJobId === null || stoppedRef.current || sessionExpiredRef.current || unavailableRef.current) {
      return false;
    }
    const generation = useGenerationStore.getState();
    if (generation.status !== 'queued' && generation.status !== 'running') {
      // Includes 'succeeded'/'failed' terminal stops and 'idle'/'submitting'
      // (a reset/cancel from outside must stop this watcher too).
      return false;
    }
    if (generation.progress >= NEAR_COMPLETION_PCT) {
      stepRef.current = 0;
    }
    const maxMs = generation.status === 'running' ? RUNNING_MAX_MS : BACKOFF_MAX_MS;
    let delay = computeBackoff(stepRef.current, {
      baseMs: BACKOFF_BASE_MS,
      factor: BACKOFF_FACTOR,
      maxMs,
    });
    if (rateLimitedRef.current && retryAfterOverrideRef.current > 0) {
      // Server Retry-After is authoritative over the client policy.
      delay = Math.max(delay, retryAfterOverrideRef.current);
    }
    stepRef.current += 1;
    rememberStep(validJobId, stepRef.current);
    return Math.max(POLL_FLOOR_MS, Math.round(delay));
  }, [validJobId]);

  const enabled = validJobId !== null && !stopped && !sessionExpired && !unavailable;

  useQuery({
    // Referentially stable key: parent re-renders never tear down and rebuild
    // the query (flicker/CLS guard). TanStack also enforces single-flight here.
    queryKey: ['job', validJobId],
    queryFn,
    enabled,
    refetchInterval,
    // Polling cadence is owned entirely by refetchInterval/backoff; TanStack
    // must not add its own retries on top of the store-mirrored FSM.
    retry: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    staleTime: 0,
  });

  const cancel = useCallback(() => {
    // Stops watching only; the consuming component dispatches its own
    // cancellation copy — the server owns the actual job cancellation.
    stoppedRef.current = true;
    setStopped(true);
    abortRef.current?.abort();
  }, []);

  const watching = validJobId !== null && !stopped && !sessionExpired && !unavailable;
  // Same predicate the scheduler evaluates, so `isPolling: false` is definitive:
  // no residual timer can leave the UI showing an active watcher.
  const isPolling = watching && (status === 'queued' || status === 'running');

  const state: JobUiState = useMemo(() => {
    if (validJobId === null) return 'idle';
    if (unavailable) return 'unavailable';
    switch (status) {
      case 'queued':
        return 'queued';
      case 'running':
        return 'running';
      case 'succeeded':
        return 'succeeded';
      case 'failed':
        // The slice collapses backend 'cancelled' into failed + typed code.
        return genError?.code === 'JOB_CANCELLED' ? 'cancelled' : 'failed';
      default:
        // idle/submitting while watching a known job: the 202 means the server
        // accepted the request, so "waiting for processing" is honest where
        // "idle" would strand the UI with no status at all. A stopped or
        // externally-reset watcher genuinely is idle.
        return watching ? 'queued' : 'idle';
    }
  }, [validJobId, unavailable, watching, status, genError?.code]);

  const error = useMemo(() => {
    if (invalidJobId) return INVALID_JOB_ID_COPY;
    return genError?.message ?? notice ?? null;
  }, [invalidJobId, genError?.message, notice]);

  return useMemo(
    () => ({
      state,
      progress,
      // -1 sentinel: the consuming panel renders "Estimating…" explicitly
      // instead of a dangling "ETA:" label (Nielsen #1).
      etaSeconds: eta ?? -1,
      reportId,
      error,
      isPolling,
      isRateLimited,
      sessionExpired,
      cancel,
    }),
    [state, progress, eta, reportId, error, isPolling, isRateLimited, sessionExpired, cancel],
  );
}
