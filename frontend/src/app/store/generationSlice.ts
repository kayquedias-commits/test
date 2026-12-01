/**
 * Generation-lifecycle state machine — the single source of truth for the
 * report-generation job status consumed by the wizard, ProgressStepper,
 * AsyncProgress widgets, and toasts, so those surfaces can never disagree.
 *
 * The FSM mirrors the backend contract exactly:
 * `idle → submitting → (queued → running)? → succeeded | failed`, with
 * `reset()` returning to `idle` from any state. Illegal transitions are
 * IGNORED with a dev-only warning, never thrown: a late async callback (a
 * stale 200 after `reset()`, a poll after a manual cancel) must not be able
 * to resurrect a ghost state or crash the React tree (Nielsen #5).
 *
 * This slice is pure state: no timers, no fetch, no derived flags. The
 * watchdog, polling cadence, and idempotency-key generation live in the
 * hooks/api layer; `queuedActionCount` is fed by the request queue in
 * `api/client.ts`/`utils/backoff.ts` as an already-aggregated integer.
 *
 * @security No persistence middleware, by design: status/error/opaque-ID
 * state must never survive a reload into sessionStorage where a same-origin
 * script or extension could read a stale `error.message` (CWE-525 posture).
 * Durable parameter drafts belong to `reportParametersSlice`; here a failed
 * or cancelled generation correctly vanishes on reload (peak-end: the user
 * returns to a clean wizard).
 *
 * @security Every server-sourced string retained here (`jobId`, `reportId`,
 * `error.code`, `error.message`, `error.correlationId`) is UNTRUSTED and
 * must reach the DOM exclusively via framework text nodes — never
 * dangerouslySetInnerHTML, v-html, or innerHTML (CWE-79). Structural guards
 * here (opaque-ID shape checks, numeric clamps, message length cap) reduce
 * attack surface but do not encode; render-time neutralization remains the
 * presentation layer's job.
 *
 * @security The store holds status metadata and opaque identifiers only —
 * never financial figures, entity names, or account codes — so nothing here
 * leaks material values into memory dumps or devtools beyond opaque IDs
 * (§6.10 sensitive-display rule).
 */

import { create } from 'zustand';

import type { JobStatus } from '@/types/report';

/** UI-facing lifecycle states. `'cancelled'` from the backend collapses into `'failed'` with a typed code. */
export type GenerationStatus = 'idle' | 'submitting' | 'queued' | 'running' | 'succeeded' | 'failed';

/**
 * Shaped error envelope. Producers (`api/client.ts` interceptor, hooks) must
 * pass exactly these four fields — never a raw fetch/axios error, `stack`, or
 * upstream body. `message` is human-language, solution-oriented copy already;
 * `retryable` is a required boolean so the banner never has to guess whether
 * to offer "Try Again" or only the IT-support reference.
 */
export interface GenerationError {
  code: string;
  message: string;
  retryable: boolean;
  correlationId?: string;
}

export interface GenerationState {
  status: GenerationStatus;
  /** Captured once on the first `queued` transition; opaque identifier only, never a URL fragment source on its own. */
  jobId?: string;
  /** Opaque identifier set when the synchronous 200 path or the async job succeeds. */
  reportId?: string;
  /**
   * Completion percentage 0–100. Contract with widgets: while `status === 'queued'`,
   * `0` means UNKNOWN and must render an indeterminate bar, never "0%".
   * While `status === 'running'`, `0` is a genuine determinate 0 %.
   */
  progress: number;
  /** `undefined` means the backend gave no estimate (render "Calculating…"); never defaults to 0. */
  etaSeconds?: number;
  /**
   * @internal Replay-safety handle only — the UUID itself is generated in
   * `utils/idempotency.ts`. Adopted once per cycle, reused across explicit
   * retries so the server deduplicates. Never log this value, never encode
   * it into a URL, query string, or telemetry payload.
   */
  idempotencyKey?: string;
  /** Backoff-queue depth ("System processing peak load" badge). Owned by the request queue, not this generation. */
  queuedActionCount: number;
  error?: GenerationError;
  /** Entry point for submit AND retry. Visual feedback must be dispatched synchronously before the fetch (Doherty < 400 ms). */
  setSubmitting(key: string): void;
  /** Reduces a polled `JobStatus` wire object into UI state. Never throws on malformed payloads. */
  setFromJob(j: JobStatus): void;
  /** Terminal transition for the synchronous 200 path. */
  setSucceeded(reportId: string): void;
  /**
   * Terminal transition carrying the API-layer error envelope. Accepts only
   * the 4-field shape from the error interceptor — do not pass raw
   * fetch/axios errors. Deliberately retains `idempotencyKey` (see body).
   */
  setFailed(err: GenerationState['error']): void;
  /** Feed from the 429/timeout request queue. Does not touch `status`. */
  setQueuedActionCount(n: number): void;
  /** Any → idle. Called by "Cancel / Discard" and by session-timeout (401/408) handling. */
  reset(): void;
}

// Opaque UUIDv4/ULID-style charset: excludes HTML metacharacters by
// construction, so no escaping gap exists at downstream text-node render.
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

// Display-path caps: an upstream echo must never stream an unbounded or
// absurdly-valued field into the render tree or an aria attribute.
const MAX_ERROR_MESSAGE_LENGTH = 1024;
const MAX_ERROR_CODE_LENGTH = 64;
const MAX_ETA_SECONDS = 86400;
const MAX_QUEUED_ACTION_COUNT = 999;

const JOB_STATES: ReadonlySet<JobStatus['state']> = new Set([
  'queued',
  'running',
  'succeeded',
  'failed',
  'cancelled',
]);

// Closed transition table. `failed → submitting` is the explicit Retry edge:
// retrying must NOT go through `reset()`, which would clear the idempotency
// key the server needs to deduplicate the re-submission.
const LEGAL_TRANSITIONS: Readonly<Record<GenerationStatus, ReadonlySet<GenerationStatus>>> = {
  idle: new Set(['submitting']),
  submitting: new Set(['queued', 'succeeded', 'failed']),
  queued: new Set(['running', 'succeeded', 'failed']),
  running: new Set(['succeeded', 'failed']),
  succeeded: new Set([]),
  failed: new Set(['submitting']),
};

const INITIAL_STATE: Readonly<Pick<GenerationState, 'status' | 'jobId' | 'reportId' | 'progress' | 'etaSeconds' | 'idempotencyKey' | 'error'>> =
  Object.freeze({
    status: 'idle',
    jobId: undefined,
    reportId: undefined,
    progress: 0,
    etaSeconds: undefined,
    idempotencyKey: undefined,
    error: undefined,
  });

function warnIgnored(from: GenerationStatus, to: GenerationStatus): void {
  if (import.meta.env.DEV) {
    console.warn(`[generationSlice] Ignored illegal transition: ${from} -> ${to}`);
  }
}

/** Adopts a server-sourced identifier only if it is opaque-shaped; a malformed or injected value is discarded, never stored. */
function toOpaqueId(value: unknown): string | undefined {
  return typeof value === 'string' && OPAQUE_ID_PATTERN.test(value) ? value : undefined;
}

function clampProgress(value: unknown): number {
  const n = Number(value);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(100, Math.trunc(n)));
}

function clampEta(value: number | null | undefined): number | undefined {
  if (value === null || value === undefined) return undefined;
  const n = Number(value);
  if (!Number.isFinite(n)) return undefined;
  return Math.max(0, Math.min(MAX_ETA_SECONDS, Math.trunc(n)));
}

function clampCount(value: unknown): number {
  const n = Number(value);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(MAX_QUEUED_ACTION_COUNT, Math.trunc(n)));
}

export const useGenerationStore = create<GenerationState>()((set, get) => ({
  ...INITIAL_STATE,

  queuedActionCount: 0,

  setSubmitting(key: string): void {
    const current = get().status;
    if (!LEGAL_TRANSITIONS[current].has('submitting')) {
      warnIgnored(current, 'submitting');
      return;
    }
    set({
      status: 'submitting',
      // Adopt-once: a double-click or a hook re-fire while a key is already
      // in flight must NOT overwrite it — the server deduplicates on the
      // original key, and replacing it would create a second artifact.
      idempotencyKey: get().idempotencyKey ?? toOpaqueId(key) ?? key,
      jobId: undefined,
      reportId: undefined,
      progress: 0,
      etaSeconds: undefined,
      error: undefined,
      // queuedActionCount intentionally untouched: it belongs to the shared
      // request queue, not to this generation cycle.
    });
  },

  setFromJob(j: JobStatus): void {
    const job = j as Partial<JobStatus> | null | undefined;
    if (typeof job !== 'object' || job === null || typeof job.state !== 'string' || !JOB_STATES.has(job.state)) {
      if (import.meta.env.DEV) {
        console.warn('[generationSlice] Ignored JobStatus payload with unrecognized state.');
      }
      return;
    }

    const current = get().status;
    const target: GenerationStatus =
      job.state === 'succeeded' ? 'succeeded' : job.state === 'failed' || job.state === 'cancelled' ? 'failed' : job.state;

    if (!LEGAL_TRANSITIONS[current].has(target)) {
      warnIgnored(current, target);
      return;
    }

    switch (job.state) {
      case 'queued': {
        set({ status: 'queued', jobId: get().jobId ?? toOpaqueId(job.job_id) });
        break;
      }
      case 'running': {
        set({
          status: 'running',
          jobId: get().jobId ?? toOpaqueId(job.job_id),
          progress: clampProgress(job.progress),
          etaSeconds: clampEta(job.eta_seconds),
        });
        break;
      }
      case 'succeeded': {
        // An ill-shaped report_id is discarded (reportId stays undefined);
        // the success transition itself stands — the backend said it is done.
        set({ status: 'succeeded', reportId: toOpaqueId(job.report_id), progress: 100, error: undefined });
        break;
      }
      case 'failed':
      case 'cancelled': {
        set({
          status: 'failed',
          error: {
            code: job.state === 'cancelled' ? 'JOB_CANCELLED' : toOpaqueId(job.error_code ?? '') ?? 'GENERATION_FAILED',
            // Distinguish system-cancelled from user-initiated so the user
            // does not fear they broke something (Nielsen #9).
            message:
              job.state === 'cancelled'
                ? 'Generation was cancelled. If you didn\u2019t initiate this, contact IT Support.'
                : 'Report generation failed. You can try again or contact IT Support.',
            retryable: job.state === 'failed',
          },
          // idempotencyKey deliberately retained through the failure path —
          // an explicit Retry re-sends the same key so the server
          // deduplicates instead of producing a second artifact.
        });
        break;
      }
    }
  },

  setSucceeded(reportId: string): void {
    const current = get().status;
    if (!LEGAL_TRANSITIONS[current].has('succeeded')) {
      warnIgnored(current, 'succeeded');
      return;
    }
    set({ status: 'succeeded', reportId: toOpaqueId(reportId), progress: 100, error: undefined });
  },

  setFailed(err: GenerationState['error']): void {
    const current = get().status;
    if (!LEGAL_TRANSITIONS[current].has('failed')) {
      warnIgnored(current, 'failed');
      return;
    }
    const raw = err ?? undefined;
    const message = typeof raw?.message === 'string' ? raw.message : 'Report generation failed. Please try again.';
    set({
      status: 'failed',
      error: {
        // Field-exact copy, never a spread of `err`: a foreign `stack` or
        // `detail_raw` key cannot ride into the store and reach a renderer.
        code: typeof raw?.code === 'string' ? raw.code.slice(0, MAX_ERROR_CODE_LENGTH) : 'GENERATION_FAILED',
        message: message.length > MAX_ERROR_MESSAGE_LENGTH ? `${message.slice(0, MAX_ERROR_MESSAGE_LENGTH)}\u2026` : message,
        retryable: Boolean(raw?.retryable),
        correlationId: toOpaqueId(raw?.correlationId),
      },
      // idempotencyKey deliberately retained (see setFromJob): the Retry
      // button must re-send the same key for server-side deduplication.
    });
  },

  setQueuedActionCount(n: number): void {
    set({ queuedActionCount: clampCount(n) });
  },

  reset(): void {
    set({
      ...INITIAL_STATE,
      // Clearing the key is what makes the NEXT submission a genuinely new
      // cycle: utils/idempotency.ts mints a fresh UUID, unlike the
      // retry-after-failure path which intentionally reuses the old one.
      queuedActionCount: get().queuedActionCount,
    });
  },
}));

/** Components must subscribe via these atomic field selectors (or `useShallow` for 2+ fields), never the whole store, to keep INP ≤ 200 ms during 1 Hz job polling. */
export const selectGenerationStatus = (state: GenerationState): GenerationStatus => state.status;
export const selectGenerationJobId = (state: GenerationState): string | undefined => state.jobId;
export const selectGenerationReportId = (state: GenerationState): string | undefined => state.reportId;
export const selectGenerationProgress = (state: GenerationState): number => state.progress;
export const selectGenerationEtaSeconds = (state: GenerationState): number | undefined => state.etaSeconds;
export const selectGenerationError = (state: GenerationState): GenerationError | undefined => state.error;
export const selectQueuedActionCount = (state: GenerationState): number => state.queuedActionCount;
/** Read-only handle for the api layer's retry path; never log or URL-encode. */
export const selectIdempotencyKey = (state: GenerationState): string | undefined => state.idempotencyKey;
