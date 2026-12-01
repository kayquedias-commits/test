// Leaf resilience utility: exponential backoff + concurrency-limited retry queue.
// Deliberately imports nothing — apiClient imports this file, never the reverse.
// The retryability shape below is duck-typed against ApiError in ../api/client.ts.

export interface BackoffOptions {
  baseMs?: number;
  maxMs?: number;
  factor?: number;
  jitter?: number;
}

/** Structural shape shared with ApiError; retryability is decided from this alone. */
export interface RetryableErrorLike {
  status?: number;
  retryAfter?: number;
}

/** Task descriptor accepted by requestQueue.enqueue. `label` is for the UI indicator only — never render it as raw innerHTML. */
export interface QueuedTask<T> {
  task: () => Promise<T>;
  maxAttempts?: number;
  label?: string;
}

const DEFAULT_BASE_MS = 1000;
const DEFAULT_MAX_MS = 30000;
const DEFAULT_FACTOR = 2;
const DEFAULT_JITTER = 0.2;

// Security boundaries, not tuning knobs: not caller-overridable.
const MAX_CONCURRENCY = 2;
const MAX_ATTEMPTS_CAP = 4;
const QUEUE_CEILING = 50; // CWE-770 guard: bounded storage, still "queue, don't drop" for real workloads
const RETRY_AFTER_CAP_MS = 30000;

/** Random float in [0, 1) from CSPRNG when available — deterministic PRNGs would let an attacker predict retry windows. */
function randomUnit(): number {
  const c = globalThis.crypto;
  if (c && typeof c.getRandomValues === 'function') {
    const buf = new Uint32Array(1);
    c.getRandomValues(buf);
    return buf[0] / 2 ** 32;
  }
  return Math.random();
}

/**
 * Exponential backoff for `attempt` (0-based): min(base * factor^attempt, max) with ±jitter.
 * The 30s policy cap cannot be raised via opts; pass `jitter: 0` for deterministic values.
 */
export function computeBackoff(attempt: number, opts: BackoffOptions = {}): number {
  const baseMs = Math.max(0, opts.baseMs ?? DEFAULT_BASE_MS);
  const maxMs = Math.min(Math.max(0, opts.maxMs ?? DEFAULT_MAX_MS), DEFAULT_MAX_MS);
  const factor = opts.factor ?? DEFAULT_FACTOR;
  const jitter = Math.min(Math.max(opts.jitter ?? DEFAULT_JITTER, 0), 1);
  const safeAttempt = Math.max(0, Math.floor(attempt));
  const center = Math.min(baseMs * factor ** safeAttempt, maxMs);
  const multiplier = 1 + (randomUnit() * 2 - 1) * jitter;
  return Math.min(Math.max(0, center * multiplier), maxMs);
}

/** Error thrown when a queued task is abandoned via cancelAll (e.g. session expiry). */
export class QueueCancelledError extends Error {
  readonly isCancellation = true;
  constructor(message = 'Request cancelled') {
    super(message);
    this.name = 'QueueCancelledError';
  }
}

/** Error thrown immediately (task never queued) when the queue ceiling is reached. */
export class QueueOverflowError extends Error {
  readonly isOverflow = true;
  constructor(message = 'Too many queued requests; please wait a moment') {
    super(message);
    this.name = 'QueueOverflowError';
  }
}

function retryAfterMs(err: unknown): number {
  if (typeof err !== 'object' || err === null) return 0;
  const { retryAfter } = err as RetryableErrorLike;
  // Untrusted header value: only a finite positive number is honored, clamped to the policy cap.
  if (typeof retryAfter === 'number' && Number.isFinite(retryAfter) && retryAfter > 0) {
    return Math.min(retryAfter * 1000, RETRY_AFTER_CAP_MS);
  }
  return 0;
}

function isRetryable(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) return false;
  const { status } = err as RetryableErrorLike;
  if (status === 429 || status === 0 || status === 408) return true;
  return retryAfterMs(err) > 0;
}

interface QueueEntry {
  task: () => Promise<unknown>;
  maxAttempts: number;
  resolve: (value: unknown) => void;
  reject: (reason: unknown) => void;
}

interface TrackedTimer {
  id: ReturnType<typeof setTimeout>;
  cancel: () => void;
}

const queue: QueueEntry[] = [];
let running = 0;
const drainCallbacks = new Set<() => void>();
const timers = new Map<number, TrackedTimer>();
let timerSeq = 0;

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const key = ++timerSeq;
    timers.set(key, {
      id: setTimeout(() => {
        timers.delete(key);
        resolve();
      }, ms),
      cancel: () => {
        timers.delete(key);
        reject(new QueueCancelledError());
      },
    });
  });
}

function maybeDrain(): void {
  if (running !== 0 || queue.length !== 0) return;
  const callbacks = Array.from(drainCallbacks);
  drainCallbacks.clear();
  for (const cb of callbacks) {
    try {
      cb();
    } catch (err) {
      console.error('requestQueue onDrain callback failed', err);
    }
  }
}

function settle(
  entry: QueueEntry,
  settleWith: (resolve: (value: unknown) => void, reject: (reason: unknown) => void) => void,
): void {
  running -= 1;
  settleWith(entry.resolve, entry.reject);
  // Release the task closure — it may capture financial parameters that should not outlive the request.
  entry.task = () => Promise.resolve(undefined);
  pump();
  maybeDrain();
}

async function runEntry(entry: QueueEntry): Promise<void> {
  let attempt = 0;
  for (;;) {
    try {
      const value = await entry.task();
      settle(entry, (resolve) => resolve(value));
      return;
    } catch (err) {
      if (isRetryable(err) && attempt < entry.maxAttempts - 1) {
        attempt += 1;
        const delay = Math.max(retryAfterMs(err), computeBackoff(attempt - 1));
        try {
          await sleep(delay);
        } catch (cancelErr) {
          settle(entry, (_resolve, reject) => reject(cancelErr));
          return;
        }
        continue;
      }
      // Propagate the LAST error unchanged — ApiError sanitization is owned by ../api/client.ts.
      settle(entry, (_resolve, reject) => reject(err));
      return;
    }
  }
}

function pump(): void {
  while (running < MAX_CONCURRENCY && queue.length > 0) {
    const entry = queue.shift() as QueueEntry;
    running += 1;
    void runEntry(entry);
  }
}

/**
 * Runs `task`, re-running on retryable rejections (status 429/0/408 or a valid retryAfter)
 * after sleeping max(Retry-After, computeBackoff), up to maxAttempts (capped at 4).
 * Non-retryable rejections propagate immediately; exhausted retries reject with the LAST error.
 * pending() increments synchronously so consuming UIs can show feedback within the same tick.
 */
function enqueue<T>(queued: QueuedTask<T>): Promise<T> {
  if (pending() >= QUEUE_CEILING) {
    return Promise.reject(new QueueOverflowError());
  }
  const attempts = Math.min(
    Math.max(1, Math.floor(queued.maxAttempts ?? MAX_ATTEMPTS_CAP)),
    MAX_ATTEMPTS_CAP,
  );
  return new Promise<T>((resolve, reject) => {
    queue.push({
      task: queued.task,
      maxAttempts: attempts,
      resolve: resolve as (value: unknown) => void,
      reject,
    });
    pump();
  });
}

/** Count of queued (not-yet-started) plus in-flight tasks; 0 means idle. Drives the peak-load indicator. */
function pending(): number {
  return queue.length + running;
}

/** Registers a callback fired exactly once the next time pending() hits 0. Returns an unsubscribe for component teardown. */
function onDrain(cb: () => void): () => void {
  drainCallbacks.add(cb);
  return () => {
    drainCallbacks.delete(cb);
  };
}

/**
 * Graceful abandonment (session timeout): clears and rejects every pending backoff
 * sleep, rejects not-yet-started queued tasks with `reason` (or QueueCancelledError),
 * and releases their task closures. In-flight executions are allowed to settle.
 */
function cancelAll(reason?: Error): void {
  // Clear-then-reject synchronously so no stale timer can re-enter the retry loop
  // with a now-invalid token after the session is torn down.
  for (const timer of timers.values()) {
    clearTimeout(timer.id);
    timer.cancel();
  }
  timers.clear();
  const abandoned = queue.splice(0, queue.length);
  for (const entry of abandoned) {
    entry.task = () => Promise.resolve(undefined);
    entry.reject(reason instanceof Error ? reason : new QueueCancelledError());
  }
  maybeDrain();
}

/** Shared request queue: queues rather than drops on 429/timeout; consumed by apiClient and useJobStatus. */
export const requestQueue = {
  enqueue,
  pending,
  onDrain,
  cancelAll,
};
