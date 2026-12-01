/**
 * Contract suite for the SPA's sole HTTP boundary (apiClient) and the two resilience
 * utilities it composes: the backoff queue and the idempotency registry.
 *
 * Three behaviours are load-bearing for financial-data integrity and are asserted first,
 * because a regression in any of them silently corrupts user work:
 *   1. 429 answers queue the request — they are never dropped.
 *   2. An idempotency key is stable across every retry and resubmit of one submission.
 *   3. A 401 hands the attempted request's navigation context to the auth layer.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { http, HttpResponse } from 'msw';

import { ApiError, apiClient } from './client';
import {
  QueueCancelledError,
  QueueOverflowError,
  computeBackoff,
  requestQueue,
} from '@/utils/backoff';
import {
  createIdempotencyKey,
  peekIdempotencyKey,
  resetIdempotencyKey,
} from '@/utils/idempotency';
import { API_BASE, CORR_TIMEOUT, server } from '../test/mocks';

const authStub = vi.hoisted(() => ({ token: null as string | null }));

// The client reads the bearer token from the token store only; seeding that store in
// memory keeps the credential out of every Storage object under assertion.
vi.mock('@/auth/tokenStore', () => ({
  getAccessToken: () => authStub.token,
}));

/** Synthetic alg-none token: JWT-shaped for header assertions, unusable as a credential. */
const FAKE_JWT = 'eyJhbGciOiJub25lIiwiYWxnIjoiZmFrZSJ9.eyJzdWIiOiJ0ZXN0LXN1YiJ9.not-a-real-signature';
const CSRF_COOKIE_VALUE = 'csrf-mock-token-1';
const CSRF_CAPTURED_VALUE = 'csrf-mock-token-2';

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
/** Strict lowercase-hex UUID: rejects CRLF, non-ASCII and oversized correlation ids. */
const UUID_STRICT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const JWT_SHAPED = /eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}/;

const GENERATE_PATH = '/reports/generate';
const REPORTS_PATH = '/reports';
const REPORT_PATH = '/reports/rpt-mock-0001';
const EXPORT_PATH = '/reports/rpt-mock-0001/export';

/** Server text chosen to prove untrusted detail is never copied into localized copy. */
const UNTRUSTED_DETAIL = '<img onerror=alert(1) src=x>';

function generateBody(): Record<string, unknown> {
  return {
    report_type: 'income_statement',
    period_start: '2024-07-01',
    period_end: '2024-09-30',
    entity_id: 'ent-mock-0001',
    filters: [],
    formatting_options: {},
    amount_hint: -1234.56,
  };
}

interface ProblemInit {
  status: number;
  title: string;
  detail?: string;
  errorCode?: string;
  correlationId?: string;
  retryAfter?: number;
  headers?: Record<string, string>;
}

function problemResponse(init: ProblemInit): Response {
  const body: Record<string, unknown> = {
    type: 'about:blank',
    title: init.title,
    status: init.status,
  };
  if (init.detail !== undefined) body.detail = init.detail;
  if (init.errorCode !== undefined) body.error_code = init.errorCode;
  if (init.correlationId !== undefined) body.correlation_id = init.correlationId;
  if (init.retryAfter !== undefined) body.retry_after = init.retryAfter;
  return HttpResponse.json(body, {
    status: init.status,
    headers: { 'Content-Type': 'application/json', ...init.headers },
  });
}

function rateLimitedResponse(retryAfter = 1): Response {
  return problemResponse({
    status: 429,
    title: 'Too Many Requests',
    detail: 'System processing peak load. Please retry shortly.',
    errorCode: 'RATE_LIMITED',
    correlationId: 'corr-mock-0002',
    headers: { 'Retry-After': String(retryAfter) },
  });
}

function okJson(payload: unknown = { ok: true }): Response {
  return HttpResponse.json(payload, { status: 200, headers: { 'Content-Type': 'application/json' } });
}

/**
 * Advances fake time in fixed steps until `done` is true, so assertions never depend on
 * exact jitter timing while still exercising the real backoff sleeps.
 */
async function advanceUntil(done: () => boolean, stepMs = 100, totalMs = 6000): Promise<void> {
  for (let elapsed = 0; elapsed <= totalMs && !done(); elapsed += stepMs) {
    await vi.advanceTimersByTimeAsync(stepMs);
  }
}

type Outcome<T> = { status: 'pending' | 'fulfilled' | 'rejected'; value?: T; error?: unknown };

/**
 * Awaiting a retried call directly would stall forever: its backoff `sleep` is a fake
 * timer. This drives the clock while observing the promise, then reports where it landed.
 */
async function settleWithTimers<T>(promise: Promise<T>, totalMs = 20_000): Promise<Outcome<T>> {
  const outcome: Outcome<T> = { status: 'pending' };
  void promise.then(
    (value) => {
      outcome.status = 'fulfilled';
      outcome.value = value;
    },
    (error: unknown) => {
      outcome.status = 'rejected';
      outcome.error = error;
    },
  );
  await advanceUntil(() => outcome.status !== 'pending', 200, totalMs);
  return outcome;
}

async function rejectionOf(promise: Promise<unknown>): Promise<Record<string, unknown>> {
  return promise.then(
    () => {
      throw new Error('Expected the promise to reject, but it resolved.');
    },
    (err: unknown) => (err ?? {}) as Record<string, unknown>,
  );
}

async function expectAbortError(promise: Promise<unknown>): Promise<void> {
  const reason = await rejectionOf(promise);
  expect(reason.name).toBe('AbortError');
}

function hasField(target: object, field: string): boolean {
  return Object.prototype.hasOwnProperty.call(target, field);
}

/**
 * Forces `crypto.getRandomValues` to yield a fixed unit value, pinning the exact jitter
 * extremes. Jitter is CSPRNG-sourced in backoff.ts, so seeding Math.random has no effect.
 */
function stubRandomUnit(unit: 0 | 1): void {
  vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(((buffer: ArrayBufferView | null) => {
    if (buffer instanceof Uint32Array) buffer.fill(unit === 0 ? 0 : 0xffffffff);
    return buffer;
  }) as typeof crypto.getRandomValues);
}

function stubFetchRejectingOnAbort(): { calls: () => number } {
  let count = 0;
  const spy = vi.fn(
    () =>
      new Promise<Response>((_resolve, reject) => {
        count += 1;
        queueMicrotask(() => {
          const abortErr = new Error('The request was aborted');
          abortErr.name = 'AbortError';
          reject(abortErr);
        });
      }),
  );
  vi.stubGlobal('fetch', spy);
  return { calls: () => count };
}

let consoleLines: string[] = [];
let setItemCalls: unknown[][] = [];

beforeEach(() => {
  vi.useFakeTimers();
  authStub.token = FAKE_JWT;
  document.cookie = `csrf_token=${CSRF_COOKIE_VALUE}; path=/`;

  consoleLines = [];
  const capture = (...args: unknown[]) => {
    consoleLines.push(args.map((arg) => (typeof arg === 'string' ? arg : '')).join(' '));
  };
  vi.spyOn(console, 'log').mockImplementation(capture);
  vi.spyOn(console, 'warn').mockImplementation(capture);
  vi.spyOn(console, 'error').mockImplementation(capture);

  const setItemSpy = vi.spyOn(Storage.prototype, 'setItem');
  setItemCalls = setItemSpy.mock.calls;
});

afterEach(async () => {
  apiClient.setUnauthorizedHandler(null);
  // Releases every queued entry before the clock is restored, so no fake timer survives.
  requestQueue.cancelAll();
  vi.useRealTimers();

  // A 429 leaves a rate-limit marker in the client module; a 2xx clears it so the next
  // test starts from an unblocked queue instead of silently taking the queue path.
  await apiClient.request('/health', { skipQueue: true, maxRetries: 0 }).catch(() => undefined);

  const leaked = consoleLines.filter((line) => JWT_SHAPED.test(line) || /Bearer\s+\S{20,}/.test(line));
  const tokenWrites = setItemCalls.filter(
    (call) => typeof call[1] === 'string' && JWT_SHAPED.test(call[1]),
  );
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  expect(leaked).toEqual([]);
  expect(tokenWrites).toEqual([]);
});

describe('429 rate limit: queue, do not drop', () => {
  describe('computeBackoff envelope (1 s floor, 30 s ceiling)', () => {
    it('attempt 0 without jitter → exactly the 1 s floor', () => {
      expect(computeBackoff(0, { jitter: 0 })).toBe(1000);
    });

    it('successive attempts without jitter → exponential 1 s, 2 s, 4 s, 8 s, 16 s', () => {
      const delays = [0, 1, 2, 3, 4].map((attempt) => computeBackoff(attempt, { jitter: 0 }));
      expect(delays).toEqual([1000, 2000, 4000, 8000, 16000]);
    });

    it('20 successive attempts → non-decreasing and every delay at or below the 30 s cap', () => {
      const delays = Array.from({ length: 20 }, (_unused, attempt) => computeBackoff(attempt, { jitter: 0 }));
      expect(delays.filter((delay) => delay > 30_000)).toEqual([]);
      expect(delays.slice(1).filter((delay, index) => delay < (delays[index] as number))).toEqual([]);
      expect(delays[19]).toBe(30_000);
    });

    it('a caller-supplied maxMs → the 30 s policy ceiling still holds', () => {
      expect(computeBackoff(12, { jitter: 0, maxMs: 600_000, baseMs: 5000 })).toBe(30_000);
    });

    it('default jitter → every delay stays inside the ±20 % band and both edges are reached', () => {
      const center = computeBackoff(2, { jitter: 0 });
      const samples = Array.from({ length: 300 }, () => computeBackoff(2));
      expect(samples.filter((delay) => delay < center * 0.8 - 1 || delay > center * 1.2 + 1)).toEqual([]);
      expect(Math.min(...samples)).toBeLessThanOrEqual(center * 0.85);
      expect(Math.max(...samples)).toBeGreaterThanOrEqual(center * 1.15);
    });

    it('CSPRNG at its floor and ceiling → exactly 0.8× and 1.2× the center delay', () => {
      stubRandomUnit(0);
      expect(computeBackoff(2)).toBeCloseTo(3200, 4);
      vi.restoreAllMocks();
      stubRandomUnit(1);
      expect(computeBackoff(2)).toBeCloseTo(4800, 4);
    });
  });

  describe('queue state as seen by the peak-load indicator', () => {
    it('enqueuing four tasks → pending() reflects all four synchronously, before any timer runs', () => {
      const started: number[] = [];
      const tasks = [1, 2, 3, 4].map((index) =>
        requestQueue.enqueue({
          task: async () => {
            started.push(index);
            return index;
          },
        }),
      );

      expect(requestQueue.pending()).toBe(4);
      expect(started).toEqual([1, 2]);

      void Promise.all(tasks);
    });

    it('all queued tasks settle → each resolves with its own value and onDrain fires exactly once', async () => {
      const drain = vi.fn();
      requestQueue.onDrain(drain);
      const tasks = [1, 2, 3, 4].map((index) =>
        requestQueue.enqueue({
          task: async () => {
            await Promise.resolve();
            return index;
          },
        }),
      );

      await expect(Promise.all(tasks)).resolves.toEqual([1, 2, 3, 4]);
      expect(drain).toHaveBeenCalledTimes(1);
      expect(requestQueue.pending()).toBe(0);
    });

    it('queue ceiling of 50 → the 51st enqueue rejects with an overflow error and nothing is silently dropped', async () => {
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const accepted = Array.from({ length: 50 }, () => requestQueue.enqueue({ task: () => gate }));

      expect(requestQueue.pending()).toBe(50);
      await expect(requestQueue.enqueue({ task: () => gate })).rejects.toBeInstanceOf(QueueOverflowError);

      release();
      await Promise.all(accepted);
      expect(requestQueue.pending()).toBe(0);
    });

    it('cancelAll → not-yet-started tasks reject with QueueCancelledError while in-flight tasks still settle', async () => {
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const inFlight = [requestQueue.enqueue({ task: () => gate }), requestQueue.enqueue({ task: () => gate })];
      const abandoned = requestQueue.enqueue({ task: () => gate });

      requestQueue.cancelAll();
      expect(await rejectionOf(abandoned)).toBeInstanceOf(QueueCancelledError);

      release();
      await expect(Promise.all(inFlight)).resolves.toEqual([undefined, undefined]);
      expect(requestQueue.pending()).toBe(0);
    });
  });

  it('429 on a generation POST → the caller promise is not rejected; the request is re-issued after backoff and resolves', async () => {
    const state = { calls: 0 };
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, async () => {
        state.calls += 1;
        return state.calls === 1 ? rateLimitedResponse(1) : okJson({ report_id: 'rpt-mock-0001' });
      }),
    );

    const inflight = apiClient.request<{ report_id: string }>(GENERATE_PATH, {
      method: 'POST',
      body: generateBody(),
    });
    let settled = false;
    void inflight.then(
      () => {
        settled = true;
      },
      () => {
        settled = true;
      },
    );

    await vi.advanceTimersByTimeAsync(700);
    expect(settled).toBe(false);
    expect(state.calls).toBeLessThanOrEqual(1);

    const outcome = await settleWithTimers(inflight, 4000);
    expect(outcome.value?.data.report_id).toBe('rpt-mock-0001');
    expect(state.calls).toBe(2);
  });

  it('requests fired while rate-limited → all admitted FIFO through the queue and every promise settles', async () => {
    const startOrder: string[] = [];
    server.use(
      http.get(`${API_BASE}${REPORTS_PATH}`, ({ request }) => {
        startOrder.push(new URL(request.url).searchParams.get('limit') ?? '?');
        return rateLimitedResponse(1);
      }),
    );

    await expect(
      apiClient.request(REPORTS_PATH, { query: { limit: 0 }, maxRetries: 0 }),
    ).rejects.toMatchObject({ status: 429 });

    const inflight = [1, 2, 3].map((limit) =>
      apiClient.request(REPORTS_PATH, { query: { limit }, maxRetries: 0 }),
    );

    // The indicator reads pending() in the same tick the requests are admitted.
    expect(requestQueue.pending()).toBeGreaterThanOrEqual(1);

    const outcomes = await Promise.all(inflight.map((promise) => settleWithTimers(promise, 6000)));
    expect(outcomes.map((outcome) => (outcome.error as ApiError).status)).toEqual([429, 429, 429]);
    expect(startOrder).toEqual(['1', '2', '3']);
    expect(requestQueue.pending()).toBe(0);
  });
});

describe('Idempotency key: one submission, one key', () => {
  it('createIdempotencyKey for a submission id → the same UUID v4 on every call', () => {
    const first = createIdempotencyKey('submission-1');
    expect(first).toMatch(UUID_V4);
    expect(createIdempotencyKey('submission-1')).toBe(first);
    expect(peekIdempotencyKey('submission-1')).toBe(first);
    resetIdempotencyKey('submission-1');
  });

  it('createIdempotencyKey without a submission id → a fresh unbound key per call', () => {
    const keys = [createIdempotencyKey(), createIdempotencyKey()];
    expect(keys.every((key) => UUID_V4.test(key))).toBe(true);
    expect(keys[0]).not.toBe(keys[1]);
  });

  it('resetIdempotencyKey → peek returns null and the next call mints a different key', () => {
    const first = createIdempotencyKey('submission-2');
    resetIdempotencyKey('submission-2');

    expect(peekIdempotencyKey('submission-2')).toBeNull();
    expect(createIdempotencyKey('submission-2')).not.toBe(first);
    resetIdempotencyKey('submission-2');
  });

  it('429 retry inside one call → every attempt carries the identical Idempotency-Key header', async () => {
    const keys: (string | null)[] = [];
    const state = { calls: 0 };
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, async ({ request }) => {
        state.calls += 1;
        keys.push(request.headers.get('Idempotency-Key'));
        return state.calls === 1 ? rateLimitedResponse(1) : okJson();
      }),
    );

    const outcome = await settleWithTimers(
      apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() }),
      4000,
    );

    expect(outcome.status).toBe('fulfilled');
    expect(keys).toHaveLength(2);
    expect(new Set(keys).size).toBe(1);
    expect(keys[0]).toMatch(UUID_V4);
  });

  it('a caller-bound key from createIdempotencyKey → resent verbatim on the retried call and on a later resubmit', async () => {
    const keys: (string | null)[] = [];
    const state = { calls: 0 };
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, async ({ request }) => {
        state.calls += 1;
        keys.push(request.headers.get('Idempotency-Key'));
        return state.calls === 1 ? rateLimitedResponse(1) : okJson();
      }),
    );

    const key = createIdempotencyKey('submission-3');
    const opts = { method: 'POST' as const, body: generateBody(), idempotencyKey: key };
    const first = await settleWithTimers(apiClient.request(GENERATE_PATH, opts), 4000);
    const second = await settleWithTimers(apiClient.request(GENERATE_PATH, opts), 4000);

    expect([first.status, second.status]).toEqual(['fulfilled', 'fulfilled']);
    expect(keys.length).toBeGreaterThanOrEqual(2);
    expect(new Set(keys).size).toBe(1);
    expect(keys[0]).toBe(key);
    expect(peekIdempotencyKey('submission-3')).toBe(key);
    resetIdempotencyKey('submission-3');
  });

  it('Idempotency-Key transport → header only, never in the body, query string or path', async () => {
    const captured: { url?: string; body?: string; header?: string | null } = {};
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, async ({ request }) => {
        captured.url = request.url;
        captured.body = await request.clone().text();
        captured.header = request.headers.get('Idempotency-Key');
        return okJson();
      }),
    );

    const key = createIdempotencyKey('submission-4');
    await apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody(), idempotencyKey: key });

    expect(captured.header).toBe(key);
    expect(captured.url ?? '').not.toContain(key);
    expect(captured.body ?? '').not.toContain(key);
    resetIdempotencyKey('submission-4');
  });

  it('GET retrieval → no Idempotency-Key header is sent', async () => {
    const captured: { header?: string | null } = { header: 'unset' };
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, ({ request }) => {
        captured.header = request.headers.get('Idempotency-Key');
        return okJson({ report_id: 'rpt-mock-0001' });
      }),
    );

    await apiClient.request(REPORT_PATH);
    expect(captured.header).toBeNull();
  });
});

describe('401: preserve the navigation context, carry no credentials', () => {
  it('401 on a generation POST → the registered handler receives method, path and body of the attempted call', async () => {
    const onUnauthorized = vi.fn();
    apiClient.setUnauthorizedHandler(onUnauthorized);
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, () =>
        problemResponse({
          status: 401,
          title: 'Unauthorized',
          detail: 'Access token has expired.',
          errorCode: 'UNAUTHORIZED',
          correlationId: 'corr-mock-0001',
        }),
      ),
    );

    const body = generateBody();
    await expect(apiClient.request(GENERATE_PATH, { method: 'POST', body })).rejects.toBeInstanceOf(ApiError);

    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    const context = onUnauthorized.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(context.method).toBe('POST');
    expect(context.path).toBe(GENERATE_PATH);
    expect(context.body).toEqual(body);
  });

  it('401 replay context → only method/path/body keys, with no bearer token in the serialized context', async () => {
    const received: Record<string, unknown>[] = [];
    apiClient.setUnauthorizedHandler((ctx) => received.push(ctx as unknown as Record<string, unknown>));
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, () =>
        problemResponse({ status: 401, title: 'Unauthorized', errorCode: 'UNAUTHORIZED' }),
      ),
    );

    await apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() }).catch(() => undefined);

    expect(received).toHaveLength(1);
    expect(Object.keys(received[0] as Record<string, unknown>).sort()).toEqual(['body', 'method', 'path']);
    expect(JSON.stringify(received[0])).not.toMatch(JWT_SHAPED);
    expect(JSON.stringify(received[0]).toLowerCase()).not.toContain('authorization');
  });

  it('401 → ApiError{status:401, errorCode:"UNAUTHORIZED"} and exactly one request issued (never retried in place)', async () => {
    const state = { calls: 0 };
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, async () => {
        state.calls += 1;
        return problemResponse({ status: 401, title: 'Unauthorized', errorCode: 'UNAUTHORIZED' });
      }),
    );

    await expect(
      apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() }),
    ).rejects.toMatchObject({ name: 'ApiError', status: 401, errorCode: 'UNAUTHORIZED' });

    await vi.advanceTimersByTimeAsync(5000);
    expect(state.calls).toBe(1);
    expect(requestQueue.pending()).toBe(0);
  });

  it('401 handling → web storage holds no token material and no JWT-shaped value was ever written', async () => {
    apiClient.setUnauthorizedHandler(() => undefined);
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, () =>
        problemResponse({ status: 401, title: 'Unauthorized', errorCode: 'UNAUTHORIZED' }),
      ),
    );

    await apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() }).catch(() => undefined);

    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    expect(localStorage.getItem('token')).toBeNull();
    expect(sessionStorage.getItem('refreshToken')).toBeNull();
    const writes = setItemCalls.filter(
      (call) => typeof call[1] === 'string' && (JWT_SHAPED.test(call[1]) || call[1] === FAKE_JWT),
    );
    expect(writes).toEqual([]);
    // The client is a non-visual layer: nothing may reach the DOM while handling a 401.
    expect(document.body.innerHTML).toBe('');
  });

  it('an unauthorized handler that throws → the caller still receives the ApiError', async () => {
    apiClient.setUnauthorizedHandler(() => {
      throw new Error('storage quota exceeded');
    });
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, () =>
        problemResponse({ status: 401, title: 'Unauthorized', errorCode: 'UNAUTHORIZED' }),
      ),
    );

    await expect(
      apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() }),
    ).rejects.toMatchObject({ name: 'ApiError', status: 401 });
  });

  it('setUnauthorizedHandler(null) → 401 still surfaces as ApiError with no context callback', async () => {
    const onUnauthorized = vi.fn();
    apiClient.setUnauthorizedHandler(onUnauthorized);
    apiClient.setUnauthorizedHandler(null);
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, () =>
        problemResponse({ status: 401, title: 'Unauthorized', errorCode: 'UNAUTHORIZED' }),
      ),
    );

    await apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() }).catch(() => undefined);
    expect(onUnauthorized).not.toHaveBeenCalled();
  });
});

describe('Request headers, credentials and freshness metadata', () => {
  it('every request → Authorization carries the in-memory bearer token and cookies are not omitted', async () => {
    const captured: { authorization?: string | null; credentials?: string } = {};
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, ({ request }) => {
        captured.authorization = request.headers.get('Authorization');
        captured.credentials = request.credentials;
        return okJson();
      }),
    );

    await apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() });
    expect(captured.authorization).toBe(`Bearer ${FAKE_JWT}`);
    // SameSite=Strict cookies only ride along when the fetch is not omitting credentials.
    expect(captured.credentials).not.toBe('omit');
  });

  it('X-Request-ID → a strict lowercase-hex UUID on every mutating call', async () => {
    const ids: (string | null)[] = [];
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, ({ request }) => {
        ids.push(request.headers.get('X-Request-ID'));
        return okJson();
      }),
    );

    await apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() });
    await apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() });

    expect(ids).toHaveLength(2);
    expect(ids.every((id) => id !== null && UUID_STRICT.test(id))).toBe(true);
    expect(ids[0]).not.toBe(ids[1]);
  });

  it('a response echoing X-Request-ID → meta.correlationId carries the response value', async () => {
    const echoed = '2f3a1b6c-0000-4000-8000-0000000000aa';
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, () =>
        HttpResponse.json({ report_id: 'rpt-mock-0001' }, { headers: { 'X-Request-ID': echoed } }),
      ),
    );

    const result = await apiClient.request(REPORT_PATH);
    expect(result.meta.correlationId).toBe(echoed);
  });

  it('a mutating request → X-CSRF-Token is sent from the csrf_token cookie', async () => {
    const captured: { csrf?: string | null } = { csrf: 'unset' };
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, ({ request }) => {
        captured.csrf = request.headers.get('X-CSRF-Token');
        return okJson();
      }),
    );

    await apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() });
    expect(captured.csrf).toBe(CSRF_COOKIE_VALUE);
  });

  it('a GET → no X-CSRF-Token is sent (mutations only)', async () => {
    const captured: { csrf?: string | null } = { csrf: 'unset' };
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, ({ request }) => {
        captured.csrf = request.headers.get('X-CSRF-Token');
        return okJson({ report_id: 'rpt-mock-0001' });
      }),
    );

    await apiClient.request(REPORT_PATH);
    expect(captured.csrf).toBeNull();
  });

  it('X-CSRF-Token captured from a 2xx response → replayed on the next mutating request once the cookie is gone', async () => {
    const sent: (string | null)[] = [];
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, ({ request }) => {
        sent.push(request.headers.get('X-CSRF-Token'));
        return HttpResponse.json({ ok: true }, { headers: { 'X-CSRF-Token': CSRF_CAPTURED_VALUE } });
      }),
    );

    await apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() });
    document.cookie = 'csrf_token=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
    await apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() });

    expect(sent[0]).toBe(CSRF_COOKIE_VALUE);
    expect(sent[1]).toBe(CSRF_CAPTURED_VALUE);
  });

  it('X-Data-Freshness: stale (<15min) → meta.freshness is the closed enum member "stale", never the raw header text', async () => {
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, () =>
        HttpResponse.json({ report_id: 'rpt-mock-0001' }, { headers: { 'X-Data-Freshness': 'stale (<15min)' } }),
      ),
    );

    const result = await apiClient.request(REPORT_PATH);
    expect(result.meta.freshness).toBe('stale');
    expect(['fresh', 'stale', 'unknown']).toContain(result.meta.freshness);
  });

  it('no X-Data-Freshness header → meta.freshness is "unknown" so staleness is never assumed away', async () => {
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, () => HttpResponse.json({ report_id: 'rpt-mock-0001' })),
    );

    const result = await apiClient.request(REPORT_PATH);
    expect(result.meta.freshness).toBe('unknown');
  });

  it('an absolute, protocol-relative or traversal path → CLIENT_CONFIGURATION_ERROR before any request is issued', async () => {
    const state = { calls: 0 };
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, () => {
        state.calls += 1;
        return okJson();
      }),
    );

    for (const path of ['https://evil.example/reports', '//evil.example/reports', '/../../etc/passwd']) {
      await expect(
        apiClient.request(path, { maxRetries: 0 }),
      ).rejects.toMatchObject({ name: 'ApiError', status: 0, errorCode: 'CLIENT_CONFIGURATION_ERROR' });
    }
    expect(state.calls).toBe(0);
  });
});

describe('408 timeout: "no artifact was persisted" assurance', () => {
  it('408 on a generation POST → ApiError{status:408, errorCode:"TIMEOUT"} with retryable localized copy', async () => {
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, () =>
        problemResponse({
          status: 408,
          title: 'Request Timeout',
          detail: 'Request timed out; no artifact was persisted.',
          errorCode: 'TIMEOUT',
          correlationId: CORR_TIMEOUT,
        }),
      ),
    );

    const error = (await rejectionOf(
      apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() }),
    )) as unknown as ApiError;

    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(408);
    expect(error.errorCode).toBe('TIMEOUT');
    expect(error.correlationId).toBe(CORR_TIMEOUT);
    expect(error.copyRetryable).toBe(true);
    expect(error.userTitle.length).toBeGreaterThan(0);
    expect(error.userDetail.length).toBeGreaterThan(0);
    expect(Array.isArray(error.nextSteps)).toBe(true);
  });

  it('localized copy → static plain text: no markup, inside a single screen-reader breath, and free of server detail', async () => {
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, () =>
        problemResponse({ status: 408, title: 'Request Timeout', detail: UNTRUSTED_DETAIL, errorCode: 'TIMEOUT' }),
      ),
    );

    const error = (await rejectionOf(
      apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() }),
    )) as unknown as ApiError;

    expect(error.userDetail).not.toMatch(/[<>]/);
    expect(error.userTitle).not.toMatch(/[<>]/);
    expect(error.userDetail.length).toBeLessThanOrEqual(200);
    expect(error.userDetail).not.toContain(UNTRUSTED_DETAIL);
    expect(error.message).not.toMatch(/[<>]/);
  });

  it('408 → the generation request is never re-issued (a blind retry risks a duplicate artifact later)', async () => {
    const state = { calls: 0 };
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, async () => {
        state.calls += 1;
        return problemResponse({ status: 408, title: 'Request Timeout', errorCode: 'TIMEOUT' });
      }),
    );

    await expect(
      apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody() }),
    ).rejects.toMatchObject({ status: 408 });

    await vi.advanceTimersByTimeAsync(10_000);
    expect(state.calls).toBe(1);
    expect(requestQueue.pending()).toBe(0);
  });
});

describe('RFC 7807 decoding into ApiError', () => {
  it('a problem+json error → typed fields for error_code, correlation_id, retry_after, detail and type', async () => {
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, () =>
        problemResponse({
          status: 503,
          title: 'Service Unavailable',
          detail: 'The general ledger is unreachable.',
          errorCode: 'SOURCE_UNAVAILABLE',
          correlationId: 'corr-mock-0009',
          retryAfter: 15,
        }),
      ),
    );

    const error = (await rejectionOf(
      apiClient.request(REPORT_PATH, { maxRetries: 0 }),
    )) as unknown as ApiError;

    expect(error.status).toBe(503);
    expect(error.errorCode).toBe('SOURCE_UNAVAILABLE');
    expect(error.correlationId).toBe('corr-mock-0009');
    expect(error.retryAfter).toBe(15);
    expect(error.detail).toBe('The general ledger is unreachable.');
    expect(error.problemType).toBe('about:blank');
  });

  it('a response correlation_id → it wins over the client-generated X-Request-ID', async () => {
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, () =>
        problemResponse({
          status: 422,
          title: 'Unprocessable Content',
          detail: 'period_end is beyond the configured window.',
          errorCode: 'INVALID_DATE_RANGE',
          correlationId: 'corr-mock-0007',
        }),
      ),
    );

    const error = (await rejectionOf(
      apiClient.request(GENERATE_PATH, {
        method: 'POST',
        body: generateBody(),
        requestId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        maxRetries: 0,
      }),
    )) as unknown as ApiError;

    expect(error.correlationId).toBe('corr-mock-0007');
  });

  it('an error without a server correlation_id → ApiError.correlationId falls back to the client X-Request-ID', async () => {
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, () =>
        HttpResponse.json({ message: 'not found' }, { status: 404, headers: { 'Content-Type': 'application/json' } }),
      ),
    );

    const error = (await rejectionOf(
      apiClient.request(REPORT_PATH, { maxRetries: 0 }),
    )) as unknown as ApiError;

    expect(error.status).toBe(404);
    expect(error.correlationId).toMatch(UUID_STRICT);
  });

  it('retryAfter → a number on the problem path and null on the non-problem path, never undefined', async () => {
    server.use(
      http.post(`${API_BASE}${GENERATE_PATH}`, () =>
        problemResponse({ status: 429, title: 'Too Many Requests', errorCode: 'RATE_LIMITED', retryAfter: 5 }),
      ),
      http.get(`${API_BASE}${REPORT_PATH}`, () =>
        HttpResponse.json({ message: 'gateway noise' }, { status: 400 }),
      ),
    );

    const problemPath = (await rejectionOf(
      apiClient.request(GENERATE_PATH, { method: 'POST', body: generateBody(), maxRetries: 0 }),
    )) as unknown as ApiError;
    const plainPath = (await rejectionOf(
      apiClient.request(REPORT_PATH, { maxRetries: 0 }),
    )) as unknown as ApiError;

    for (const error of [problemPath, plainPath]) {
      expect(hasField(error, 'retryAfter')).toBe(true);
      expect(error.retryAfter).not.toBeUndefined();
      expect(error.retryAfter === null || typeof error.retryAfter === 'number').toBe(true);
    }
    expect(problemPath.retryAfter).toBe(5);
    expect(plainPath.retryAfter).toBeNull();
  });

  it('untrusted detail → stored verbatim for the rendering layer and never echoed into localized copy', async () => {
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, () =>
        problemResponse({ status: 409, title: 'Conflict', detail: UNTRUSTED_DETAIL, errorCode: 'REPORT_SEALED' }),
      ),
    );

    const error = (await rejectionOf(
      apiClient.request(REPORT_PATH, { maxRetries: 0 }),
    )) as unknown as ApiError;

    expect(error.detail).toBe(UNTRUSTED_DETAIL);
    expect(error.userDetail).not.toContain(UNTRUSTED_DETAIL);
    expect(error.userDetail).not.toMatch(/[<>]/);
    expect(document.body.innerHTML).toBe('');
  });

  it('a non-JSON gateway error body (HTML) → a usable ApiError with a derived code, the body discarded', async () => {
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, () =>
        new HttpResponse('<html><body>502 Bad Gateway</body></html>', {
          status: 502,
          headers: { 'Content-Type': 'text/html' },
        }),
      ),
    );

    const error = (await rejectionOf(
      apiClient.request(REPORT_PATH, { maxRetries: 0 }),
    )) as unknown as ApiError;

    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(502);
    expect(error.errorCode).toBe('SERVICE_UNAVAILABLE');
    expect(error.detail).toBeNull();
    expect(error.retryAfter).toBeNull();
    expect(String(error.message)).not.toContain('Bad Gateway');
  });

  it('a non-problem JSON error body → still a usable ApiError without a decode crash', async () => {
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, () =>
        HttpResponse.json(
          { message: 'unexpected shape', stack: 'at SecretController.render (internal:1:1)' },
          { status: 400 },
        ),
      ),
    );

    const error = (await rejectionOf(
      apiClient.request(REPORT_PATH, { maxRetries: 0 }),
    )) as unknown as ApiError;

    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(400);
    expect(error.correlationId).toMatch(UUID_STRICT);
    expect(String(error.message)).not.toContain('internal:1:1');
  });
});

describe('Retry hygiene: what is retried, what is terminal, what is cancelled', () => {
  it('a 503 GET → retried with backoff and resolved once the dependency recovers', async () => {
    const state = { calls: 0 };
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, async () => {
        state.calls += 1;
        return state.calls === 1
          ? problemResponse({ status: 503, title: 'Service Unavailable', errorCode: 'SERVICE_UNAVAILABLE' })
          : okJson({ report_id: 'rpt-mock-0001' });
      }),
    );

    const outcome = await settleWithTimers(apiClient.request<{ report_id: string }>(REPORT_PATH), 8000);
    expect(outcome.status).toBe('fulfilled');
    expect(outcome.value?.data.report_id).toBe('rpt-mock-0001');
    expect(state.calls).toBe(2);
  });

  it('a persistently 503 GET → bounded to maxRetries + 1 attempts and rejects with the last ApiError', async () => {
    const state = { calls: 0 };
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, async () => {
        state.calls += 1;
        return problemResponse({
          status: 503,
          title: 'Service Unavailable',
          detail: 'The general ledger is unreachable.',
          errorCode: 'SOURCE_UNAVAILABLE',
        });
      }),
    );

    const outcome = await settleWithTimers(apiClient.request(REPORT_PATH), 30_000);
    expect(outcome.status).toBe('rejected');
    expect(outcome.error).toBeInstanceOf(ApiError);
    expect(outcome.error).toMatchObject({ status: 503, errorCode: 'SOURCE_UNAVAILABLE' });
    expect(state.calls).toBe(4);
  });

  it.each([400, 403, 409])(
    'a %i response → rejected immediately with exactly one request and an untouched queue',
    async (status) => {
      const codes: Record<number, string> = {
        400: 'VALIDATION_FAILED',
        403: 'INSUFFICIENT_PERMISSION',
        409: 'IDEMPOTENCY_CONFLICT',
      };
      const state = { calls: 0 };
      server.use(
        http.get(`${API_BASE}${REPORT_PATH}`, async () => {
          state.calls += 1;
          return problemResponse({
            status,
            title: 'Request could not be processed',
            detail: 'Waiting will not change this outcome.',
            errorCode: codes[status] as string,
          });
        }),
      );

      await expect(apiClient.request(REPORT_PATH)).rejects.toMatchObject({
        name: 'ApiError',
        status,
        errorCode: codes[status],
      });

      await vi.advanceTimersByTimeAsync(10_000);
      expect(state.calls).toBe(1);
      expect(requestQueue.pending()).toBe(0);
    },
  );

  it('an aborted signal before dispatch → AbortError, no re-issue and nothing enters the retry queue', async () => {
    const state = { calls: 0 };
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, async () => {
        state.calls += 1;
        return okJson();
      }),
    );

    const controller = new AbortController();
    controller.abort();
    await expectAbortError(apiClient.request(REPORT_PATH, { signal: controller.signal }));

    const callsAtRejection = state.calls;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(state.calls).toBe(callsAtRejection);
    expect(state.calls).toBeLessThanOrEqual(1);
    expect(requestQueue.pending()).toBe(0);
  });

  it('an aborted signal during the backoff wait → AbortError and no further attempt is issued', async () => {
    const state = { calls: 0 };
    server.use(
      http.get(`${API_BASE}${REPORT_PATH}`, async () => {
        state.calls += 1;
        return rateLimitedResponse(1);
      }),
    );

    const controller = new AbortController();
    const inflight = apiClient.request(REPORT_PATH, { signal: controller.signal });

    await advanceUntil(() => state.calls >= 1, 50, 2000);
    controller.abort();

    await expectAbortError(inflight);
    const callsAtAbort = state.calls;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(state.calls).toBe(callsAtAbort);
    expect(requestQueue.pending()).toBe(0);
  });
});

describe('Export download path', () => {
  it('download of a CSV export → a Blob with its content type and the filename from Content-Disposition', async () => {
    server.use(
      http.post(`${API_BASE}${EXPORT_PATH}`, ({ request }) => {
        expect(request.headers.get('Accept') ?? '').toContain('text/csv');
        return new HttpResponse('Account,Amount\n4000-00 Revenue,-1234.56\n', {
          headers: {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Disposition': 'attachment; filename="q3-pnl.csv"',
          },
        });
      }),
    );

    const result = await apiClient.download(EXPORT_PATH, { format: 'csv' });
    expect(result.blob).toBeInstanceOf(Blob);
    expect(result.contentType).toBe('text/csv');
    expect(result.filename ?? '').toContain('q3-pnl.csv');
  });

  it('a response outside the export allowlist → CLIENT_UNEXPECTED_CONTENT_TYPE and no Blob handed to the caller', async () => {
    server.use(
      http.post(`${API_BASE}${EXPORT_PATH}`, () =>
        HttpResponse.json({ message: 'error envelope masquerading as a file' }, { status: 200 }),
      ),
    );

    await expect(apiClient.download(EXPORT_PATH, { format: 'csv' })).rejects.toMatchObject({
      name: 'ApiError',
      errorCode: 'CLIENT_UNEXPECTED_CONTENT_TYPE',
    });
  });

  it('a failed export → the ApiError surfaces with its code while the response body is never rendered', async () => {
    server.use(
      http.post(`${API_BASE}${EXPORT_PATH}`, () =>
        problemResponse({
          status: 503,
          title: 'Service Unavailable',
          detail: 'The PDF signing service is unavailable.',
          errorCode: 'PDF_SERVICE_UNAVAILABLE',
          correlationId: 'corr-mock-0005',
        }),
      ),
    );

    const error = (await rejectionOf(apiClient.download(EXPORT_PATH, { format: 'pdf' }))) as unknown as ApiError;
    expect(error).toBeInstanceOf(ApiError);
    expect(error.errorCode).toBe('PDF_SERVICE_UNAVAILABLE');
    expect(error.userDetail).not.toMatch(/[<>]/);
    expect(document.body.innerHTML).toBe('');
  });

  it('aborting mid-download → AbortError with one request issued and no retry', async () => {
    const fetchStub = stubFetchRejectingOnAbort();
    const controller = new AbortController();
    const inflight = apiClient.download(EXPORT_PATH, { format: 'csv' }, { signal: controller.signal });

    controller.abort();
    await expectAbortError(inflight);

    await vi.advanceTimersByTimeAsync(5000);
    expect(fetchStub.calls()).toBe(1);
    expect(document.body.innerHTML).toBe('');
  });

  it('download never touches the shared queue → pending stays 0 and no drain callback fires', async () => {
    const drain = vi.fn();
    requestQueue.onDrain(drain);
    server.use(
      http.post(`${API_BASE}${EXPORT_PATH}`, () =>
        new HttpResponse('MOCK-EXPORT-BYTES', { headers: { 'Content-Type': 'text/csv' } }),
      ),
    );

    await apiClient.download(EXPORT_PATH, { format: 'csv' });
    expect(requestQueue.pending()).toBe(0);
    expect(drain).not.toHaveBeenCalled();
  });
});
