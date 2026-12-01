// Sole HTTP boundary of the SPA: every backend call flows through apiClient.
// Invariants: bearer token from tokenStore only (never web storage); JSON parsed with
// JSON.parse only and blob responses never inspected; response reads size-capped;
// no console output of bodies or tokens; AbortError propagates unwrapped.

import { getAccessToken } from '@/auth/tokenStore';
import { computeBackoff, requestQueue } from '@/utils/backoff';
import { describeError } from '@/utils/errorCopy';
import type { ApiResult, ErrorCode, ResponseMeta } from '@/types/api';

type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
type QueryValue = string | number | boolean | undefined;
export type QueryInit = Record<string, QueryValue | ReadonlyArray<QueryValue>>;

export interface RequestOptions {
  method?: HttpMethod;
  body?: unknown;
  query?: QueryInit;
  headers?: Record<string, string>;
  idempotencyKey?: string;
  /** Correlation id of the logical call; supplied by callers on replay so one submission keeps one id. */
  requestId?: string;
  signal?: AbortSignal;
  /** Bypass the shared backoff queue (login token exchange, session refresh). */
  skipQueue?: boolean;
  maxRetries?: number;
  accept?: string;
}

export interface DownloadOptions {
  method?: 'GET' | 'POST';
  signal?: AbortSignal;
  accept?: string;
}

export interface DownloadResult {
  blob: Blob;
  filename?: string;
  contentType: string;
}

export interface UnauthorizedContext {
  method: string;
  path: string;
  body?: unknown;
}

export type ApiResultWithLinks<T> = ApiResult<T> & { links?: Record<string, string> };

const PROD_BASE_URL_PATTERN = /^https:\/\/[^/]+(\/.*)?$/;
const DEV_ABSOLUTE_URL_PATTERN = /^(https:\/\/|http:\/\/(localhost|127\.0\.0\.1)(:\d+)?)/;

function resolveBaseUrl(): string {
  const env = (import.meta as unknown as { env?: Record<string, unknown> }).env ?? {};
  const raw = typeof env.VITE_API_BASE_URL === 'string' && env.VITE_API_BASE_URL.length > 0
    ? env.VITE_API_BASE_URL
    : '/api/v1';
  if (raw.startsWith('/')) return raw.replace(/\/+$/, '');
  const pattern = env.PROD === true ? PROD_BASE_URL_PATTERN : DEV_ABSOLUTE_URL_PATTERN;
  if (pattern.test(raw)) return raw.replace(/\/+$/, '');
  throw new Error('CONFIG_ERROR: VITE_API_BASE_URL must be a same-origin path or an https:// origin');
}

const BASE_URL = resolveBaseUrl();

const MAX_JSON_BYTES = 5 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 30_000;
const RETRY_AFTER_CAP_S = 30;
const MAX_RETRIES_DEFAULT = 3;
const MAX_RETRIES_CAP = 3;
const CSRF_COOKIE_NAME = 'csrf_token';
const CSRF_TOKEN_PATTERN = /^[A-Za-z0-9_\-.]+$/;
const MUTATING_METHODS: ReadonlySet<HttpMethod> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const RETRYABLE_FETCH_STATUS: ReadonlySet<number> = new Set([429, 0, 502, 503]);
const DOWNLOAD_ACCEPT =
  'application/pdf,text/csv,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
const ALLOWED_DOWNLOAD_CONTENT_TYPES: ReadonlySet<string> = new Set([
  'application/pdf',
  'text/csv',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/octet-stream',
]);
// Pipeline-owned headers: a caller-supplied override is dropped rather than merged.
const PROTECTED_HEADERS: ReadonlySet<string> = new Set([
  'authorization', 'x-csrf-token', 'cookie', 'set-cookie', 'host', 'x-request-id', 'idempotency-key', 'accept',
]);

/**
 * Typed failure carrying RFC 7807 fields plus pre-localized human copy.
 * `message` holds only the machine code (never server text or bodies); UI copy
 * comes from `userTitle`/`userDetail`, sourced from errorCopy at throw time.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly errorCode: ErrorCode | string | null;
  readonly correlationId: string | null;
  readonly retryAfter: number | null;
  readonly detail: string | null;
  readonly problemType: string | null;
  readonly userTitle: string;
  readonly userDetail: string;
  readonly nextSteps: readonly string[];
  readonly copyRetryable: boolean;

  constructor(fields: {
    status: number;
    errorCode?: ErrorCode | string | null;
    correlationId?: string | null;
    retryAfter?: number | null;
    detail?: string | null;
    problemType?: string | null;
  }) {
    super(fields.errorCode ?? `HTTP_${fields.status}`);
    this.name = 'ApiError';
    this.status = fields.status;
    this.errorCode = fields.errorCode ?? null;
    this.correlationId = fields.correlationId ?? null;
    this.retryAfter = fields.retryAfter ?? null;
    this.detail = fields.detail ?? null;
    this.problemType = fields.problemType ?? null;
    const copy = describeError({
      status: this.status,
      errorCode: this.errorCode ?? undefined,
      correlationId: this.correlationId,
    });
    this.userTitle = copy.title;
    this.userDetail = copy.detail;
    this.nextSteps = copy.nextSteps;
    this.copyRetryable = copy.retryable;
  }
}

let unauthorizedHandler: ((ctx: UnauthorizedContext) => void) | null = null;

// 429 marker read synchronously by isQueueBlocked() so the peak-load indicator
// can react within the same tick as the response.
let rateLimitedUntil = 0;

// Client-local CSRF bootstrap: reads the non-financial `csrf_token` cookie written
// by the login flow, falling back to an in-memory token captured from a 2xx
// response header. Never persisted to web storage.
let capturedCsrfToken: string | null = null;

function readCsrfCookie(): string | null {
  if (typeof document === 'undefined' || typeof document.cookie !== 'string') return null;
  const match = document.cookie.match(new RegExp(`(?:^|;\\s*)${CSRF_COOKIE_NAME}=([^;]*)`));
  return match && match[1] ? decodeURIComponent(match[1]) : null;
}

function resolveCsrfToken(): string | null {
  const fromCookie = readCsrfCookie();
  if (fromCookie && CSRF_TOKEN_PATTERN.test(fromCookie)) return fromCookie;
  // Malformed cookie value: fall through to the in-memory token, never use it.
  return capturedCsrfToken && CSRF_TOKEN_PATTERN.test(capturedCsrfToken) ? capturedCsrfToken : null;
}

function captureCsrfFromResponse(response: Response): void {
  const header = response.headers.get('X-CSRF-Token');
  if (header && CSRF_TOKEN_PATTERN.test(header)) capturedCsrfToken = header;
}

function newUuid(): string {
  const c = globalThis.crypto;
  if (typeof c?.randomUUID === 'function') return c.randomUUID();
  if (typeof c?.getRandomValues === 'function') {
    const bytes = c.getRandomValues(new Uint8Array(16));
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0'));
    return `${hex.slice(0, 4).join('')}-${hex.slice(4, 6).join('')}-${hex.slice(6, 8).join('')}-${hex.slice(8, 10).join('')}-${hex.slice(10, 16).join('')}`;
  }
  throw new Error('CONFIG_ERROR: WebCrypto is required to mint correlation ids');
}

function isAbortLike(reason: unknown): boolean {
  return reason instanceof Error && (reason.name === 'AbortError' || reason.name === 'TimeoutError');
}

function abortRejection(signal: AbortSignal): Error {
  const reason = (signal as { reason?: unknown }).reason;
  if (reason instanceof Error && isAbortLike(reason)) return reason;
  const err = new Error('Request aborted');
  err.name = 'AbortError';
  return err;
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortRejection(signal));
      return;
    }
    const onAbort = () => {
      clearTimeout(id);
      reject(abortRejection(signal as AbortSignal));
    };
    const id = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

interface ComposedSignal {
  signal: AbortSignal;
  didTimeOut: () => boolean;
  didCallerAbort: () => boolean;
  cleanup: () => void;
}

// Internal timeout composed with the caller's cancellation: neither cancels the other's semantics.
function composeSignal(caller: AbortSignal | undefined): ComposedSignal {
  const internal = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    try {
      internal.abort(new DOMException('Timeout', 'TimeoutError'));
    } catch {
      internal.abort();
    }
  }, DEFAULT_TIMEOUT_MS);
  const onCallerAbort = () => {
    const reason = caller ? (caller as { reason?: unknown }).reason : undefined;
    try {
      internal.abort(reason instanceof Error ? reason : undefined);
    } catch {
      internal.abort();
    }
  };
  if (caller) {
    if (caller.aborted) onCallerAbort();
    else caller.addEventListener('abort', onCallerAbort, { once: true });
  }
  return {
    signal: internal.signal,
    didTimeOut: () => timedOut,
    didCallerAbort: () => caller?.aborted === true,
    cleanup: () => {
      clearTimeout(timer);
      caller?.removeEventListener('abort', onCallerAbort);
    },
  };
}

function serializeQuery(query: QueryInit | undefined): URLSearchParams {
  const params = new URLSearchParams();
  if (!query) return params;
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined) continue;
    const values = Array.isArray(value) ? value : [value];
    for (const v of values) {
      if (v === undefined) continue;
      const s = String(v);
      if (s === '') continue;
      params.append(key, s);
    }
  }
  return params;
}

// CWE-22 / scheme-confusion guard: paths are API-relative only (absolute and
// protocol-relative URLs are rejected outright), traversal is rejected, and the
// final URL is composed under the configured base so it can never escape it.
function buildUrl(path: string, query?: QueryInit): string {
  const configError = () => new ApiError({ status: 0, errorCode: 'CLIENT_CONFIGURATION_ERROR' });
  if (/^[a-z][a-z0-9+.-]*:/i.test(path) || path.startsWith('//')) throw configError();
  if (path.includes('..') || path.includes('\0') || path.includes('\\')) throw configError();
  const origin = BASE_URL.startsWith('/')
    ? `${globalThis.location?.origin ?? 'http://localhost'}${BASE_URL}`
    : BASE_URL;
  const url = new URL(`${origin}${path.startsWith('/') ? path : `/${path}`}`);
  for (const [key, value] of serializeQuery(query)) url.searchParams.append(key, value);
  return url.toString();
}

function parseRetryAfter(headerValue: string | null, bodySeconds?: number): number | null {
  if (bodySeconds !== undefined && Number.isFinite(bodySeconds) && bodySeconds >= 0) {
    return Math.min(bodySeconds, RETRY_AFTER_CAP_S);
  }
  if (!headerValue) return null;
  const secs = Number(headerValue);
  if (Number.isFinite(secs) && secs >= 0) return Math.min(secs, RETRY_AFTER_CAP_S);
  const date = Date.parse(headerValue);
  if (!Number.isNaN(date)) return Math.max(0, Math.min(Math.ceil((date - Date.now()) / 1000), RETRY_AFTER_CAP_S));
  return null;
}

function parseFreshness(header: string | null): { freshness: 'fresh' | 'stale' | 'unknown'; age?: number } {
  if (!header) return { freshness: 'unknown' };
  const value = header.trim();
  if (value === 'fresh') return { freshness: 'fresh' };
  const stale = /^stale(?::(\d+))?$/.exec(value);
  if (stale) return stale[1] ? { freshness: 'stale', age: Number(stale[1]) } : { freshness: 'stale' };
  return { freshness: 'unknown' };
}

function parseRateLimit(response: Response): ResponseMeta['rateLimit'] {
  const limit = Number(response.headers.get('X-RateLimit-Limit'));
  const remaining = Number(response.headers.get('X-RateLimit-Remaining'));
  const resetAt = response.headers.get('X-RateLimit-Reset');
  if (!Number.isFinite(limit) || !Number.isFinite(remaining) || !resetAt) return null;
  return { limit, remaining, resetAt };
}

async function readCapped(response: Response, capBytes: number): Promise<Uint8Array> {
  const declared = Number(response.headers.get('Content-Length'));
  if (Number.isFinite(declared) && declared > capBytes) {
    throw new ApiError({ status: response.status, errorCode: 'RESPONSE_TOO_LARGE' });
  }
  const body = response.body;
  if (!body) {
    return new Uint8Array(await response.arrayBuffer());
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > capBytes) {
        try {
          await reader.cancel();
        } catch {
          /* stream already errored */
        }
        throw new ApiError({ status: response.status, errorCode: 'RESPONSE_TOO_LARGE' });
      }
      chunks.push(value);
    }
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function sanitizeFilename(raw: string): string | undefined {
  const ext = /filename\*\s*=\s*[^']*'[^']*'([^;]+)/i.exec(raw);
  const plain = /filename\s*=\s*("([^"]*)"|([^;]*))/i.exec(raw);
  let name = ext?.[1] ?? (plain ? plain[2] ?? plain[3] ?? '' : '') ?? '';
  try {
    name = decodeURIComponent(name.trim());
  } catch {
    /* keep raw */
  }
  name = name.replace(/["']/g, '').trim();
  const slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
  if (slash >= 0) name = name.slice(slash + 1);
  name = name.replace(/[^A-Za-z0-9_\-.]/g, '').replace(/^\.+/, '');
  if (!name) return undefined;
  return name.slice(0, 120);
}

function filenameFromDisposition(response: Response): string | undefined {
  const cd = response.headers.get('Content-Disposition');
  if (!cd || !/attachment/i.test(cd)) return undefined;
  return sanitizeFilename(cd);
}

function isJsonContentType(value: string | null): boolean {
  return !!value && /application\/(json|problem\+json)/i.test(value);
}

interface ProblemBody {
  type?: string;
  detail?: string;
  correlation_id?: string;
  error_code?: string;
  retry_after?: number;
}

function deriveConflictCode(type: string | null | undefined): ErrorCode {
  return type && /concurrent/i.test(type)
    ? 'CONCURRENT_GENERATION_CONFLICT'
    : 'IDEMPOTENCY_CONFLICT';
}

function buildHeaders(
  method: HttpMethod,
  requestId: string,
  idempotencyKey: string | undefined,
  accept: string,
  extra: Record<string, string> | undefined,
): Headers {
  const headers = new Headers({ Accept: accept, 'X-Request-ID': requestId });
  const token = getAccessToken();
  if (token) headers.set('Authorization', `Bearer ${token}`);
  if (MUTATING_METHODS.has(method)) {
    const csrf = resolveCsrfToken();
    if (!csrf) {
      throw new ApiError({
        status: 0,
        errorCode: 'CLIENT_CONFIGURATION_ERROR',
        correlationId: requestId,
      });
    }
    headers.set('X-CSRF-Token', csrf);
  }
  if (idempotencyKey) headers.set('Idempotency-Key', idempotencyKey);
  if (extra) {
    for (const [name, value] of Object.entries(extra)) {
      if (PROTECTED_HEADERS.has(name.toLowerCase())) continue;
      headers.set(name, value);
    }
  }
  return headers;
}

async function decodeProblem(response: Response): Promise<ApiError> {
  const requestId = response.headers.get('X-Request-ID');
  let problem: ProblemBody | null = null;
  if (isJsonContentType(response.headers.get('Content-Type'))) {
    try {
      const bytes = await readCapped(response, MAX_JSON_BYTES);
      if (bytes.byteLength > 0) problem = JSON.parse(new TextDecoder('utf-8').decode(bytes)) as ProblemBody;
    } catch (err) {
      if (err instanceof ApiError) throw err;
      problem = null;
    }
  }
  // Non-JSON bodies (gateway HTML) are discarded, never parsed or stored.
  const correlationId = problem?.correlation_id ?? requestId ?? null;
  const retryAfter = parseRetryAfter(response.headers.get('Retry-After'), problem?.retry_after);
  let errorCode: ErrorCode | string | null = problem?.error_code ?? null;
  if (!errorCode) {
    if (response.status === 401) errorCode = 'UNAUTHORIZED';
    else if (response.status === 408) errorCode = 'TIMEOUT';
    else if (response.status === 409) errorCode = deriveConflictCode(problem?.type);
    else if (response.status === 429) errorCode = 'RATE_LIMITED';
    else if (response.status >= 500) errorCode = 'SERVICE_UNAVAILABLE';
    else if (response.status >= 400) errorCode = 'NETWORK_ERROR';
  }
  return new ApiError({
    status: response.status,
    errorCode,
    correlationId,
    retryAfter,
    detail: problem?.detail ?? null,
    problemType: problem?.type ?? null,
  });
}

function extractLinks(payload: unknown): Record<string, string> | undefined {
  if (typeof payload !== 'object' || payload === null) return undefined;
  const raw = (payload as { _links?: unknown })._links;
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return undefined;
  const links: Record<string, string> = {};
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof value === 'string') links[key] = value;
  }
  return Object.keys(links).length > 0 ? links : undefined;
}

async function dispatchJson<T>(
  path: string,
  opts: RequestOptions,
  method: HttpMethod,
  requestId: string,
  idempotencyKey: string | undefined,
): Promise<ApiResultWithLinks<T>> {
  const url = buildUrl(path, opts.query);
  const composed = composeSignal(opts.signal);
  const headers = buildHeaders(method, requestId, idempotencyKey, opts.accept ?? 'application/json', opts.headers);
  let response: Response;
  try {
    response = await fetch(url, {
      method,
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      credentials: 'include',
      signal: composed.signal,
    });
  } catch (err) {
    if (composed.didCallerAbort()) throw abortRejection(opts.signal as AbortSignal);
    if (composed.didTimeOut()) {
      throw new ApiError({ status: 0, errorCode: 'NETWORK_ERROR', correlationId: requestId });
    }
    if (err instanceof Error && isAbortLike(err)) throw err;
    throw new ApiError({ status: 0, errorCode: 'NETWORK_ERROR', correlationId: requestId });
  } finally {
    composed.cleanup();
  }

  captureCsrfFromResponse(response);
  const requestIdHeader = response.headers.get('X-Request-ID');

  if (response.status === 429) {
    rateLimitedUntil = Date.now() + (parseRetryAfter(response.headers.get('Retry-After')) ?? 1) * 1000;
  } else if (response.ok) {
    rateLimitedUntil = 0;
  }

  if (!response.ok) {
    const error = await decodeProblem(response);
    // Fire before throwing so AuthProvider can stash the navigation context while
    // the caller still transitions to its "signing in…" state.
    if (response.status === 401) notifyUnauthorized(method, path, opts.body);
    throw error;
  }

  const { freshness, age } = parseFreshness(response.headers.get('X-Data-Freshness'));
  const meta: ResponseMeta = {
    correlationId: requestIdHeader ?? requestId,
    freshness,
    ...(age !== undefined ? { staleAgeSeconds: age } : {}),
    rateLimit: parseRateLimit(response),
  };

  const contentType = response.headers.get('Content-Type');
  if (response.status === 204 || contentType === null || contentType.trim() === '') {
    return { data: undefined as T, meta };
  }
  if (!isJsonContentType(contentType)) {
    throw new ApiError({
      status: response.status,
      errorCode: 'PARSE_ERROR',
      correlationId: meta.correlationId,
    });
  }
  const text = new TextDecoder('utf-8').decode(await readCapped(response, MAX_JSON_BYTES));
  let data: unknown;
  try {
    data = text.length > 0 ? JSON.parse(text) : undefined;
  } catch {
    throw new ApiError({
      status: response.status,
      errorCode: 'PARSE_ERROR',
      correlationId: meta.correlationId,
    });
  }
  const links = extractLinks(data);
  return links ? { data: data as T, meta, links } : { data: data as T, meta };
}

function notifyUnauthorized(method: string, path: string, body: unknown): void {
  if (!unauthorizedHandler) return;
  try {
    // Body only — never headers or tokens — so the replay context carries no credentials.
    unauthorizedHandler({ method, path, body });
  } catch {
    // A failing handler must not replace the ApiError the caller needs to see.
  }
}

function registerUnauthorizedHandler(handler: ((ctx: UnauthorizedContext) => void) | null): void {
  unauthorizedHandler = handler;
}

// Synchronous read: 429 backoff window from this client, or work already in the
// shared queue. Consumed by generationSlice for the peak-load indicator.
function isQueueBlocked(): boolean {
  return rateLimitedUntil > Date.now() || requestQueue.pending() > 0;
}

function clampAttempts(maxRetries: number | undefined): number {
  const raw = typeof maxRetries === 'number' && Number.isFinite(maxRetries)
    ? Math.floor(maxRetries)
    : MAX_RETRIES_DEFAULT;
  return Math.min(Math.max(raw, 0), MAX_RETRIES_CAP) + 1;
}

async function attemptJson<T>(
  path: string,
  opts: RequestOptions,
  method: HttpMethod,
  requestId: string,
  idempotencyKey: string | undefined,
  maxAttempts: number,
): Promise<ApiResultWithLinks<T>> {
  for (let attempt = 0;; attempt += 1) {
    try {
      // One logical call owns one token check: a token rotated between attempts
      // must fail as 401 (re-auth replay) rather than loop on the stale header.
      return await dispatchJson<T>(path, opts, method, requestId, idempotencyKey);
    } catch (err) {
      const retryable =
        err instanceof ApiError &&
        attempt + 1 < maxAttempts &&
        RETRYABLE_FETCH_STATUS.has(err.status);
      // 408/401/403/400/404/409/422 are terminal: 408 especially must never re-issue
      // a generation (no artifact was persisted; retrying risks duplicates later).
      if (!retryable) throw err;
      const delayMs = Math.max(
        err.retryAfter !== null ? Math.min(err.retryAfter * 1000, RETRY_AFTER_CAP_S * 1000) : 0,
        computeBackoff(attempt),
      );
      await sleepWithAbort(delayMs, opts.signal);
    }
  }
}

async function request<T>(path: string, opts: RequestOptions = {}): Promise<ApiResultWithLinks<T>> {
  const method = opts.method ?? 'GET';
  // Minted once per logical call and reused by every internal retry: one submission,
  // one idempotency key, one correlation id.
  const idempotencyKey = opts.idempotencyKey ?? (MUTATING_METHODS.has(method) ? newUuid() : undefined);
  const requestId = opts.requestId ?? newUuid();
  const maxAttempts = clampAttempts(opts.maxRetries);
  if (opts.skipQueue !== true && isQueueBlocked()) {
    // maxAttempts: 1 — the queue serializes (concurrency 1–2) but never retries;
    // attemptJson owns the backoff so 429/timeout retries stay single-layered and
    // 408 is never re-issued by the queue's own retry policy.
    return requestQueue.enqueue<ApiResultWithLinks<T>>({
      task: () => attemptJson<T>(path, opts, method, requestId, idempotencyKey, maxAttempts),
      maxAttempts: 1,
      label: `${method} ${path}`,
    });
  }
  return attemptJson<T>(path, opts, method, requestId, idempotencyKey, maxAttempts);
}

async function download(
  path: string,
  body?: unknown,
  opts: DownloadOptions = {},
): Promise<DownloadResult> {
  const method = opts.method ?? 'POST';
  const requestId = newUuid();
  const url = buildUrl(path);
  const composed = composeSignal(opts.signal);
  const headers = buildHeaders(method as HttpMethod, requestId, undefined, opts.accept ?? DOWNLOAD_ACCEPT, undefined);
  let response: Response;
  try {
    response = await fetch(url, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'include',
      signal: composed.signal,
    });
  } catch (err) {
    if (composed.didCallerAbort()) throw abortRejection(opts.signal as AbortSignal);
    if (composed.didTimeOut()) throw new ApiError({ status: 0, errorCode: 'TIMEOUT', correlationId: requestId });
    if (err instanceof Error && isAbortLike(err)) throw err;
    throw new ApiError({ status: 0, errorCode: 'NETWORK_ERROR', correlationId: requestId });
  } finally {
    composed.cleanup();
  }

  captureCsrfFromResponse(response);
  if (!response.ok) {
    const error = await decodeProblem(response);
    if (response.status === 401) notifyUnauthorized(method, path, body);
    throw error; // PDF failures surface as errorCode — the in-app view is never touched.
  }

  const contentType = (response.headers.get('Content-Type') ?? 'application/octet-stream')
    .split(';')[0]
    .trim()
    .toLowerCase();
  if (!ALLOWED_DOWNLOAD_CONTENT_TYPES.has(contentType)) {
    throw new ApiError({
      status: response.status,
      errorCode: 'CLIENT_UNEXPECTED_CONTENT_TYPE',
      correlationId: response.headers.get('X-Request-ID') ?? requestId,
    });
  }
  const bytes = await readCapped(response, MAX_DOWNLOAD_BYTES);
  const filename = filenameFromDisposition(response);
  return {
    blob: new Blob([bytes], { type: contentType }),
    ...(filename ? { filename } : {}),
    contentType,
  };
}

/** The application's only fetch surface; every backend call in the SPA flows through here. */
export const apiClient = {
  request,
  download,
  setUnauthorizedHandler: registerUnauthorizedHandler,
};
