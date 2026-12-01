/**
 * System-health polling hook and generation-log infinite query over api/health.ts.
 * A 503 from /health is per-dependency data (status "down"), not an error — only
 * 401/429/network faults take the backoff path. Auth and role gating belong to the
 * routing layer; this hook halts polling permanently once a 401 arrives.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { getGenerationLogs, getHealth } from '@/api/health';
import type { GenerationLogsQuery } from '@/api/health';
import type { DependencyStatus, GenerationLogRow, HealthStatus } from '@/types/api';
import { clampLimit, DEFAULT_PAGE_SIZE, mergePages } from '@/utils/pagination';
import { computeBackoff } from '@/utils/backoff';

/** Fixed cadence; a single admin tab consumes 2 req/min of the 200 GET/min budget. */
const POLL_INTERVAL_MS = 30_000;
/** Consecutive failed probes before pausing automatic polling entirely. */
const FAILURE_CAP = 5;
/** Ceiling for 429-driven waits; Retry-After below this wins outright. */
const RATE_LIMIT_MAX_MS = 60_000;
/** Keystroke noise absorber for the generation-log filters (§6.6 mandates >= 150 ms). */
const FILTER_DEBOUNCE_MS = 200;
const REPORT_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const DATE_ONLY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

/** Structural mirror of the ApiError fields read here; see utils/backoff.ts for the same precedent. */
interface ApiErrorLike {
  status?: number;
  errorCode?: string;
  retryAfter?: number;
  userDetail?: string;
}

function isHealthState(value: unknown): boolean {
  return value === 'ok' || value === 'degraded' || value === 'down';
}

function isDependencyStatus(value: unknown): value is DependencyStatus {
  if (typeof value !== 'object' || value === null) return false;
  const dep = value as Record<string, unknown>;
  if (!isHealthState(dep.status)) return false;
  if (dep.latency_ms !== undefined && typeof dep.latency_ms !== 'number') return false;
  if (dep.detail !== undefined && typeof dep.detail !== 'string') return false;
  return true;
}

/**
 * Narrows an untrusted /health body to {@link HealthStatus}. A proxy-generated
 * error page or unexpected shape must degrade to `unknown`, never be expanded
 * into state key by key.
 */
function isHealthStatusPayload(value: unknown): value is HealthStatus {
  if (typeof value !== 'object' || value === null) return false;
  const body = value as Record<string, unknown>;
  if (!isHealthState(body.status)) return false;
  if (typeof body.dependencies !== 'object' || body.dependencies === null) return false;
  return Object.values(body.dependencies).every(isDependencyStatus);
}

function toErrorMessage(err: unknown): string {
  const apiErr = err as ApiErrorLike;
  return apiErr?.userDetail ?? 'Unable to reach the report service.';
}

function toErrorCode(err: unknown): string {
  const apiErr = err as ApiErrorLike;
  return apiErr?.errorCode ?? 'HEALTH_CHECK_FAILED';
}

export interface HealthPollError {
  message: string;
  code: string;
  retryAfterSeconds: number | null;
}

export interface UseHealthResult {
  /** Validated payload, or null when the last response could not be understood. */
  health: HealthStatus | null;
  status: 'ok' | 'degraded' | 'down' | 'unknown';
  degraded: boolean;
  degradedDependencies: string[];
  lastCheckedAt: string | null;
  isInitialLoading: boolean;
  isPolling: boolean;
  isError: boolean;
  error: HealthPollError | null;
  retryAfterSeconds: number | null;
  isRateLimited: boolean;
  isUnavailable: boolean;
  wasDegraded: boolean;
  statusChangedAt: string | null;
  pollIntervalMs: number;
  /** Clears the failure counter and resumes polling immediately. */
  retry: () => void;
}

/**
 * Polls `GET /health` at a fixed 30 s cadence with exponential backoff on
 * transport errors, pausing on tab hide and halting permanently on 401.
 */
export function useHealth(): UseHealthResult {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);
  const [isInitialLoading, setIsInitialLoading] = useState(true);
  const [isPolling, setIsPolling] = useState(false);
  const [error, setError] = useState<HealthPollError | null>(null);
  const [retryAfterSeconds, setRetryAfterSeconds] = useState<number | null>(null);
  const [isRateLimited, setIsRateLimited] = useState(false);
  const [isUnavailable, setIsUnavailable] = useState(false);
  const [wasDegraded, setWasDegraded] = useState(false);
  const [statusChangedAt, setStatusChangedAt] = useState<string | null>(null);
  const [retryNonce, setRetryNonce] = useState(0);

  const abortRef = useRef<AbortController | null>(null);
  const haltedRef = useRef(false);
  const wasDegradedRef = useRef(false);

  useEffect(() => {
    let mounted = true;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let attempts = 0;
    let controller: AbortController | null = null;

    const clearTimer = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    };

    const applyHealth = (payload: HealthStatus) => {
      setHealth(payload);
      const nowDegraded = payload.status !== 'ok';
      if (nowDegraded) {
        wasDegradedRef.current = true;
        setWasDegraded(true);
      } else if (wasDegradedRef.current) {
        // Recovery end-of-episode: the salient moment for triage consumers.
        wasDegradedRef.current = false;
        setStatusChangedAt(new Date().toISOString());
      }
    };

    const tick = async () => {
      if (haltedRef.current || !mounted) return;
      controller = new AbortController();
      abortRef.current = controller;
      setIsPolling(true);
      let nextDelayMs = POLL_INTERVAL_MS;
      try {
        const result = await getHealth({ signal: controller.signal });
        if (!mounted) return;
        attempts = 0;
        setLastCheckedAt(new Date().toISOString());
        setError(null);
        setRetryAfterSeconds(null);
        setIsRateLimited(false);
        setIsUnavailable(false);
        if (isHealthStatusPayload(result.data)) {
          applyHealth(result.data);
        } else {
          setHealth(null);
        }
      } catch (err) {
        if (!mounted) return;
        const apiErr = err as ApiErrorLike;
        if (apiErr?.status === 401) {
          // Never let a timer re-send an expired token; apiClient owns the re-auth redirect.
          haltedRef.current = true;
          clearTimer();
          setError({
            message: apiErr.userDetail ?? 'Session expired.',
            code: apiErr.errorCode ?? 'UNAUTHENTICATED',
            retryAfterSeconds: null,
          });
          return;
        }
        attempts += 1;
        const backoffMs = computeBackoff(attempts);
        if (apiErr?.status === 429) {
          setIsRateLimited(true);
          const retryAfterMs = (apiErr.retryAfter ?? 0) * 1000;
          nextDelayMs = Math.min(Math.max(retryAfterMs, backoffMs), RATE_LIMIT_MAX_MS);
        } else {
          nextDelayMs = backoffMs;
        }
        if (attempts >= FAILURE_CAP) {
          setIsUnavailable(true);
          return;
        }
        const seconds = Math.ceil(nextDelayMs / 1000);
        setError({ message: toErrorMessage(err), code: toErrorCode(err), retryAfterSeconds: seconds });
        setRetryAfterSeconds(seconds);
      } finally {
        if (mounted) {
          setIsPolling(false);
          setIsInitialLoading(false);
        }
      }
      if (mounted && !haltedRef.current) {
        clearTimer();
        timer = setTimeout(() => {
          void tick();
        }, nextDelayMs);
      }
    };

    const onVisibilityChange = () => {
      if (document.hidden) {
        clearTimer();
      } else if (!haltedRef.current) {
        void tick();
      }
    };

    document.addEventListener('visibilitychange', onVisibilityChange);
    void tick();

    return () => {
      mounted = false;
      clearTimer();
      controller?.abort();
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [retryNonce]);

  const retry = useCallback(() => {
    haltedRef.current = false;
    setIsUnavailable(false);
    setError(null);
    setRetryNonce((n) => n + 1);
  }, []);

  const status = health ? health.status : 'unknown';
  const degraded = status === 'degraded' || status === 'down';
  const degradedDependencies = useMemo(
    () =>
      health
        ? Object.entries(health.dependencies)
            .filter(([, dep]) => dep.status !== 'ok')
            .map(([name]) => name)
        : [],
    [health],
  );

  return {
    health,
    status,
    degraded,
    degradedDependencies,
    lastCheckedAt,
    isInitialLoading,
    isPolling,
    isError: error !== null,
    error,
    retryAfterSeconds,
    isRateLimited,
    isUnavailable,
    wasDegraded,
    statusChangedAt,
    pollIntervalMs: POLL_INTERVAL_MS,
    retry,
  };
}

/** Bounded filter set — the only keys the generation-log endpoint accepts. */
export interface GenerationLogFilters {
  reportId?: string;
  from?: string;
  to?: string;
  limit?: number;
}

export interface UseGenerationLogsResult {
  items: GenerationLogRow[];
  hasMore: boolean;
  /** No-op (never undefined) when the cursor is exhausted or a fetch is in flight. */
  loadMore: () => void;
  isInitialLoading: boolean;
  isLoadingMore: boolean;
  isFetching: boolean;
  isError: boolean;
  error: string | null;
  refetch: () => void;
}

function toValidatedQuery(filters: GenerationLogFilters): GenerationLogsQuery {
  const query: GenerationLogsQuery = { limit: clampLimit(filters.limit, DEFAULT_PAGE_SIZE) };
  if (typeof filters.reportId === 'string' && REPORT_ID_PATTERN.test(filters.reportId)) {
    query.reportId = filters.reportId;
  }
  if (
    typeof filters.from === 'string' &&
    DATE_ONLY_PATTERN.test(filters.from) &&
    !Number.isNaN(Date.parse(filters.from))
  ) {
    query.from = filters.from;
  }
  if (
    typeof filters.to === 'string' &&
    DATE_ONLY_PATTERN.test(filters.to) &&
    !Number.isNaN(Date.parse(filters.to))
  ) {
    query.to = filters.to;
  }
  return query;
}

/**
 * Debounced, cursor-paged generation-log query: pages stitch via
 * utils/pagination.mergePages, in-flight requests abort on filter change so
 * out-of-order responses cannot overwrite newer rows.
 */
export function useGenerationLogs(filters: GenerationLogFilters): UseGenerationLogsResult {
  const [items, setItems] = useState<GenerationLogRow[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [isInitialLoading, setIsInitialLoading] = useState(true);
  const [isLoadingMore, setIsLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  const cursorRef = useRef<string | null>(null);
  const loadingMoreRef = useRef(false);
  const mountedRef = useRef(true);
  const queryRef = useRef<GenerationLogsQuery | null>(null);
  const requestRef = useRef<AbortController | null>(null);

  const filtersKey = JSON.stringify(filters);
  const [debouncedKey, setDebouncedKey] = useState(filtersKey);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedKey(filtersKey), FILTER_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [filtersKey]);

  const query = useMemo(
    () => toValidatedQuery(JSON.parse(debouncedKey) as GenerationLogFilters),
    [debouncedKey],
  );
  queryRef.current = query;

  useEffect(() => {
    mountedRef.current = true;
    cursorRef.current = null;
    requestRef.current?.abort();

    const controller = new AbortController();
    requestRef.current = controller;
    let cancelled = false;

    setIsInitialLoading(true);
    setError(null);
    setIsLoadingMore(false);
    loadingMoreRef.current = false;

    void (async () => {
      try {
        const result = await getGenerationLogs(query, { signal: controller.signal });
        if (cancelled) return;
        cursorRef.current = result.data.next_cursor;
        setItems(result.data.items);
        setHasMore(result.data.has_more);
      } catch (err) {
        if (cancelled) return;
        setError(toErrorMessage(err));
        setItems([]);
        setHasMore(false);
      } finally {
        if (!cancelled) {
          setIsInitialLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
      controller.abort();
      mountedRef.current = false;
    };
  }, [query, reloadNonce]);

  const loadMore = useCallback(() => {
    if (!hasMore || loadingMoreRef.current || cursorRef.current === null) return;
    loadingMoreRef.current = true;
    setIsLoadingMore(true);
    const controller = new AbortController();
    requestRef.current?.abort();
    requestRef.current = controller;

    void (async () => {
      try {
        const result = await getGenerationLogs(
          { ...queryRef.current, cursor: cursorRef.current },
          { signal: controller.signal },
        );
        if (!mountedRef.current) return;
        cursorRef.current = result.data.next_cursor;
        setItems((prev) => mergePages(prev, result.data.items));
        setHasMore(result.data.has_more);
      } catch (err) {
        if (!mountedRef.current) return;
        setError(toErrorMessage(err));
      } finally {
        loadingMoreRef.current = false;
        if (mountedRef.current) {
          setIsLoadingMore(false);
        }
      }
    })();
  }, [hasMore]);

  const refetch = useCallback(() => setReloadNonce((n) => n + 1), []);

  return {
    items,
    hasMore,
    loadMore,
    isInitialLoading,
    isLoadingMore,
    isFetching: isInitialLoading || isLoadingMore,
    isError: error !== null,
    error,
    refetch,
  };
}

/**
 * Reduces an untrusted field to clipboard-safe text: control characters
 * stripped, tag-like sequences removed until stable, nullish rendered as "—".
 */
function clipboardSafe(value: string | null | undefined): string {
  if (value === null || value === undefined) return '—';
  let out = value.replace(/[\u0000-\u001F\u007F]/g, '');
  let previous: string;
  do {
    previous = out;
    out = out.replace(/<[^>]*>/g, '');
  } while (out !== previous);
  return out;
}

/**
 * Composes the ticket-ready triage block from a log entry. Pure and
 * synchronous so the caller's copy-confirmation feedback stays immediate.
 * Only opaque identifiers are included — never actor ids or detail text.
 */
export function buildTriageContext(entry: GenerationLogRow): string {
  return [
    `Report ID: ${clipboardSafe(entry.report_id)}`,
    `Timestamp: ${clipboardSafe(entry.timestamp_utc)}`,
    `Event: ${clipboardSafe(entry.event)}`,
    `Outcome: ${clipboardSafe(entry.outcome)}`,
    `Error Code: ${clipboardSafe(entry.error_code)}`,
    `Correlation ID: ${clipboardSafe(entry.correlation_id)}`,
  ].join('\n');
}

/**
 * Writes {@link buildTriageContext}'s output via the native clipboard API.
 * Returns false on rejection (insecure context, permission denied); the
 * caller owns the visual confirmation either way.
 */
export async function copyTriageContext(entry: GenerationLogRow): Promise<boolean> {
  const text = buildTriageContext(entry);
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
