// System health and generation-log queries for the admin console and the
// IT-support triage workflow. Transport, auth, and error decoding live in
// apiClient; this module adds only pre-dispatch guards and the 503 decode.
// A 503 is information, not an error, for the health consumer: the admin
// dashboard must always render dependency detail (Nielsen H1). No caching and
// no polling cadence here — the consuming hook owns the interval and backoff.

import { apiClient, ApiError } from './client';
import { clampLimit } from '@/utils/pagination';
import type { ApiResult, GenerationLogRow, HealthStatus, Page } from '@/types/api';

export interface HealthRequestOptions {
  signal?: AbortSignal;
}

export interface GenerationLogsQuery {
  cursor?: string | null;
  limit?: number;
  reportId?: string;
  from?: string;
  to?: string;
}

const DEFAULT_LIMIT = 25;

export async function getHealth(
  opts: HealthRequestOptions = {},
): Promise<ApiResult<HealthStatus>> {
  try {
    // maxRetries 0: apiClient retries 503 by default, but the health poll's
    // own cadence is the retry channel — an internal retry loop would delay
    // the degraded-status render and duplicate the hook's backoff.
    return await apiClient.request<HealthStatus>('/health', {
      method: 'GET',
      signal: opts.signal,
      maxRetries: 0,
    });
  } catch (err) {
    if (err instanceof ApiError && err.status === 503) {
      // apiClient discards non-RFC-7807 error bodies, so per-dependency
      // fields cannot be recovered from a 503 payload; synthesize the
      // minimal typed shape so the dashboard renders instead of erroring.
      // userDetail is static client-side errorCopy text, never the server
      // body — safe to surface. Correlation id only is logged.
      console.warn('[health] health probe returned 503', err.correlationId);
      return {
        data: {
          status: 'down',
          dependencies: {
            database: { status: 'down', detail: err.userDetail },
          },
        },
        meta: { correlationId: err.correlationId, freshness: 'unknown' },
      };
    }
    // 401/429/network arrive here as ApiError with status, errorCode,
    // retryAfter and correlationId already populated (client.ts fired the
    // unauthorized handler for 401); the hook discriminates on those.
    throw err;
  }
}

export async function getGenerationLogs(
  q: GenerationLogsQuery = {},
  opts: HealthRequestOptions = {},
): Promise<ApiResult<Page<GenerationLogRow>>> {
  // Guards reject the promise (async) rather than throwing synchronously,
  // matching the createTemplate pattern so callers handle every failure
  // through .catch()/try-await.
  if (q.from !== undefined && Number.isNaN(Date.parse(q.from))) {
    throw new ApiError({
      status: 422,
      errorCode: 'VALIDATION_FAILED',
      detail: 'Dates must be valid ISO-8601 date strings.',
    });
  }
  if (q.to !== undefined && Number.isNaN(Date.parse(q.to))) {
    throw new ApiError({
      status: 422,
      errorCode: 'VALIDATION_FAILED',
      detail: 'Dates must be valid ISO-8601 date strings.',
    });
  }
  if (q.from !== undefined && q.to !== undefined && Date.parse(q.from) > Date.parse(q.to)) {
    throw new ApiError({
      status: 422,
      errorCode: 'INVALID_DATE_RANGE',
      detail: 'The "from" date must not be after the "to" date.',
    });
  }

  const requested = Math.floor(q.limit ?? DEFAULT_LIMIT);
  const limit = Number.isFinite(requested) && requested > 0 ? clampLimit(requested) : DEFAULT_LIMIT;

  // reportId and cursor are opaque, untrusted strings: they ride as
  // structured query values through apiClient's URLSearchParams serializer,
  // never string-concatenated into a path. Wire names are snake_case.
  return apiClient.request<Page<GenerationLogRow>>('/generation-logs', {
    method: 'GET',
    signal: opts.signal,
    query: {
      cursor: q.cursor ?? undefined,
      limit,
      report_id: q.reportId,
      from: q.from,
      to: q.to,
    },
  });
}
