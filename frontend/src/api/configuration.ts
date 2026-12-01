// Typed endpoints for admin-scoped configuration-as-data: application configuration
// and its supersession history, fiscal calendars, and data-source connection metadata.
// Transport, auth, CSRF, backoff and RFC 7807 decoding live in apiClient; this module
// adds only the cheap pre-dispatch guards (opaque-id shape, blank labels, limit clamp,
// credential-material containment) so the admin form gets an inline error instead of a
// network round-trip. No caching, retry, debounce or optimistic mutation here: TanStack
// Query (useConfiguration) owns cache freshness, apiClient owns 429/401 handling.
// Server payloads are passed through byte-identically — names and jurisdictions are
// UTF-8 data, and escaping is a presentation-layer responsibility.

import { apiClient, ApiError } from './client';
import type { ApiResult, CursorQuery, Page } from '@/types/api';
import type {
  AppConfiguration,
  DataSourceConfig,
  FiscalCalendar,
  PermissionMatrixEntry,
  PeriodBoundary,
  PrecisionConfig,
} from '@/types/config';

export interface ConfigurationRequestOptions {
  signal?: AbortSignal;
}

/** One entry of the configuration supersession chain; `superseded_by` points at the next `version_no`. */
export interface ConfigurationVersion {
  version_no: number;
  changed_at_utc: string;
  /** PII-bearing identifier. Render only on Admin/Compliance role-gated surfaces. */
  changed_by: string;
  superseded_by: number | null;
  /** UNTRUSTED server text. Render via textContent or framework escaping only. Never innerHTML. */
  change_summary?: string;
  precision?: PrecisionConfig;
  retention_years?: number;
  max_date_range_years?: number;
  jurisdiction?: string;
  role_permission_matrix?: PermissionMatrixEntry[];
}

/** Cursor-pagination query for version history / calendar lists; the server caps `limit` at 200. */
export type ConfigurationListQuery = CursorQuery;

/**
 * Grouped write surface mirroring AppConfiguration's sub-objects, so the editor
 * renders collapsible sections rather than a flat field list.
 */
export interface ConfigurationPatch {
  precision?: PrecisionConfig;
  retention_years?: number;
  max_date_range_years?: number;
  jurisdiction?: string;
  role_permission_matrix?: PermissionMatrixEntry[];
  /** Sent as `If-Match` against `version_no` for optimistic concurrency. */
  expectedVersion?: number;
}

export interface FiscalCalendarCreateRequest {
  jurisdiction: string;
  label: string;
  fiscal_year_start_month: number;
  cutoff_timezone: string;
  periods: PeriodBoundary[];
  holiday_dates?: string[];
}

export type FiscalCalendarPatch = Partial<FiscalCalendarCreateRequest>;

/**
 * Data-source write contract: an explicit field allowlist with no index signature, so
 * adding a secret-bearing field is a compile error rather than a runtime surprise. Only
 * the opaque `credential_reference` is accepted; secret material never crosses this seam.
 */
export interface DataSourceUpdateRequest {
  base_url?: string;
  schema_contract_id?: string;
  timeout_ms?: number;
  breaker_thresholds?: DataSourceConfig['breaker_thresholds'];
  /** Opaque secret-manager reference (e.g. `vault:prod/fin/generic/erp-conn-01`), never a secret value. */
  credential_reference?: string;
}

export interface DataSourceCreateRequest extends DataSourceUpdateRequest {
  name: string;
  kind: DataSourceConfig['kind'];
}

const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 200;
const MAX_NAME_LENGTH = 256;

// Opaque ids only (UUIDv4/ULID shape). Accept-known-good validation happens before the
// value is interpolated into a request path, so an id arriving from a URL fragment cannot
// inject extra segments or poison cache keys; apiClient independently rejects absolute
// and traversal paths when it composes the final URL.
const RESOURCE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

// Field-name heuristic backing both the write guard and the response guard. It
// deliberately excludes `credential_reference`, which is reference data, not a secret.
const SECRET_FIELD_PATTERN = /secret|password|passwd|token|private_key|api_key|credential_value|credential_secret/i;

function isDevMode(): boolean {
  const env = (import.meta as unknown as { env?: Record<string, unknown> }).env ?? {};
  return env.DEV === true;
}

function validationError(detail: string): ApiError {
  return new ApiError({ status: 422, errorCode: 'VALIDATION_FAILED', detail });
}

// Returns the encoded path segment; callers may interpolate only this value.
function encodeResourceId(id: string): string {
  if (typeof id !== 'string' || !RESOURCE_ID_PATTERN.test(id)) {
    throw validationError('Resource identifier must be 1–64 letters, digits, hyphens or underscores.');
  }
  return encodeURIComponent(id);
}

function clampLimit(limit: number | undefined): number {
  const requested = Math.floor(limit ?? DEFAULT_LIMIT);
  return Number.isFinite(requested) && requested > 0 ? Math.min(requested, MAX_LIMIT) : DEFAULT_LIMIT;
}

function listQuery(query: ConfigurationListQuery): { cursor?: string; limit: number } {
  // Cursor is opaque, untrusted text: passed as a query value (apiClient encodes it
  // via URLSearchParams), never interpolated into markup or composed into a URL.
  return { cursor: query.cursor ?? undefined, limit: clampLimit(query.limit) };
}

function collectSecretKeys(value: unknown, path: string[], found: Set<string>): Set<string> {
  if (Array.isArray(value)) {
    for (const item of value) collectSecretKeys(item, path, found);
    return found;
  }
  if (typeof value !== 'object' || value === null) return found;
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (SECRET_FIELD_PATTERN.test(key)) found.add([...path, key].join('.'));
    collectSecretKeys(child, [...path, key], found);
  }
  return found;
}

// Runtime belt for the type-level contract: a body carrying secret-named keys (possible
// via an unchecked cast, since types vanish at runtime) is refused locally and never
// reaches the network, devtools history, or error-reporting breadcrumbs.
function assertNoSecretFields(body: unknown): void {
  const offending = collectSecretKeys(body, [], new Set<string>());
  if (offending.size === 0) return;
  throw new ApiError({
    status: 422,
    errorCode: 'VALIDATION_FAILED',
    detail: `Field "${offending.values().next().value}" is not accepted here. Provide an opaque credential reference instead.`,
  });
}

function stripSecretFields<T>(value: T): T {
  if (Array.isArray(value)) return value.map((item) => stripSecretFields(item)) as unknown as T;
  if (typeof value !== 'object' || value === null) return value;
  const clean: Record<string, unknown> = {};
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (SECRET_FIELD_PATTERN.test(key)) continue;
    clean[key] = stripSecretFields(child);
  }
  return clean as T;
}

// A misconfigured backend must not push credential material into client state: loud in
// development, stripped in production (never rendered, never logged, never cached).
function guardDataSourcePayload<T>(payload: T): T {
  const offending = collectSecretKeys(payload, [], new Set<string>());
  if (offending.size === 0) return payload;
  if (isDevMode()) {
    throw new ApiError({
      status: 502,
      errorCode: 'SOURCE_UNAVAILABLE',
      detail: `Data-source response carried a forbidden field (${offending.values().next().value}). Credential material must never be returned by the API.`,
    });
  }
  return stripSecretFields(payload);
}

function validateFiscalCalendarPayload(payload: Partial<FiscalCalendarCreateRequest>): void {
  if (payload.label !== undefined) {
    if (payload.label.trim().length === 0) throw validationError('Fiscal calendar name is required and cannot be blank.');
    if (payload.label.length > MAX_NAME_LENGTH) {
      throw validationError(`Fiscal calendar name must be ${MAX_NAME_LENGTH} characters or fewer.`);
    }
  }
  if (payload.jurisdiction !== undefined && payload.jurisdiction.trim().length === 0) {
    throw validationError('Jurisdiction is required and cannot be blank.');
  }
  const month = payload.fiscal_year_start_month;
  if (month !== undefined && (!Number.isInteger(month) || month < 1 || month > 12)) {
    throw validationError('Fiscal year start month must be a whole number between 1 and 12.');
  }
}

function isHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function getAppConfiguration(
  opts: ConfigurationRequestOptions = {},
): Promise<ApiResult<AppConfiguration>> {
  return apiClient.request<AppConfiguration>('/configuration', { method: 'GET', signal: opts.signal });
}

export function getConfigurationVersions(
  query: ConfigurationListQuery = {},
  opts: ConfigurationRequestOptions = {},
): Promise<ApiResult<Page<ConfigurationVersion>>> {
  return apiClient.request<Page<ConfigurationVersion>>('/configuration/versions', {
    method: 'GET',
    signal: opts.signal,
    query: listQuery(query),
  });
}

// Admin-scoped and audit-logged server-side; returns the new version record so the
// caller can show the effective version without a follow-up read.
export async function updateAppConfiguration(
  patch: ConfigurationPatch,
  opts: ConfigurationRequestOptions = {},
): Promise<ApiResult<ConfigurationVersion>> {
  const { expectedVersion, ...body } = patch;
  assertNoSecretFields(body);
  const headers =
    typeof expectedVersion === 'number' && Number.isFinite(expectedVersion)
      ? { 'If-Match': `"${expectedVersion}"` }
      : undefined;
  return apiClient.request<ConfigurationVersion>('/configuration', {
    method: 'PATCH',
    body,
    headers,
    signal: opts.signal,
  });
}

export function listFiscalCalendars(
  query: ConfigurationListQuery = {},
  opts: ConfigurationRequestOptions = {},
): Promise<ApiResult<Page<FiscalCalendar>>> {
  return apiClient.request<Page<FiscalCalendar>>('/fiscal-calendars', {
    method: 'GET',
    signal: opts.signal,
    query: listQuery(query),
  });
}

// async so a failed local guard surfaces as a rejected promise (same failure channel
// as apiClient) instead of a synchronous throw that `.catch` callers miss.
export async function getFiscalCalendar(
  id: string,
  opts: ConfigurationRequestOptions = {},
): Promise<ApiResult<FiscalCalendar>> {
  const segment = encodeResourceId(id);
  return apiClient.request<FiscalCalendar>(`/fiscal-calendars/${segment}`, { method: 'GET', signal: opts.signal });
}

// MFA step-up is enforced server-side and surfaces as a 401/403 ApiError; no client-side
// role short-circuit here, because the server is the authority on both scope and step-up.
export async function createFiscalCalendar(
  payload: FiscalCalendarCreateRequest,
  opts: ConfigurationRequestOptions = {},
): Promise<ApiResult<FiscalCalendar>> {
  validateFiscalCalendarPayload(payload);
  assertNoSecretFields(payload);
  return apiClient.request<FiscalCalendar>('/fiscal-calendars', {
    method: 'POST',
    body: payload,
    signal: opts.signal,
  });
}

export async function updateFiscalCalendar(
  id: string,
  patch: FiscalCalendarPatch,
  opts: ConfigurationRequestOptions = {},
): Promise<ApiResult<FiscalCalendar>> {
  const segment = encodeResourceId(id);
  validateFiscalCalendarPayload(patch);
  assertNoSecretFields(patch);
  return apiClient.request<FiscalCalendar>(`/fiscal-calendars/${segment}`, {
    method: 'PATCH',
    body: patch,
    signal: opts.signal,
  });
}

export function listDataSources(
  query: ConfigurationListQuery = {},
  opts: ConfigurationRequestOptions = {},
): Promise<ApiResult<Page<DataSourceConfig>>> {
  return apiClient
    .request<Page<DataSourceConfig>>('/data-sources', {
      method: 'GET',
      signal: opts.signal,
      query: listQuery(query),
    })
    .then((result) => ({ ...result, data: guardDataSourcePayload(result.data) }));
}

export async function getDataSource(
  id: string,
  opts: ConfigurationRequestOptions = {},
): Promise<ApiResult<DataSourceConfig>> {
  const segment = encodeResourceId(id);
  const result = await apiClient.request<DataSourceConfig>(`/data-sources/${segment}`, {
    method: 'GET',
    signal: opts.signal,
  });
  return { ...result, data: guardDataSourcePayload(result.data) };
}

// Accepts connection metadata only (endpoint, schema contract, thresholds, credential
// reference). Idempotency-Key is generation-only, so none is injected for this write.
export async function updateDataSource(
  id: string,
  patch: DataSourceUpdateRequest,
  opts: ConfigurationRequestOptions = {},
): Promise<ApiResult<DataSourceConfig>> {
  const segment = encodeResourceId(id);
  if (patch.base_url !== undefined && !isHttpUrl(patch.base_url)) {
    throw validationError('Endpoint URL must be a valid http(s) address.');
  }
  if (patch.credential_reference !== undefined && patch.credential_reference.trim().length === 0) {
    throw validationError('Credential reference is required and cannot be blank.');
  }
  assertNoSecretFields(patch);
  return apiClient
    .request<DataSourceConfig>(`/data-sources/${segment}`, { method: 'PATCH', body: patch, signal: opts.signal })
    .then((result) => ({ ...result, data: guardDataSourcePayload(result.data) }));
}
