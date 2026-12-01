// Typed endpoints for user administration: account CRUD, MFA-scoped role assignment,
// permission reads and data-restriction writes. Transport, auth, CSRF, retries and
// error decoding live in apiClient; this module adds only cheap pre-dispatch guards
// (opaque-id format, canonical role, limit clamp, step-up token presence) so the admin
// UI gets a local signal instead of a network round-trip.
// Privileged verbs require a fresh IdP step-up token, carried in the X-Step-Up header
// only — never in a path, query, body, or module-scope variable. The backend is
// authoritative on RBAC: no client-side role checks gate these calls, and no permission
// payload is memoized here (a cached matrix would serve stale grants post-revocation).

import { apiClient, ApiError } from './client';
import type { ApiResult, Page } from '@/types/api';
import type { Action, DataRestriction, Role, StepUpToken } from '@/types/auth';

export interface UserSummary {
  /** Opaque identifier (UUIDv4/ULID). PII-bearing: render only on Admin role-gated surfaces. */
  id: string;
  /** UNTRUSTED server text — human-readable row label; render via framework escaping only. */
  display_name: string;
  /** PII. Never placed in a path, query string, error message or analytics breadcrumb. */
  email: string;
  roles: Role[];
  jurisdiction?: string | null;
  status?: 'active' | 'suspended' | null;
}

// Identity provisioning is IdP-side: no password, secret or credential field ever
// crosses this boundary — account metadata and role grants only.
export interface CreateUserDto {
  email: string;
  display_name: string;
  roles?: Role[];
  jurisdiction?: string | null;
}

export interface UpdateUserDto {
  display_name?: string;
  status?: 'active' | 'suspended';
  jurisdiction?: string | null;
}

export interface UserPermissions {
  roles: Role[];
  jurisdiction: string | null;
  data_restrictions: DataRestriction;
  /** Server-complete: every Action key present, even when false. Absent is not `false`. */
  granted_actions: Record<Action, boolean>;
}

export interface UserRequestOptions {
  signal?: AbortSignal;
}

export interface ListUsersQuery {
  /** Admin free-text search; forwarded verbatim, never persisted to client-side form state. */
  query?: string;
  cursor?: string | null;
  limit?: number;
}

const DEFAULT_LIMIT = 25;
const MAX_LIMIT = 200;
const ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const CANONICAL_ROLES: ReadonlySet<string> = new Set<string>(['viewer', 'generator', 'approver', 'admin']);
const STEP_UP_HEADER = 'X-Step-Up';

function invalidIdError(): ApiError {
  return new ApiError({
    status: 422,
    errorCode: 'VALIDATION_FAILED',
    detail: 'User identifier is not a valid opaque id. Reload the user list and try again.',
  });
}

function invalidRoleError(): ApiError {
  return new ApiError({
    status: 422,
    errorCode: 'VALIDATION_FAILED',
    detail: 'Unknown role. Choose Viewer, Generator, Approver, or Admin.',
  });
}

/**
 * Local guard failure raised before any network call: the privileged change cannot be
 * attempted yet. Callers discriminate via `instanceof` and open the MFA challenge
 * instead of rendering an error toast — this is prevention, not error recovery.
 */
export class ClientPreconditionError extends ApiError {
  constructor(detail: string = 'Complete security verification before making this change.') {
    super({ status: 400, errorCode: 'MFA_STEP_UP_REQUIRED', detail });
    this.name = 'ClientPreconditionError';
  }
}

// The `Role` union is erased at compile time, so a value crossing a component boundary
// from server data or localStorage can still be arbitrary text. The gate runs before the
// role reaches a path segment or request body; the backend stays authoritative.
function validateRole(role: Role): void {
  if (!CANONICAL_ROLES.has(role)) throw invalidRoleError();
}

function validateUserId(id: string): void {
  if (!ID_PATTERN.test(id)) throw invalidIdError();
}

// Step-up tokens are single-use and short-lived: never stored, cached, refreshed or
// retried with. An empty/missing token fails here, synchronously, so a token-less
// privileged request can never leave the browser.
function requireStepUp(stepUpToken: StepUpToken | null | undefined): StepUpToken {
  if (!stepUpToken || stepUpToken.length === 0) throw new ClientPreconditionError();
  return stepUpToken;
}

export function listUsers(
  q: ListUsersQuery = {},
  opts: UserRequestOptions = {},
): Promise<ApiResult<Page<UserSummary>>> {
  const requested = Math.floor(q.limit ?? DEFAULT_LIMIT);
  const limit = Number.isFinite(requested) && requested > 0 ? Math.min(requested, MAX_LIMIT) : DEFAULT_LIMIT;
  // Query and cursor are untrusted text: passed as query values (apiClient encodes them
  // via URLSearchParams), never interpolated into markup or composed into a URL.
  // Debouncing (>= 150 ms) belongs to useUsers — a second throttle here would stack
  // latency on top of it and break the typing-to-results feedback loop.
  return apiClient.request<Page<UserSummary>>('/users', {
    method: 'GET',
    signal: opts.signal,
    query: { query: q.query, cursor: q.cursor ?? undefined, limit },
  });
}

// MFA gating on this verb is enforced server-side; apiClient mints the Idempotency-Key
// for mutating methods so a double-submit cannot create two accounts.
export async function createUser(
  dto: CreateUserDto,
  opts: UserRequestOptions = {},
): Promise<ApiResult<UserSummary>> {
  return apiClient.request<UserSummary>('/users', {
    method: 'POST',
    body: dto,
    signal: opts.signal,
  });
}

// async so a failed local guard surfaces as a rejected promise (same failure channel
// as apiClient) instead of a synchronous throw that `.catch` callers miss.
export async function updateUser(
  id: string,
  dto: Partial<UpdateUserDto>,
  opts: UserRequestOptions = {},
): Promise<ApiResult<UserSummary>> {
  validateUserId(id);
  return apiClient.request<UserSummary>(`/users/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: dto,
    signal: opts.signal,
  });
}

export function getPermissions(
  id: string,
  opts: UserRequestOptions = {},
): Promise<ApiResult<UserPermissions>> {
  validateUserId(id);
  return apiClient.request<UserPermissions>(`/users/${encodeURIComponent(id)}/permissions`, {
    method: 'GET',
    signal: opts.signal,
  });
}

// Both role verbs echo the post-mutation permission state so the matrix renders the
// server's view — no optimistic role drift on governance data. A 409
// SEGREGATION_OF_DUTIES_VIOLATION propagates untouched as an ApiError: the matrix
// renders its `detail` verbatim alongside next-step copy.
export async function assignRole(
  id: string,
  role: Role,
  stepUpToken: StepUpToken,
  opts: UserRequestOptions = {},
): Promise<ApiResult<UserPermissions>> {
  const token = requireStepUp(stepUpToken);
  validateRole(role);
  validateUserId(id);
  return apiClient.request<UserPermissions>(`/users/${encodeURIComponent(id)}/roles`, {
    method: 'POST',
    body: { role },
    headers: { [STEP_UP_HEADER]: token },
    signal: opts.signal,
  });
}

export async function removeRole(
  id: string,
  role: Role,
  stepUpToken: StepUpToken,
  opts: UserRequestOptions = {},
): Promise<ApiResult<UserPermissions>> {
  const token = requireStepUp(stepUpToken);
  validateRole(role);
  validateUserId(id);
  return apiClient.request<UserPermissions>(
    `/users/${encodeURIComponent(id)}/roles/${encodeURIComponent(role)}`,
    {
      method: 'DELETE',
      headers: { [STEP_UP_HEADER]: token },
      signal: opts.signal,
    },
  );
}

export async function putDataRestrictions(
  id: string,
  dr: DataRestriction,
  stepUpToken: StepUpToken,
  opts: UserRequestOptions = {},
): Promise<ApiResult<DataRestriction>> {
  const token = requireStepUp(stepUpToken);
  validateUserId(id);
  return apiClient.request<DataRestriction>(`/users/${encodeURIComponent(id)}/data-restrictions`, {
    method: 'PUT',
    body: dr,
    headers: { [STEP_UP_HEADER]: token },
    signal: opts.signal,
  });
}
