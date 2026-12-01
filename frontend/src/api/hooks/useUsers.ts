/**
 * Admin-console data layer: user/permission reads plus the MFA step-up-gated
 * mutations (create account, deactivate, role assignment, row-level data
 * restrictions).
 *
 * ORDERING INVARIANT — every privileged mutation calls `requireStepUp` as the
 * first statement inside `mutationFn`, so a dismissed or failed challenge aborts
 * before a single request is issued. TanStack runs `onMutate` (the optimistic
 * matrix patch) before `mutationFn`, so a dismissal must roll that patch back
 * *silently* — no toast, no error state: the user chose to stop.
 * Every `onError` restores the cached server state BEFORE any feedback renders,
 * so the checkbox snaps back at the same moment the explanation appears and no
 * partially-approved privilege combination is ever displayed.
 *
 * @security
 * - The backend is the sole RBAC authority. Nothing here reads cached role or
 *   `acr` claims to decide whether a request may be sent; a 401/403 is surfaced
 *   as copy, never bypassed, and an `MFA_STEP_UP_REQUIRED` rejection is mapped to
 *   `requiresStepUp` so the caller re-runs the challenge instead of retrying blind.
 * - `StepUpToken` is single-use and short-lived: it exists only as a local binding
 *   inside `mutationFn`, immediately handed to the service layer's `X-Step-Up`
 *   header. It is never stored, cached, returned, toasted, or placed on an error
 *   object. Each privileged request obtains its own token, so a token consumed by
 *   an earlier request in a batch can never be replayed by a later one.
 * - Cache keys carry opaque ids only. The admin free-text search term is folded
 *   into a short deterministic hash past a few characters, so a name or email
 *   typed into the filter does not linger verbatim in the DevTools-visible query
 *   cache on a shared workstation.
 * - Error copy is always developer-authored static text (this file) or the house
 *   mapping in `utils/errorCopy`. Server `detail`/`title`/`message` bodies are
 *   never read or echoed, so no role-graph internals leak and no untrusted string
 *   reaches a render path (CWE-79 / CWE-200). Consumers must still render
 *   `title`/`detail`/`nextSteps` as JSX text children only.
 * - Cursors are opaque tokens: forwarded verbatim, never parsed or composed.
 *
 * Untrusted server text (`UserSummary.display_name`, roles echoed by the API) is
 * passed through untouched for the table to render via framework escaping; this
 * module never builds HTML.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
  type InfiniteData,
  type QueryClient,
  type QueryKey,
} from '@tanstack/react-query';

import {
  assignRole,
  createUser,
  getPermissions,
  listUsers,
  putDataRestrictions,
  removeRole,
  updateUser,
  type CreateUserDto,
  type UserPermissions,
  type UserSummary,
} from '@/api/users';
import { StepUpInProgressError, useMfaStepUp } from '@/auth/useMfaStepUp';
import { toastBus } from '@/components/ui/Toast';
import type { Action, DataRestriction, Role, StepUpToken } from '@/types/auth';
import { describeError, type ErrorCopy } from '@/utils/errorCopy';

/** Structural mirror of `types/api.Page`, kept local so no module outside the API seam is imported. */
interface PageLike<T> {
  items?: T[] | null;
  next_cursor?: string | null;
  has_more?: boolean | null;
}

type UsersCache = InfiniteData<PageLike<UserSummary>, string | null>;

type QueriesDataEntry = readonly [QueryKey, UsersCache | undefined];

interface UsersCacheSnapshot {
  queryKey: QueryKey;
  data: UsersCache | undefined;
}

const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 200;
// Spec floor for the admin search field is 150 ms; 300 ms keeps a typed phrase to
// one request without pushing perceived latency past the 400 ms feedback budget.
const SEARCH_DEBOUNCE_MS = 300;
const MIN_DEBOUNCE_MS = 150;
const USERS_STALE_MS = 30_000;
// Permissions are configuration-level state, refreshed by our own invalidation.
const PERMISSIONS_STALE_MS = 300_000;
const QUERY_MAX_RETRIES = 2;
const RETRY_DELAY_CAP_MS = 30_000;
// Destructive outcomes hold longer than ordinary confirmations.
const DESTRUCTIVE_TOAST_MS = 8_000;
const ERROR_TOAST_MS = 8_000;
const SEARCH_KEY_MAX_PLAINTEXT = 6;

// `SEGREGATION_OF_DUTIES_VIOLATION` is the code the user-admin verbs return;
// `SEGREGATION_OF_DUTIES` is the shared taxonomy member. Both mean the same here.
const SOD_ERROR_CODES: ReadonlySet<string> = new Set([
  'SEGREGATION_OF_DUTIES_VIOLATION',
  'SEGREGATION_OF_DUTIES',
]);

// Fixed display order. The checkbox column order and the server's echoed order both
// normalize through this, so a rollback and a re-render can never disagree.
const ROLE_ORDER: readonly Role[] = ['viewer', 'generator', 'approver', 'admin'];
const CANONICAL_ROLES: ReadonlySet<string> = new Set<string>(ROLE_ORDER);

const REASON_CREATE_USER = 'Create a new user account';
const REASON_DEACTIVATE_USER = 'Deactivate a user account';
const REASON_ASSIGN_ROLES = 'Change role assignments';
const REASON_DATA_RESTRICTIONS = 'Change row-level data restrictions';

/** Static SoD copy: names the conflicting combination and the fix. Never server text. */
const SOD_TITLE = 'Role combination violates segregation of duties';
const SOD_DETAIL = 'Approver + Generator + audit mutation cannot combine on the same user.';
const SOD_NEXT_STEPS: readonly string[] = [
  'Remove the conflicting role and try again.',
  'If this combination is expected, ask your Application Administrator to review the access model.',
];
const PARTIAL_BATCH_NOTE =
  'Earlier changes in this batch were saved. The matrix shows the current saved state.';

/**
 * Cache-key factory. Per-user keys carry the opaque user id only — never an email,
 * employee number, or display name.
 */
export const usersQueryKeys = {
  root: ['users'] as const,
  list: (limit: number, searchKey: string) => ['users', { limit, search: searchKey }] as const,
  permissionsOf: (userId: string) => ['permissions', userId] as const,
};

function clampLimit(limit: number | undefined): number {
  const requested = Math.floor(limit ?? DEFAULT_LIMIT);
  return Number.isFinite(requested) && requested > 0 ? Math.min(requested, MAX_LIMIT) : DEFAULT_LIMIT;
}

function localBackoffMs(attempt: number): number {
  const safeAttempt = Number.isFinite(attempt) && attempt > 0 ? Math.floor(attempt) : 0;
  return Math.min(1000 * 2 ** safeAttempt, RETRY_DELAY_CAP_MS);
}

function fnv1aBase36(value: string): string {
  let hash = 0x811c9dc5;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(36);
}

/**
 * Normalizes a search term for use as a cache-key component: control characters
 * stripped, case folded, and anything past a few characters replaced by a stable
 * hash, so free-text identifiers do not persist verbatim in the query cache while
 * repeat queries still collapse onto one entry.
 */
export function searchKeyOf(raw: string | null | undefined): string {
  if (typeof raw !== 'string') return '';
  const cleaned = raw.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().toLowerCase();
  if (cleaned.length <= SEARCH_KEY_MAX_PLAINTEXT) return cleaned;
  return `h${fnv1aBase36(cleaned)}`;
}

export interface UseUserSearchResult {
  /** Raw draft value — bind to the search `<input>`. */
  term: string;
  /** Raw committed value — use for empty-state copy, never in a cache key. */
  applied: string;
  /** Debounced digest of `applied`, safe to place in a query key. */
  searchKey: string;
  /** Draft differs from the committed value: mid-debounce, no request is in flight for it yet. */
  isPendingCommit: boolean;
  setTerm(next: string): void;
  /** Flushes the debounce window immediately (form submit, Enter, blur). */
  commit(): void;
  clear(): void;
}

/**
 * Debounced search state for the admin user filter. Only `applied`/`searchKey` may
 * feed a query key, so keystrokes cannot fan out into requests.
 */
export function useUserSearch(initialTerm = '', debounceMs = SEARCH_DEBOUNCE_MS): UseUserSearchResult {
  const [term, setTermState] = useState(initialTerm);
  const [applied, setApplied] = useState(initialTerm);
  const [isPendingCommit, setIsPendingCommit] = useState(false);
  const timerRef = useRef<number | null>(null);
  // Mirrors the draft so `commit` can read the latest keystroke without closing
  // over a stale render value or reading it from inside a state updater.
  const termRef = useRef(initialTerm);

  const clearTimer = useCallback((): void => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  useEffect(() => clearTimer, [clearTimer]);

  const commit = useCallback((): void => {
    clearTimer();
    setApplied(termRef.current);
    setIsPendingCommit(false);
  }, [clearTimer]);

  const setTerm = useCallback(
    (next: string): void => {
      const value = typeof next === 'string' ? next : '';
      termRef.current = value;
      setTermState(value);
      clearTimer();
      if (value === applied) {
        setIsPendingCommit(false);
        return;
      }
      setIsPendingCommit(true);
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        setApplied(value);
        setIsPendingCommit(false);
      }, Math.max(MIN_DEBOUNCE_MS, debounceMs));
    },
    [applied, clearTimer, debounceMs],
  );

  const clear = useCallback((): void => {
    clearTimer();
    termRef.current = '';
    setTermState('');
    setApplied('');
    setIsPendingCommit(false);
  }, [clearTimer]);

  const searchKey = useMemo(() => searchKeyOf(applied), [applied]);

  return { term, applied, searchKey, isPendingCommit, setTerm, commit, clear };
}

export interface UseUsersOptions {
  /** Opaque cursor to resume from (persisted navigation context). Forwarded verbatim. */
  cursor?: string | null;
  limit?: number;
  /** Committed search term, i.e. `useUserSearch().applied`. */
  search?: string;
  enabled?: boolean;
}

/** Flattens fetched pages in request order and de-duplicates by opaque id. */
export function usersFrom(data: UsersCache | undefined): UserSummary[] {
  if (!data) return [];
  const seen = new Set<string>();
  const rows: UserSummary[] = [];
  for (const page of data.pages) {
    for (const row of page?.items ?? []) {
      if (!row || typeof row.id !== 'string' || seen.has(row.id)) continue;
      seen.add(row.id);
      rows.push(row);
    }
  }
  return rows;
}

export interface UseUsersResult {
  items: UserSummary[];
  isInitialLoading: boolean;
  isFetchingNextPage: boolean;
  isFetching: boolean;
  hasNextPage: boolean;
  fetchNextPage(): void;
  isError: boolean;
  error: UsersError | null;
  errorCopy: ErrorCopy | null;
  /** True only for a successful fetch with zero rows — an empty result is never an error. */
  isEmpty: boolean;
  refetch(): void;
}

/**
 * Cursor-stitched user directory. Pages concatenate into one list, so the admin
 * scrolls instead of hitting a pagination wall; a 429 pauses the fetch loop with
 * capped exponential backoff instead of raising per-page error toasts.
 */
export function useUsers(options: UseUsersOptions = {}): UseUsersResult {
  const limit = clampLimit(options.limit);
  const rawSearch = typeof options.search === 'string' ? options.search : '';
  const searchKey = useMemo(() => searchKeyOf(rawSearch), [rawSearch]);
  const initialCursor = typeof options.cursor === 'string' && options.cursor.length > 0 ? options.cursor : null;

  const query = useInfiniteQuery({
    queryKey: usersQueryKeys.list(limit, searchKey),
    queryFn: async ({ pageParam, signal }): Promise<PageLike<UserSummary>> => {
      const result = await listUsers(
        { query: rawSearch.length > 0 ? rawSearch : undefined, cursor: pageParam ?? null, limit },
        { signal: signal ?? undefined },
      );
      return result.data;
    },
    initialPageParam: initialCursor,
    // `has_more` is authoritative: anything other than a non-empty string (including
    // null) stops paging, so an empty page can never spin the fetch loop.
    getNextPageParam: (lastPage): string | undefined => {
      const next = lastPage?.next_cursor;
      if (lastPage?.has_more === true && typeof next === 'string' && next.length > 0) return next;
      return undefined;
    },
    enabled: options.enabled ?? true,
    staleTime: USERS_STALE_MS,
    refetchOnWindowFocus: false,
    // A changed search term keeps the previous rows on screen until the new page
    // lands, so the table never flashes empty (CLS + continuity).
    placeholderData: keepPreviousData,
    retry: (failureCount, error) => failureCount < QUERY_MAX_RETRIES && toUsersError(error).retryable,
    retryDelay: (attempt, error) => Math.max(localBackoffMs(attempt), toUsersError(error).retryAfterMs ?? 0),
  });

  const items = useMemo(() => usersFrom(query.data), [query.data]);
  const error = useMemo(() => (query.error ? toUsersError(query.error) : null), [query.error]);

  return {
    items,
    isInitialLoading: query.isPending,
    isFetchingNextPage: query.isFetchingNextPage,
    isFetching: query.isFetching,
    hasNextPage: Boolean(query.hasNextPage),
    fetchNextPage: () => void query.fetchNextPage(),
    isError: query.isError,
    error,
    errorCopy: error ? toErrorCopy(error) : null,
    isEmpty: query.isSuccess && items.length === 0,
    refetch: () => void query.refetch(),
  };
}

const DOMAIN_ORDER = ['Reports', 'Templates', 'Administration', 'Audit', 'System'] as const;

export type PermissionDomain = (typeof DOMAIN_ORDER)[number];

// Exhaustive over `Action`: a new capability fails the build here instead of
// silently dropping out of the permission panel.
const ACTION_DOMAIN: Record<Action, PermissionDomain> = {
  view_report: 'Reports',
  generate_report: 'Reports',
  annotate_report: 'Reports',
  approve_report: 'Reports',
  reject_report: 'Reports',
  export_report: 'Reports',
  view_history: 'Reports',
  manage_templates: 'Templates',
  schedule_templates: 'Templates',
  manage_users: 'Administration',
  assign_roles: 'Administration',
  manage_data_restrictions: 'Administration',
  manage_configuration: 'Administration',
  view_audit_logs: 'Audit',
  export_audit_trail: 'Audit',
  view_health: 'System',
};

// Wording authored here (never derived from wire text) so the panel speaks
// accounting/admin language instead of snake_case capability codes.
const ACTION_LABEL: Record<Action, string> = {
  view_report: 'View reports',
  generate_report: 'Generate reports',
  annotate_report: 'Annotate reports',
  approve_report: 'Approve reports',
  reject_report: 'Reject reports',
  export_report: 'Export reports',
  view_history: 'View report history',
  manage_templates: 'Manage report templates',
  schedule_templates: 'Schedule recurring reports',
  manage_users: 'Manage user accounts',
  assign_roles: 'Assign roles',
  manage_data_restrictions: 'Configure data restrictions',
  manage_configuration: 'Manage system configuration',
  view_audit_logs: 'View audit logs',
  export_audit_trail: 'Export audit trail',
  view_health: 'View system health',
};

// Declaration order doubles as render order, keeping group membership and row order
// deterministic — a prerequisite for a meaningful `aria-sort`.
const ALL_ACTIONS: readonly Action[] = [
  'view_report',
  'generate_report',
  'annotate_report',
  'approve_report',
  'reject_report',
  'export_report',
  'view_history',
  'manage_templates',
  'schedule_templates',
  'manage_users',
  'assign_roles',
  'manage_data_restrictions',
  'manage_configuration',
  'view_audit_logs',
  'export_audit_trail',
  'view_health',
];

export interface PermissionItem {
  action: Action;
  label: string;
  granted: boolean;
}

export interface PermissionGroup {
  domain: PermissionDomain;
  permissions: PermissionItem[];
}

/**
 * Groups the server's flat `granted_actions` map into ordered domains of at most
 * seven items, so the panel renders with no grouping logic of its own. An absent
 * key renders as not granted: a governance display must never imply a capability
 * the server did not assert.
 */
export function buildPermissionGroups(granted: Record<Action, boolean> | undefined): PermissionGroup[] {
  if (!granted) return [];
  const buckets = new Map<PermissionDomain, PermissionItem[]>();
  for (const action of ALL_ACTIONS) {
    const domain = ACTION_DOMAIN[action];
    const item: PermissionItem = { action, label: ACTION_LABEL[action], granted: granted[action] === true };
    const bucket = buckets.get(domain);
    if (bucket) bucket.push(item);
    else buckets.set(domain, [item]);
  }
  return DOMAIN_ORDER.filter((domain) => buckets.has(domain)).map(
    (domain) => ({ domain, permissions: buckets.get(domain) as PermissionItem[] }),
  );
}

export interface UsePermissionsResult {
  permissions: UserPermissions | null;
  permissionGroups: PermissionGroup[];
  grantedActions: Action[];
  roles: Role[];
  dataRestrictions: DataRestriction | null;
  isInitialLoading: boolean;
  isFetching: boolean;
  isError: boolean;
  error: UsersError | null;
  errorCopy: ErrorCopy | null;
  isEmpty: boolean;
}

/**
 * Read-through of one user's effective additive permission set. An empty or missing
 * `userId` disables the query entirely, so a row-hover preview cannot fire requests
 * or surface a validation error.
 */
export function usePermissions(
  userId: string | undefined,
  options: { enabled?: boolean } = {},
): UsePermissionsResult {
  const trimmed = typeof userId === 'string' ? userId.trim() : '';
  const isActive = options.enabled !== false && trimmed.length > 0;

  const query = useQuery({
    queryKey: usersQueryKeys.permissionsOf(trimmed),
    queryFn: async ({ signal }) => (await getPermissions(trimmed, { signal: signal ?? undefined })).data,
    enabled: isActive,
    staleTime: PERMISSIONS_STALE_MS,
    refetchOnWindowFocus: false,
    refetchOnReconnect: true,
    retry: false,
  });

  const error = useMemo(() => (query.error ? toUsersError(query.error) : null), [query.error]);
  const permissions = query.data ?? null;

  const permissionGroups = useMemo(
    () => (permissions ? buildPermissionGroups(permissions.granted_actions) : []),
    [permissions],
  );
  const grantedActions = useMemo(
    () => (permissions ? ALL_ACTIONS.filter((action) => permissions.granted_actions?.[action] === true) : []),
    [permissions],
  );

  return {
    permissions,
    permissionGroups,
    grantedActions,
    roles: normalizeRoles(permissions?.roles),
    dataRestrictions: permissions?.data_restrictions ?? null,
    isInitialLoading: isActive && query.isPending,
    isFetching: query.isFetching,
    isError: query.isError,
    error,
    errorCopy: error ? toErrorCopy(error) : null,
    isEmpty: Boolean(permissions) && grantedActions.length === 0,
  };
}

export type UsersErrorCode =
  | 'SOD_CONFLICT'
  | 'PERMISSION_DENIED'
  | 'MFA_REQUIRED'
  | 'MFA_DISMISSED'
  | 'MFA_IN_PROGRESS'
  | 'MFA_UNAVAILABLE'
  | 'SESSION_EXPIRED'
  | 'RATE_LIMITED'
  | 'NOT_FOUND'
  | 'VALIDATION'
  | 'SERVICE_UNAVAILABLE'
  | 'NETWORK'
  | 'UNKNOWN';

interface UsersErrorInit {
  code: UsersErrorCode;
  title: string;
  detail: string;
  nextSteps: readonly string[];
  retryable: boolean;
  requiresStepUp?: boolean;
  isDismissed?: boolean;
  contactAdmin?: boolean;
  status?: number | null;
  correlationId?: string | null;
  retryAfterMs?: number | null;
}

/**
 * Normalized failure for this module. Carries pre-mapped, HTML-safe copy plus the
 * machine fields a consumer branches on: `isDismissed` (neutral outcome — render
 * nothing), `requiresStepUp` (re-open the challenge, never blind-retry),
 * `retryAfterMs` (429 wait window). `correlationId` is an opaque ticket reference,
 * validated on read, safe to show in a support-handoff line.
 */
export class UsersError extends Error {
  readonly code: UsersErrorCode;
  readonly title: string;
  readonly nextSteps: readonly string[];
  readonly retryable: boolean;
  readonly requiresStepUp: boolean;
  readonly isDismissed: boolean;
  readonly contactAdmin: boolean;
  readonly status: number | null;
  readonly correlationId: string | null;
  readonly retryAfterMs: number | null;

  constructor(init: UsersErrorInit) {
    super(init.detail);
    this.name = 'UsersError';
    this.code = init.code;
    this.title = init.title;
    this.nextSteps = init.nextSteps;
    this.retryable = init.retryable;
    this.requiresStepUp = init.requiresStepUp ?? false;
    this.isDismissed = init.isDismissed ?? false;
    this.contactAdmin = init.contactAdmin ?? false;
    this.status = init.status ?? null;
    this.correlationId = init.correlationId ?? null;
    this.retryAfterMs = init.retryAfterMs ?? null;
  }
}

const CORRELATION_ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/;

/**
 * Reads only the safe scalars off a thrown value. `detail`, `title` and `message`
 * are untrusted server text and are never read; `userMessage` is read only when
 * neither a status nor a code is present to classify, because that field is the
 * auth seam's module-authored channel and always carries static copy.
 */
function readScalars(err: unknown): {
  status: number | undefined;
  code: string | undefined;
  correlationId: string | undefined;
  retryAfterMs: number | undefined;
  safeMessage: string | undefined;
} {
  if (typeof err !== 'object' || err === null) {
    return {
      status: undefined,
      code: undefined,
      correlationId: undefined,
      retryAfterMs: undefined,
      safeMessage: undefined,
    };
  }
  const source = err as Record<string, unknown>;

  const rawStatus = source.status;
  const status = typeof rawStatus === 'number' && Number.isFinite(rawStatus) ? rawStatus : undefined;

  const rawCode = source.errorCode ?? source.error_code;
  const code = typeof rawCode === 'string' ? rawCode : undefined;

  const rawId = source.correlationId ?? source.correlation_id;
  const correlationId = typeof rawId === 'string' && CORRELATION_ID_PATTERN.test(rawId) ? rawId : undefined;

  const rawRetry = source.retryAfter ?? source.retry_after;
  const retryAfterMs =
    typeof rawRetry === 'number' && Number.isFinite(rawRetry) && rawRetry > 0
      ? Math.min(Math.round(rawRetry * 1000), RETRY_DELAY_CAP_MS)
      : undefined;

  const rawUserMessage = source.userMessage;
  const safeMessage =
    status === undefined && code === undefined && typeof rawUserMessage === 'string' && rawUserMessage.trim() !== ''
      ? rawUserMessage.trim()
      : undefined;

  return { status, code, correlationId, retryAfterMs, safeMessage };
}

function hasName(err: unknown, name: string): boolean {
  return typeof err === 'object' && err !== null && (err as { name?: unknown }).name === name;
}

function isStepUpDismissedError(err: unknown): boolean {
  return hasName(err, 'StepUpCancelledError') || hasName(err, 'StepUpCancelled');
}

function isStepUpInProgressError(err: unknown): boolean {
  return err instanceof StepUpInProgressError || hasName(err, 'StepUpInProgress');
}

/**
 * Coerces any thrown value (wire error, step-up rejection, primitive) into a
 * `UsersError`, selecting static copy from `status`/`error_code` only. Idempotent.
 */
export function toUsersError(raw: unknown): UsersError {
  if (raw instanceof UsersError) return raw;

  const { status, code, correlationId, retryAfterMs, safeMessage } = readScalars(raw);
  const base = {
    status: status ?? null,
    correlationId: correlationId ?? null,
    retryAfterMs: retryAfterMs ?? null,
  };

  if (isStepUpDismissedError(raw)) {
    return new UsersError({
      ...base,
      code: 'MFA_DISMISSED',
      title: 'Security verification cancelled',
      detail: 'Verification was cancelled, so no changes were made.',
      nextSteps: ['Select the action again to run verification once more.'],
      retryable: false,
      isDismissed: true,
    });
  }

  if (isStepUpInProgressError(raw)) {
    return new UsersError({
      ...base,
      code: 'MFA_IN_PROGRESS',
      title: 'Security verification already running',
      detail: 'One verification can run at a time. Finish or cancel the open one before starting another.',
      nextSteps: ['Complete or cancel the verification that is currently open.'],
      retryable: false,
    });
  }

  if (code === 'MFA_STEP_UP_REQUIRED') {
    return new UsersError({
      ...base,
      code: 'MFA_REQUIRED',
      title: 'Security verification required',
      detail: 'This change needs a second factor before it can be saved.',
      nextSteps: ['Confirm the verification prompt and try the change again.'],
      retryable: true,
      requiresStepUp: true,
    });
  }

  // 409 on the user-admin verbs is always a segregation-of-duties rejection; the
  // shared taxonomy's generic 409 copy is about concurrent generation and would mislead.
  if (status === 409 || (code !== undefined && SOD_ERROR_CODES.has(code))) {
    return new UsersError({
      ...base,
      code: 'SOD_CONFLICT',
      title: SOD_TITLE,
      detail: SOD_DETAIL,
      nextSteps: SOD_NEXT_STEPS,
      retryable: false,
      contactAdmin: true,
    });
  }

  if (status === 401 || code === 'UNAUTHORIZED') {
    return new UsersError({
      ...base,
      code: 'SESSION_EXPIRED',
      title: 'Your session expired',
      detail: 'Sign in again to continue — nothing was changed.',
      nextSteps: ['Sign in again, then repeat the change.'],
      retryable: false,
    });
  }

  const fallback = describeError(raw);
  const shaped = {
    ...base,
    title: fallback.title,
    detail: fallback.detail,
    nextSteps: fallback.nextSteps,
    retryable: fallback.retryable,
  };

  if (status === 403 || code === 'INSUFFICIENT_PERMISSION') {
    return new UsersError({ ...shaped, code: 'PERMISSION_DENIED', contactAdmin: true });
  }
  if (status === 429 || code === 'RATE_LIMITED') {
    return new UsersError({ ...shaped, code: 'RATE_LIMITED' });
  }
  if (status === 404 || code === 'NOT_FOUND') {
    return new UsersError({ ...shaped, code: 'NOT_FOUND' });
  }
  if (status === 422 || code === 'VALIDATION_FAILED') {
    return new UsersError({ ...shaped, code: 'VALIDATION' });
  }
  if (safeMessage !== undefined) {
    return new UsersError({
      ...base,
      code: 'MFA_UNAVAILABLE',
      title: 'Security verification could not be completed',
      detail: safeMessage,
      nextSteps: ['Try the change again.', 'If this persists, contact IT Support.'],
      retryable: true,
      contactAdmin: true,
    });
  }
  if (status === undefined) {
    return new UsersError({ ...shaped, code: 'NETWORK' });
  }
  if (status >= 500) {
    return new UsersError({ ...shaped, code: 'SERVICE_UNAVAILABLE' });
  }
  return new UsersError({ ...shaped, code: 'UNKNOWN' });
}

/** Maps a `UsersError` onto the house `ErrorCopy` shape, so inline panels and toasts say the same thing. */
export function toErrorCopy(error: UsersError | null | undefined): ErrorCopy | null {
  if (!error) return null;
  return {
    title: error.title,
    detail: error.correlationId ? `${error.detail}\nReference: ${error.correlationId}` : error.detail,
    nextSteps: [...error.nextSteps],
    retryable: error.retryable,
  };
}

/** True when a mutation failed only because the operator stopped the verification — the UI must stay silent. */
export function isStepUpDismissed(error: unknown): boolean {
  return toUsersError(error).isDismissed;
}

type StepUpRequester = (reason: string) => Promise<StepUpToken>;

/** Awaits the challenge and normalizes its rejection channel; the token leaves this scope only toward the service layer. */
async function requestStepUp(requireStepUp: StepUpRequester, reason: string): Promise<StepUpToken> {
  try {
    return await requireStepUp(reason);
  } catch (error) {
    throw toUsersError(error);
  }
}

function normalizeRoles(roles: readonly Role[] | null | undefined): Role[] {
  if (!Array.isArray(roles)) return [];
  // The `Role` union is compile-time only, so a value arriving from server data can
  // still be arbitrary text. Anything unrecognized is dropped before it can reach a
  // path segment; the backend stays authoritative on what was actually accepted.
  const accepted = new Set(roles.filter((role) => CANONICAL_ROLES.has(role)));
  return ROLE_ORDER.filter((role) => accepted.has(role));
}

function snapshotUsersCache(queryClient: QueryClient): UsersCacheSnapshot[] {
  return (queryClient.getQueriesData<UsersCache>({ queryKey: usersQueryKeys.root }) as QueriesDataEntry[]).map(
    (entry) => ({ queryKey: entry[0], data: entry[1] }),
  );
}

/** Restores each entry verbatim; `undefined` reverts a query that did not exist before. */
function restoreUsersCache(queryClient: QueryClient, snapshot: readonly UsersCacheSnapshot[]): void {
  snapshot.forEach((entry) => queryClient.setQueryData<UsersCache>(entry.queryKey, entry.data));
}

/** Patches every cached row for one user across all fetched list pages. */
function patchUserRow(queryClient: QueryClient, userId: string, patch: Partial<UserSummary>): void {
  queryClient.setQueriesData<UsersCache>({ queryKey: usersQueryKeys.root }, (previous) => {
    if (!previous) return previous;
    return {
      ...previous,
      pages: previous.pages.map((page) =>
        page
          ? {
              ...page,
              items: (page.items ?? []).map((row) => (row && row.id === userId ? { ...row, ...patch } : row)),
            }
          : page,
      ),
    };
  });
}

function pushErrorToast(error: UsersError, description?: string): void {
  if (error.isDismissed) return;
  toastBus.push({
    tone: error.code === 'RATE_LIMITED' || error.code === 'MFA_IN_PROGRESS' ? 'warning' : 'error',
    title: error.title,
    description: description ?? error.detail,
    durationMs: ERROR_TOAST_MS,
  });
}

function successToast(title: string, displayName?: string): void {
  toastBus.push({
    tone: 'success',
    title,
    // Display name only — an email address never belongs in a toast that can sit on
    // screen on a shared workstation.
    description: typeof displayName === 'string' && displayName.trim() !== '' ? displayName.trim() : undefined,
  });
}

export interface CreateUserVariables {
  dto: CreateUserDto;
  signal?: AbortSignal;
}

export interface UseCreateUserResult {
  mutate(variables: CreateUserVariables): void;
  mutateAsync(variables: CreateUserVariables): Promise<UserSummary>;
  isPending: boolean;
  isSuccess: boolean;
  isError: boolean;
  error: UsersError | null;
  errorCopy: ErrorCopy | null;
  /** Verification prompt is open — disable the trigger and label it "Waiting for verification…". */
  isAwaitingMFA: boolean;
  reset(): void;
}

/**
 * Creates an account (metadata and role grants only — credential provisioning is
 * IdP-side). The challenge is awaited before dispatch; `createUser` takes no step-up
 * header because the middleware validates the session `acr` for this verb, so the
 * obtained token is deliberately neither transmitted nor retained.
 *
 * A new row's position in a server-ordered list is unknown, so success invalidates
 * the whole `['users']` prefix rather than guessing where to insert it.
 */
export function useCreateUser(): UseCreateUserResult {
  const queryClient = useQueryClient();
  const { requireStepUp, isChallenging } = useMfaStepUp();

  const mutation = useMutation<UserSummary, UsersError, CreateUserVariables>({
    retry: 0,
    mutationFn: async ({ dto, signal }) => {
      await requestStepUp(requireStepUp, REASON_CREATE_USER);
      const result = await createUser(dto, { signal });
      return result.data;
    },
    onSuccess: (user, variables) => {
      queryClient.invalidateQueries({ queryKey: usersQueryKeys.root });
      successToast('User created', variables.dto?.display_name ?? user?.display_name);
    },
    onError: (rawError) => pushErrorToast(toUsersError(rawError)),
  });

  const error = useMemo(() => (mutation.error ? toUsersError(mutation.error) : null), [mutation.error]);

  return {
    mutate: mutation.mutate,
    mutateAsync: mutation.mutateAsync,
    isPending: mutation.isPending,
    isSuccess: mutation.isSuccess,
    isError: mutation.isError,
    error,
    errorCopy: error ? toErrorCopy(error) : null,
    isAwaitingMFA: isChallenging,
    reset: mutation.reset,
  };
}

interface DeactivateContext {
  users: UsersCacheSnapshot[];
}

export interface DeactivateUserVariables {
  userId: string;
  displayName?: string;
  signal?: AbortSignal;
}

export interface UseDeactivateUserResult {
  mutate(variables: DeactivateUserVariables): void;
  mutateAsync(variables: DeactivateUserVariables): Promise<UserSummary>;
  isPending: boolean;
  isSuccess: boolean;
  isError: boolean;
  error: UsersError | null;
  errorCopy: ErrorCopy | null;
  isAwaitingMFA: boolean;
  reset(): void;
}

/**
 * Suspends an account (`status: 'suspended'` — there is no separate delete verb).
 * The row dims optimistically and is restored on any failure, including a dismissed
 * challenge; a 403 (for example the last remaining Admin) rolls the row back before
 * the explanation is shown.
 */
export function useDeactivateUser(): UseDeactivateUserResult {
  const queryClient = useQueryClient();
  const { requireStepUp, isChallenging } = useMfaStepUp();

  const mutation = useMutation<UserSummary, UsersError, DeactivateUserVariables, DeactivateContext>({
    retry: 0,
    onMutate: (variables) => {
      const context: DeactivateContext = { users: snapshotUsersCache(queryClient) };
      patchUserRow(queryClient, variables.userId, { status: 'suspended' });
      return context;
    },
    mutationFn: async ({ userId, signal }) => {
      await requestStepUp(requireStepUp, REASON_DEACTIVATE_USER);
      const result = await updateUser(userId, { status: 'suspended' }, { signal });
      return result.data;
    },
    onSuccess: (user, variables) => {
      patchUserRow(queryClient, variables.userId, {
        status: user?.status ?? 'suspended',
        // Only overwrite roles the server actually echoed; an omitted field must not
        // blank out grants that are still in effect.
        ...(Array.isArray(user?.roles) ? { roles: user.roles } : null),
      });
      toastBus.push({
        tone: 'warning',
        title: 'User deactivated',
        description:
          typeof variables.displayName === 'string' && variables.displayName.trim() !== ''
            ? `${variables.displayName.trim()} can no longer sign in.`
            : 'This user can no longer sign in.',
        durationMs: DESTRUCTIVE_TOAST_MS,
      });
    },
    onError: (rawError, _variables, context) => {
      if (context) restoreUsersCache(queryClient, context.users);
      const error = toUsersError(rawError);
      pushErrorToast(
        error,
        error.contactAdmin ? `${error.detail} Contact your Application Administrator.` : error.detail,
      );
    },
  });

  const error = useMemo(() => (mutation.error ? toUsersError(mutation.error) : null), [mutation.error]);

  return {
    mutate: mutation.mutate,
    mutateAsync: mutation.mutateAsync,
    isPending: mutation.isPending,
    isSuccess: mutation.isSuccess,
    isError: mutation.isError,
    error,
    errorCopy: error ? toErrorCopy(error) : null,
    isAwaitingMFA: isChallenging,
    reset: mutation.reset,
  };
}

interface AssignRolesContext {
  permissions: UserPermissions | undefined;
  users: UsersCacheSnapshot[];
}

interface AssignRolesOutcome {
  permissions: UserPermissions | null;
}

export interface AssignRolesVariables {
  userId: string;
  /** Complete desired role set — the hook derives the delta against `previousRoles`. */
  roles: Role[];
  /** Matrix state at the moment of the click, i.e. the last server-confirmed set. */
  previousRoles: Role[];
  displayName?: string;
  signal?: AbortSignal;
}

export interface UseAssignRolesResult {
  mutate(variables: AssignRolesVariables): void;
  mutateAsync(variables: AssignRolesVariables): Promise<AssignRolesOutcome>;
  isPending: boolean;
  isSuccess: boolean;
  isError: boolean;
  error: UsersError | null;
  errorCopy: ErrorCopy | null;
  isAwaitingMFA: boolean;
  reset(): void;
}

/**
 * Writes a role assignment as a delta of `POST`/`DELETE` role verbs.
 *
 * The matrix flips optimistically in `onMutate` (sub-100 ms feedback), the challenge
 * then runs inside `mutationFn`, and each privileged request obtains its own
 * single-use token — later operations in a batch take the auth seam's in-session
 * fast path, so the operator is prompted once, not once per role.
 *
 * On failure the cached matrix and row are restored atomically from one snapshot
 * before any toast renders, so a rejected combination can never be left half-applied
 * on screen. If earlier operations in the batch did land, the permission read is
 * re-fetched so what is displayed is the server's state, not ours.
 */
export function useAssignRoles(): UseAssignRolesResult {
  const queryClient = useQueryClient();
  const { requireStepUp, isChallenging } = useMfaStepUp();
  const appliedCountRef = useRef(0);

  const mutation = useMutation<AssignRolesOutcome, UsersError, AssignRolesVariables, AssignRolesContext>({
    retry: 0,
    onMutate: (variables) => {
      appliedCountRef.current = 0;
      const context: AssignRolesContext = {
        permissions: queryClient.getQueryData<UserPermissions>(usersQueryKeys.permissionsOf(variables.userId)),
        users: snapshotUsersCache(queryClient),
      };
      const desired = normalizeRoles(variables.roles);
      if (context.permissions) {
        queryClient.setQueryData<UserPermissions>(usersQueryKeys.permissionsOf(variables.userId), {
          ...context.permissions,
          roles: desired,
        });
      }
      patchUserRow(queryClient, variables.userId, { roles: desired });
      return context;
    },
    mutationFn: async ({ userId, roles, previousRoles, signal }) => {
      const desired = normalizeRoles(roles);
      const current = normalizeRoles(previousRoles);
      const added = desired.filter((role) => !current.includes(role));
      const removed = current.filter((role) => !desired.includes(role));
      if (added.length === 0 && removed.length === 0) {
        // Nothing changed: no challenge, no request.
        return { permissions: null };
      }

      let latest: UserPermissions | null = null;
      for (const role of removed) {
        const stepUpToken = await requestStepUp(requireStepUp, REASON_ASSIGN_ROLES);
        latest = (await removeRole(userId, role, stepUpToken, { signal })).data;
        appliedCountRef.current += 1;
      }
      for (const role of added) {
        const stepUpToken = await requestStepUp(requireStepUp, REASON_ASSIGN_ROLES);
        latest = (await assignRole(userId, role, stepUpToken, { signal })).data;
        appliedCountRef.current += 1;
      }
      return { permissions: latest };
    },
    onSuccess: ({ permissions }, variables) => {
      if (!permissions) return;
      // The verb echoes the server's complete post-mutation state, so writing it is
      // both more accurate and cheaper than an invalidate-and-refetch.
      queryClient.setQueryData<UserPermissions>(usersQueryKeys.permissionsOf(variables.userId), permissions);
      patchUserRow(queryClient, variables.userId, { roles: normalizeRoles(permissions.roles) });
      successToast('Roles updated', variables.displayName);
    },
    onError: (rawError, variables, context) => {
      if (context) {
        queryClient.setQueryData<UserPermissions>(
          usersQueryKeys.permissionsOf(variables.userId),
          context.permissions,
        );
        restoreUsersCache(queryClient, context.users);
      }
      const error = toUsersError(rawError);
      if (error.isDismissed) return;

      let description = error.detail;
      if (appliedCountRef.current > 0) {
        queryClient.invalidateQueries({ queryKey: usersQueryKeys.permissionsOf(variables.userId) });
        queryClient.invalidateQueries({ queryKey: usersQueryKeys.root });
        description = `${error.detail} ${PARTIAL_BATCH_NOTE}`;
      } else if (error.contactAdmin) {
        description = `${error.detail} Contact your Application Administrator.`;
      }
      pushErrorToast(error, description);
    },
  });

  const error = useMemo(() => (mutation.error ? toUsersError(mutation.error) : null), [mutation.error]);

  return {
    mutate: mutation.mutate,
    mutateAsync: mutation.mutateAsync,
    isPending: mutation.isPending,
    isSuccess: mutation.isSuccess,
    isError: mutation.isError,
    error,
    errorCopy: error ? toErrorCopy(error) : null,
    isAwaitingMFA: isChallenging,
    reset: mutation.reset,
  };
}

interface DataRestrictionsContext {
  permissions: UserPermissions | undefined;
}

export interface UpdateDataRestrictionsVariables {
  userId: string;
  restrictions: DataRestriction;
  displayName?: string;
  signal?: AbortSignal;
}

export interface UseUpdateDataRestrictionsResult {
  mutate(variables: UpdateDataRestrictionsVariables): void;
  mutateAsync(variables: UpdateDataRestrictionsVariables): Promise<DataRestriction | null>;
  isPending: boolean;
  isSuccess: boolean;
  isError: boolean;
  error: UsersError | null;
  errorCopy: ErrorCopy | null;
  isAwaitingMFA: boolean;
  reset(): void;
}

/**
 * Replaces a user's row-level data restrictions (jurisdiction/entity/account/
 * department scope). Values are forwarded verbatim — the server validates and is
 * authoritative — and the echoed restriction set replaces the optimistic one on
 * success. Only the affected permission read is touched, since a restriction cannot
 * change a user's position in the directory list.
 */
export function useUpdateDataRestrictions(): UseUpdateDataRestrictionsResult {
  const queryClient = useQueryClient();
  const { requireStepUp, isChallenging } = useMfaStepUp();

  const mutation = useMutation<
    DataRestriction | null,
    UsersError,
    UpdateDataRestrictionsVariables,
    DataRestrictionsContext
  >({
    retry: 0,
    onMutate: (variables) => {
      const key = usersQueryKeys.permissionsOf(variables.userId);
      const previous = queryClient.getQueryData<UserPermissions>(key);
      if (previous) {
        queryClient.setQueryData<UserPermissions>(key, { ...previous, data_restrictions: variables.restrictions });
      }
      return { permissions: previous };
    },
    mutationFn: async ({ userId, restrictions, signal }) => {
      const stepUpToken = await requestStepUp(requireStepUp, REASON_DATA_RESTRICTIONS);
      const result = await putDataRestrictions(userId, restrictions, stepUpToken, { signal });
      return result.data;
    },
    onSuccess: (restrictions, variables) => {
      const key = usersQueryKeys.permissionsOf(variables.userId);
      const current = queryClient.getQueryData<UserPermissions>(key);
      if (current && restrictions) {
        queryClient.setQueryData<UserPermissions>(key, { ...current, data_restrictions: restrictions });
      }
      successToast('Data restrictions updated', variables.displayName);
    },
    onError: (rawError, variables, context) => {
      if (context) {
        queryClient.setQueryData<UserPermissions>(
          usersQueryKeys.permissionsOf(variables.userId),
          context.permissions,
        );
      }
      const error = toUsersError(rawError);
      pushErrorToast(
        error,
        error.contactAdmin ? `${error.detail} Contact your Application Administrator.` : error.detail,
      );
    },
  });

  const error = useMemo(() => (mutation.error ? toUsersError(mutation.error) : null), [mutation.error]);

  return {
    mutate: mutation.mutate,
    mutateAsync: mutation.mutateAsync,
    isPending: mutation.isPending,
    isSuccess: mutation.isSuccess,
    isError: mutation.isError,
    error,
    errorCopy: error ? toErrorCopy(error) : null,
    isAwaitingMFA: isChallenging,
    reset: mutation.reset,
  };
}
