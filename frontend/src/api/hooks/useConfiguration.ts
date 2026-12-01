/**
 * Admin configuration, fiscal-calendar and data-source hooks (config-as-data, §9).
 *
 * Division of responsibility — no layer here duplicates another:
 * - `api/configuration.ts` owns endpoint shapes and cheap pre-dispatch guards.
 * - `api/client.ts` owns Bearer auth, `X-CSRF-Token` injection on every mutating
 *   method, `Idempotency-Key` (minted once per logical call, reused by internal
 *   retries), 429/5xx backoff and RFC 7807 decoding.
 * - This module owns cache freshness, the invalidation cascade after a write, the
 *   MFA step-up gate, the Zustand read-through mirror (`adminConfigSlice`) and
 *   every user-facing error surface.
 *
 * Deviations from the original brief, recorded deliberately:
 * - No `Idempotency-Key` is generated here: `apiClient.request` already mints one
 *   per logical mutating call and replays it across internal retries, so a
 *   hook-level key would double-mint and break the "one submission, one key" rule.
 * - Invalidation is targeted per document (config write -> config + version
 *   history + fiscal calendars; data-source write -> data-source list only) rather
 *   than a blanket cascade, so a save never burns rate-limit budget on reads it
 *   cannot have changed.
 * - Query keys are not jurisdiction-namespaced: this is a single-organization
 *   deployment (§9) and `useAdminConfigStore.getState().clear()` runs on every
 *   logout/role-change, which is the isolation boundary.
 *
 * @security Server strings (jurisdiction labels, calendar names, data-source
 * names, credential references, health text) are untrusted. They are carried as
 * plain strings only — never composed into markup, class names, `href`/`src`/
 * `style` values or HTML — and reach the DOM solely as JSX text children in the
 * consuming components. Error copy is always selected from this file's static
 * strings via `errorCopy.describeError`, never echoed from the wire (CWE-79,
 * CWE-200). Data-source payloads carry credential *references* only; the
 * step-up assertion is a local binding inside `mutationFn` and is never stored,
 * logged or returned (CWE-522). Authorization is enforced server-side; the
 * client-side signals used here are UI affordances, never decisions.
 */

import { useCallback, useMemo } from 'react';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import {
  getAppConfiguration,
  getConfigurationVersions,
  listDataSources,
  listFiscalCalendars,
  updateAppConfiguration,
  updateDataSource,
} from '@/api/configuration';
import {
  selectPrecision,
  selectRoleMatrix,
  selectFiscalCalendars,
  useAdminConfigStore,
  useSessionStore,
} from '@/app/store';
import { useMfaStepUp } from '@/auth/useMfaStepUp';
import { toastBus } from '@/components/ui/Toast';
import type { ConfigurationPatch, ConfigurationVersion, DataSourceUpdateRequest } from '@/api/configuration';
import type {
  AppConfiguration,
  DataSourceConfig,
  FiscalCalendar,
  PermissionMatrixEntry,
  PrecisionConfig,
} from '@/types/config';
import { describeError } from '@/utils/errorCopy';

/** Namespaced cache keys; `versions` is per-page so a deeper page never evicts the first. */
export const configurationKeys = {
  appConfig: ['configuration', 'app'] as const,
  versionsRoot: ['configuration', 'versions'] as const,
  versions: (limit: number) => ['configuration', 'versions', limit] as const,
  fiscalCalendars: ['configuration', 'fiscal-calendars'] as const,
  dataSources: ['configuration', 'data-sources'] as const,
};

// Mirrors `DEFAULT_STALENESS_MINUTES` in adminConfigSlice (that const is not on the
// `@/app/store` barrel, so the numeric policy is restated rather than deep-imported).
const CONFIG_STALE_MINUTES = 5;
// Calendar boundaries move at most once per fiscal-period edit; the picker reads hot.
const CALENDARS_STALE_MINUTES = 30;
// Connection health must not be presented as current for longer than a minute.
const DATA_SOURCES_STALE_MINUTES = 1;
// Beyond this age a data source's last snapshot is rendered with a stale badge.
const DATA_SOURCE_SNAPSHOT_STALE_MINUTES = 5;
const VERSIONS_PAGE_SIZE = 20;
const LIST_PAGE_SIZE = 200;

const STEP_UP_REASON = 'Change data-source connection settings';

/** Opaque correlation tokens only; anything else is dropped, never displayed. */
const CORRELATION_ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/;

// Field-name deny-list for the pre-dispatch guard. `credential_reference` is
// reference data and is deliberately not matched.
const SECRET_FIELD_PATTERN = /secret|password|passwd|token|private_key|api_key|credential_value|credential_secret/i;

/** Semantic failure classes. Raw HTTP statuses and wire payloads never reach consumers. */
export type ConfigErrorCode =
  | 'PERMISSION_DENIED'
  | 'VERSION_CONFLICT'
  | 'MFA_REQUIRED'
  | 'MFA_CANCELLED'
  | 'MFA_IN_PROGRESS'
  | 'UNAUTHORIZED'
  | 'RATE_LIMITED'
  | 'VALIDATION'
  | 'SOURCE_UNAVAILABLE'
  | 'NETWORK'
  | 'NOT_FOUND'
  | 'CANCELLED'
  | 'UNKNOWN';

/**
 * Typed, accessible failure surface for every hook in this file. `title` and
 * `message` are static, HTML-safe strings (never server text), so a consumer can
 * render them inside a `role="alert"` / polite live region and announce a
 * solution rather than a status code. `message` is set through `super`, matching
 * the other error classes in this codebase.
 */
export class ConfigError extends Error {
  readonly code: ConfigErrorCode;
  readonly title: string;
  readonly nextSteps: string[];
  readonly retryable: boolean;
  /** Renders the "Contact Administrator" affordance (never color-only). */
  readonly contactAdmin: boolean;
  readonly requiresMfa: boolean;
  readonly correlationId: string | null;

  constructor(fields: {
    code: ConfigErrorCode;
    title: string;
    /** One-line, solution-oriented body; becomes `Error.message`. */
    message: string;
    nextSteps?: string[];
    retryable?: boolean;
    contactAdmin?: boolean;
    requiresMfa?: boolean;
    correlationId?: string | null;
  }) {
    super(fields.message);
    this.name = 'ConfigError';
    this.code = fields.code;
    this.title = fields.title;
    this.nextSteps = fields.nextSteps ?? [];
    this.retryable = fields.retryable ?? false;
    this.contactAdmin = fields.contactAdmin ?? false;
    this.requiresMfa = fields.requiresMfa ?? false;
    this.correlationId = fields.correlationId ?? null;
  }
}

interface ConfigErrorInit {
  /** Set for privileged endpoints so a late 401/403 also reads as "verify again". */
  stepUpRequired?: boolean;
}

function readScalars(err: unknown): { status?: number; code?: string; correlationId: string | null } {
  if (typeof err !== 'object' || err === null) return { correlationId: null };
  const src = err as {
    status?: unknown;
    errorCode?: unknown;
    error_code?: unknown;
    correlationId?: unknown;
    correlation_id?: unknown;
  };

  const status = typeof src.status === 'number' && Number.isFinite(src.status) ? src.status : undefined;
  const rawCode =
    typeof src.errorCode === 'string' ? src.errorCode : typeof src.error_code === 'string' ? src.error_code : undefined;
  const rawId =
    typeof src.correlationId === 'string'
      ? src.correlationId
      : typeof src.correlation_id === 'string'
        ? src.correlation_id
        : undefined;

  return {
    status,
    code: rawCode,
    correlationId: rawId !== undefined && CORRELATION_ID_PATTERN.test(rawId) ? rawId : null,
  };
}

function isCancellation(err: unknown): boolean {
  return err instanceof Error && (err.name === 'AbortError' || err.name === 'TimeoutError');
}

/**
 * Maps a thrown wire error to a `ConfigError`.
 *
 * Reads only `status`, `error_code` and `correlation_id` — never `title`,
 * `detail` or `message` — so server text cannot enter an announcement (the same
 * boundary `errorCopy` enforces). Base copy comes from `describeError`; the
 * configuration-specific classes are overridden here because their remediation
 * differs from the report-generation default.
 */
function toConfigError(err: unknown, opts: ConfigErrorInit = {}): ConfigError {
  if (isCancellation(err)) {
    return new ConfigError({
      code: 'CANCELLED',
      title: 'Request cancelled',
      message: 'The request was cancelled. No changes were saved.',
      nextSteps: ['Re-open the panel and try again when you are ready.'],
      correlationId: null,
    });
  }

  const base = describeError(err);
  const { status, code, correlationId } = readScalars(err);

  if (status === 403 || code === 'INSUFFICIENT_PERMISSION') {
    return new ConfigError({
      code: 'PERMISSION_DENIED',
      title: "You don't have permission to manage configuration",
      message: opts.stepUpRequired
        ? 'Your account cannot change data-source connection settings. Ask your Application Administrator to review the access you need.'
        : 'Your role does not include configuration management. Ask your Application Administrator to review the access you need.',
      nextSteps: ['Contact your Application Administrator to request this access.'],
      retryable: false,
      contactAdmin: true,
      requiresMfa: opts.stepUpRequired === true,
      correlationId,
    });
  }

  if (status === 409 || code === 'CONCURRENT_GENERATION_CONFLICT' || code === 'IDEMPOTENCY_CONFLICT') {
    return new ConfigError({
      code: 'VERSION_CONFLICT',
      title: 'Version conflict',
      message: 'Another administrator saved a newer version first. Reload the configuration, then re-apply your change.',
      nextSteps: ['Reload the configuration panel to load the latest version.', 'Re-apply your change and save again.'],
      retryable: false,
      correlationId,
    });
  }

  if (status === 401 || code === 'UNAUTHORIZED') {
    return new ConfigError({
      code: opts.stepUpRequired === true ? 'MFA_REQUIRED' : 'UNAUTHORIZED',
      title: opts.stepUpRequired === true ? 'Security verification required' : base.title,
      message:
        opts.stepUpRequired === true
          ? 'Multi-factor verification is required to change data-source settings. Complete verification and try again.'
          : 'Your session expired. Sign in again — your place in the admin console is preserved.',
      nextSteps: base.nextSteps,
      retryable: false,
      requiresMfa: opts.stepUpRequired === true,
      correlationId,
    });
  }

  if (status === 429 || code === 'RATE_LIMITED') {
    return new ConfigError({
      code: 'RATE_LIMITED',
      title: 'System processing peak load',
      message: 'The configuration service is busy. Wait a moment, then save again — do not submit repeatedly.',
      nextSteps: ['Wait for the wait-time shown, then try this save once more.'],
      retryable: true,
      correlationId,
    });
  }

  if (status === 422 || code === 'VALIDATION_FAILED') {
    return new ConfigError({
      code: 'VALIDATION',
      title: 'Some settings need attention',
      message: 'The configuration service rejected one or more values. Correct the highlighted fields and save again.',
      nextSteps: ['Review the fields marked in the form.', 'Check that numbers are whole values within the allowed range.'],
      retryable: false,
      correlationId,
    });
  }

  if (status === 404 || code === 'NOT_FOUND') {
    return new ConfigError({
      code: 'NOT_FOUND',
      title: "We couldn't find that item",
      message: 'This record may have been removed, or the link may be out of date.',
      nextSteps: ['Return to the admin console and open the item from its list.'],
      retryable: false,
      correlationId,
    });
  }

  if (status !== undefined && status >= 500) {
    return new ConfigError({
      code: 'SOURCE_UNAVAILABLE',
      title: 'Configuration service unavailable',
      message: 'The service could not complete the request. Nothing you entered was lost.',
      nextSteps: ['Try again in a few minutes.', 'If this persists, contact IT Support with the reference code.'],
      retryable: true,
      correlationId,
    });
  }

  if (status === undefined || status === 0) {
    return new ConfigError({
      code: 'NETWORK',
      title: 'Network connection lost',
      message: 'Change not saved. Your connection may have dropped. Try again.',
      nextSteps: ['Check your connection and save again.'],
      retryable: true,
      correlationId,
    });
  }

  return new ConfigError({
    code: 'UNKNOWN',
    title: base.title,
    message: 'The request could not be completed. No changes were saved.',
    nextSteps: base.nextSteps,
    retryable: base.retryable,
    correlationId,
  });
}

/**
 * Classifies a rejected step-up challenge.
 *
 * `StepUpCancelledError` / `StepUpInProgressError` live in auth modules outside
 * this file's import surface, so they are matched structurally on `name` and
 * mapped to this module's own static copy — their messages are never forwarded.
 */
function stepUpToConfigError(err: unknown): ConfigError {
  const name = err instanceof Error ? err.name : '';
  const text = err instanceof Error ? err.message : '';

  if (name === 'StepUpInProgress') {
    return new ConfigError({
      code: 'MFA_IN_PROGRESS',
      title: 'Security verification already running',
      message: 'A security verification is already running. Complete or cancel it first.',
      nextSteps: ['Finish the verification in progress, or cancel it and try again.'],
      retryable: false,
      requiresMfa: true,
    });
  }

  if (name.includes('Cancel') || /cancel/i.test(text)) {
    return new ConfigError({
      code: 'MFA_CANCELLED',
      title: 'Verification cancelled',
      message: 'Verification cancelled. No changes were saved.',
      nextSteps: ['Save again when you are ready to complete verification.'],
      retryable: false,
      requiresMfa: true,
    });
  }

  return new ConfigError({
    code: 'MFA_REQUIRED',
    title: 'Security verification could not be completed',
    message: 'Security verification could not be completed. Complete it and try again, or contact IT Support.',
    nextSteps: ['Try the save again and complete the verification prompt.', 'If this persists, contact IT Support.'],
    retryable: false,
    requiresMfa: true,
  });
}

function asConfigError(err: unknown): ConfigError {
  return err instanceof ConfigError ? err : toConfigError(err);
}

function isPastTimestamp(timestamp: number | string | null, thresholdMinutes: number): boolean {
  const resolved = typeof timestamp === 'string' ? Date.parse(timestamp) : timestamp;
  if (resolved === null || !Number.isFinite(resolved)) return true;
  return Date.now() - resolved > thresholdMinutes * 60_000;
}

/**
 * Freshness for the `/configuration` document, backed by the mirror's `fetchedAt`.
 *
 * Subscribes to the primitive timestamp rather than `selectIsConfigStale(...)`:
 * that selector builds a new object per call, which defeats `useSyncExternalStore`'s
 * snapshot-identity contract and spins the tree.
 */
function useConfigFreshness(thresholdMinutes: number): { fetchedAt: string | null; isStale: boolean } {
  const fetchedAt = useAdminConfigStore((state) => state.fetchedAt);
  return useMemo(
    () => ({ fetchedAt, isStale: isPastTimestamp(fetchedAt, thresholdMinutes) }),
    [fetchedAt, thresholdMinutes],
  );
}

/**
 * Shared loader for the `/configuration` document. One function identity is used
 * by every observer of `configurationKeys.appConfig`, so TanStack Query never
 * sees conflicting `queryFn`s for a single key.
 */
async function fetchAppConfiguration(): Promise<AppConfiguration> {
  const { data } = await getAppConfiguration();
  const store = useAdminConfigStore.getState();
  store.setConfig({
    precision: data.precision,
    retentionYears: data.retention_years,
    jurisdiction: data.jurisdiction,
    configVersion: data.version_no,
  });
  // Same fetch paints the matrix, so the admin grid and the document never disagree.
  store.setMatrix(data.role_permission_matrix);
  return data;
}

interface ReadQueryInput {
  isLoading: boolean;
  isPending: boolean;
  isSuccess: boolean;
  isError: boolean;
  isFetching: boolean;
  error: unknown;
  refetch: () => Promise<unknown>;
}

/** Query state shared by the read hooks (Doherty: a warm cache never collapses to a skeleton). */
interface ReadQueryState {
  isLoading: boolean;
  isPending: boolean;
  isSuccess: boolean;
  isError: boolean;
  isFetching: boolean;
  /** Age-aware "refreshing" hint — pairs with an icon + text badge, never color alone. */
  isStale: boolean;
  error: ConfigError | null;
  refetch: () => Promise<unknown>;
}

function readState(query: ReadQueryInput, isStale: boolean): ReadQueryState {
  return {
    isLoading: query.isLoading,
    isPending: query.isPending,
    isSuccess: query.isSuccess,
    isError: query.isError,
    isFetching: query.isFetching,
    isStale,
    error: query.error instanceof ConfigError ? query.error : query.isError ? toConfigError(query.error) : null,
    refetch: query.refetch,
  };
}

export interface PrecisionConfigResult extends ReadQueryState {
  /** Always renderable: the fetched value, else the mirrored value, else the spec default. */
  precision: PrecisionConfig;
  /** Provenance badge — 'default' means the spec fallback is in use, not an org rule. */
  source: 'config' | 'default';
  configVersion: number | null;
}

/**
 * Read-through precision defaults for the report wizard and numeric cells.
 *
 * Cache-first with a generous `staleTime` and `placeholderData`, so a re-mount
 * resolves from cache instead of flashing an empty input. `precision` is never
 * `undefined`: the wizard's step inputs stay renderable (spec default 2dp/4dp)
 * while the first fetch is in flight.
 */
export function usePrecisionConfig(): PrecisionConfigResult {
  const query = useQuery<AppConfiguration, ConfigError>({
    queryKey: configurationKeys.appConfig,
    queryFn: async () => {
      try {
        return await fetchAppConfiguration();
      } catch (err) {
        throw asConfigError(err);
      }
    },
    staleTime: CONFIG_STALE_MINUTES * 60_000,
    placeholderData: keepPreviousData,
    // Backoff is single-layered inside apiClient; a second retry loop here would
    // duplicate 429 replays and inflate audit-log entries.
    retry: false,
  });

  const mirroredPrecision = useAdminConfigStore(selectPrecision);
  const configVersion = useAdminConfigStore((state) => state.configVersion);
  const freshness = useConfigFreshness(CONFIG_STALE_MINUTES);

  return {
    precision: query.data?.precision ?? mirroredPrecision,
    source: query.data ? 'config' : 'default',
    configVersion,
    ...readState(query, freshness.isStale),
  };
}

export interface UseConfigBundleOptions {
  /** Page size for the supersession history; the server caps it at 200. */
  limit?: number;
}

export interface ConfigBundleResult extends ReadQueryState {
  /** Live document, kept grouped by section (precision / retention / jurisdiction / matrix). */
  current: AppConfiguration | null;
  history: ConfigurationVersion[];
  nextCursor: string | null;
  hasMore: boolean;
  roleMatrix: PermissionMatrixEntry[];
  configVersion: number | null;
  isHistoryLoading: boolean;
}

/**
 * Admin read of the current configuration document plus its supersession history.
 *
 * `current` is returned as the grouped document rather than a flattened field bag
 * so the console can render collapsible sections (Hick's Law) and never invent a
 * partial client-side merge of a versioned document.
 */
export function useConfigBundle(options: UseConfigBundleOptions = {}): ConfigBundleResult {
  const limit = Math.min(Math.max(Math.floor(options.limit ?? VERSIONS_PAGE_SIZE), 1), LIST_PAGE_SIZE);

  const configQuery = useQuery<AppConfiguration, ConfigError>({
    queryKey: configurationKeys.appConfig,
    queryFn: async () => {
      try {
        return await fetchAppConfiguration();
      } catch (err) {
        throw asConfigError(err);
      }
    },
    staleTime: CONFIG_STALE_MINUTES * 60_000,
    placeholderData: keepPreviousData,
    retry: false,
  });

  const historyQuery = useQuery({
    queryKey: configurationKeys.versions(limit),
    queryFn: async () => {
      try {
        const { data } = await getConfigurationVersions({ limit });
        return data;
      } catch (err) {
        throw asConfigError(err);
      }
    },
    staleTime: CONFIG_STALE_MINUTES * 60_000,
    placeholderData: keepPreviousData,
    retry: false,
  });

  const roleMatrix = useAdminConfigStore(selectRoleMatrix);
  const configVersion = useAdminConfigStore((state) => state.configVersion);
  const freshness = useConfigFreshness(CONFIG_STALE_MINUTES);

  const refetch = useCallback(async () => {
    await Promise.all([configQuery.refetch(), historyQuery.refetch()]);
  }, [configQuery.refetch, historyQuery.refetch]);

  return {
    current: configQuery.data ?? null,
    history: historyQuery.data?.items ?? [],
    nextCursor: historyQuery.data?.next_cursor ?? null,
    hasMore: historyQuery.data?.has_more ?? false,
    roleMatrix,
    configVersion,
    isHistoryLoading: historyQuery.isPending,
    ...readState(configQuery, freshness.isStale),
    refetch,
  };
}

/**
 * Write variables for `useUpdateConfig`. `expectedVersion` is required (not
 * optional as on `ConfigurationPatch`) so optimistic concurrency can never be
 * skipped by omission — it travels as `If-Match` and surfaces 409 conflicts.
 */
export type UpdateConfigVariables = ConfigurationPatch & { expectedVersion: number; signal?: AbortSignal };

export interface ConfigUpdateConfirmation {
  title: string;
  body: string;
  confirmLabel: string;
  cancelLabel: string;
  expectedVersionLabel: string;
}

/**
 * Static copy for the version-bump confirmation dialog. Exported so the dialog
 * and the hook cannot drift, and so the text stays free of server content.
 */
export function buildConfigUpdateConfirmation(currentVersion: number): ConfigUpdateConfirmation {
  const from = Number.isFinite(currentVersion) ? currentVersion : 0;
  return {
    title: 'Save a new configuration version?',
    body: `This saves version ${from + 1} (replacing version ${from}). The change is recorded in the audit trail and applies to all users on their next load.`,
    confirmLabel: 'Save new version',
    cancelLabel: 'Cancel',
    expectedVersionLabel: `Version ${from} → ${from + 1}`,
  };
}

export interface UpdateConfigResult {
  mutate: (variables: UpdateConfigVariables) => void;
  mutateAsync: (variables: UpdateConfigVariables) => Promise<ConfigurationVersion>;
  isPending: boolean;
  isSuccess: boolean;
  isError: boolean;
  error: ConfigError | null;
  newVersion: number | null;
  /** Constant: the write must never auto-submit; the consumer presents the dialog first. */
  requiresConfirmation: true;
  confirmation: (currentVersion: number) => ConfigUpdateConfirmation;
  reset: () => void;
}

/**
 * Creates a new configuration version.
 *
 * Never auto-submits — `mutate` is only ever reached through the consumer's
 * `role="dialog"` confirmation. On success this hook owns the whole invalidation
 * cascade (Tesler's Law): it adopts the returned version into the mirror, marks
 * the mirror refreshing, and drops the config, version-history and fiscal-calendar
 * caches, so no consumer has to remember to call `invalidateQueries`. Calendars
 * are dropped with the document because jurisdiction rules move period boundaries.
 * 409/403/429 are never auto-retried, so a stuck admin cannot flood the audit log.
 */
export function useUpdateConfig(): UpdateConfigResult {
  const queryClient = useQueryClient();

  const mutation = useMutation<ConfigurationVersion, ConfigError, UpdateConfigVariables>({
    mutationFn: async ({ expectedVersion, signal, ...patch }) => {
      try {
        const { data } = await updateAppConfiguration({ ...patch, expectedVersion }, { signal });
        return data;
      } catch (err) {
        throw asConfigError(err);
      }
    },
    onSuccess: (version) => {
      const store = useAdminConfigStore.getState();
      store.setConfig({
        // A supersession record may omit fields it did not change; carrying the
        // current values forward keeps the document whole instead of letting
        // `setConfig` fall back to defaults for sections this edit never touched.
        precision: version.precision ?? store.precision,
        retentionYears: version.retention_years ?? store.retentionYears,
        jurisdiction: version.jurisdiction ?? store.jurisdiction,
        configVersion: version.version_no,
      });
      // The saved document is current, but the version history and calendars are
      // not: mark the mirror refreshing so surfaces show "v{n} — refreshing…" and
      // never present a pre-mutation period boundary.
      store.invalidate();

      void queryClient.invalidateQueries({ queryKey: configurationKeys.appConfig });
      void queryClient.invalidateQueries({ queryKey: configurationKeys.versionsRoot });
      void queryClient.invalidateQueries({ queryKey: configurationKeys.fiscalCalendars });

      toastBus.push({
        tone: 'success',
        title: `Configuration saved as version ${version.version_no}`,
        description: 'All users will see the updated settings on next load.',
      });
    },
    onError: (error) => {
      const mapped = asConfigError(error);
      toastBus.push({ tone: 'error', title: mapped.title, description: mapped.message });
    },
  });

  return {
    mutate: mutation.mutate,
    mutateAsync: mutation.mutateAsync,
    isPending: mutation.isPending,
    isSuccess: mutation.isSuccess,
    isError: mutation.isError,
    error: mutation.error ?? null,
    newVersion: mutation.data?.version_no ?? null,
    requiresConfirmation: true,
    confirmation: buildConfigUpdateConfirmation,
    reset: mutation.reset,
  };
}

/** One fiscal period in the shape the FiscalPeriodPicker renders — no downstream date formatting. */
export interface FiscalPeriodOption {
  label: string;
  fiscalYear: number;
  quarter: 1 | 2 | 3 | 4 | null;
  /** e.g. "FY2024 Q3 (Jul 1, 2024 – Sep 30, 2024)", anchored to the calendar's cutoff zone. */
  displayLabel: string;
  /** Locale-aware boundary labels; screen readers never pronounce raw ISO dates. */
  startLabel: string;
  endLabel: string;
  startUtc: string;
  endUtc: string;
  cutoffUtc: string;
}

export interface FiscalCalendarOption {
  id: string;
  label: string;
  jurisdiction: string;
  fiscalYearStartMonth: number;
  cutoffTimezone: string;
  /** e.g. "United States — fiscal year starts in October". */
  displayLabel: string;
  /** Advisory display default for the signed-in jurisdiction; never an access decision. */
  isActive: boolean;
  hasPeriods: boolean;
  periods: FiscalPeriodOption[];
}

function formatBoundaryDate(iso: string, timeZone: string): string {
  const fallback = typeof iso === 'string' ? iso.slice(0, 10) : '—';
  if (typeof iso !== 'string' || iso.length === 0) return fallback;
  try {
    // Untrusted `cutoff_timezone` can make Intl throw; degrade to the UTC date part.
    return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', year: 'numeric', timeZone }).format(
      new Date(iso),
    );
  } catch {
    return fallback;
  }
}

function formatMonthName(month: number): string {
  if (!Number.isInteger(month) || month < 1 || month > 12) return '';
  try {
    return new Intl.DateTimeFormat(undefined, { month: 'long', timeZone: 'UTC' }).format(
      new Date(Date.UTC(2000, month - 1, 1)),
    );
  } catch {
    return '';
  }
}

function toPeriodOption(period: FiscalCalendar['periods'][number], cutoffTimezone: string): FiscalPeriodOption {
  const startLabel = formatBoundaryDate(period.start_utc, cutoffTimezone);
  const endLabel = formatBoundaryDate(period.end_utc, cutoffTimezone);
  const quarter = period.quarter ?? null;
  return {
    label: period.label,
    fiscalYear: period.fiscal_year,
    quarter,
    displayLabel: `FY${period.fiscal_year}${quarter ? ` Q${quarter}` : ''} (${startLabel} – ${endLabel})`,
    startLabel,
    endLabel,
    startUtc: period.start_utc,
    endUtc: period.end_utc,
    cutoffUtc: period.cutoff_utc,
  };
}

function buildCalendarOptions(calendars: FiscalCalendar[], activeJurisdiction: string | null): FiscalCalendarOption[] {
  return calendars
    .map((calendar) => {
      const monthName = formatMonthName(calendar.fiscal_year_start_month);
      const periods = [...calendar.periods]
        .sort((a, b) => a.fiscal_year - b.fiscal_year || String(a.start_utc).localeCompare(String(b.start_utc)))
        .map((period) => toPeriodOption(period, calendar.cutoff_timezone));
      return {
        id: calendar.id,
        label: calendar.label,
        jurisdiction: calendar.jurisdiction,
        fiscalYearStartMonth: calendar.fiscal_year_start_month,
        cutoffTimezone: calendar.cutoff_timezone,
        displayLabel: monthName ? `${calendar.label} — fiscal year starts in ${monthName}` : calendar.label,
        isActive: activeJurisdiction !== null && calendar.jurisdiction === activeJurisdiction,
        hasPeriods: periods.length > 0,
        periods,
      };
    })
    .sort((a, b) => a.jurisdiction.localeCompare(b.jurisdiction) || a.label.localeCompare(b.label));
}

export interface FiscalCalendarsResult extends ReadQueryState {
  calendars: FiscalCalendarOption[];
  /** Grouped by jurisdiction, so the picker can render section headers (Miller's Law). */
  jurisdictions: string[];
  isEmpty: boolean;
}

/**
 * Cached fiscal calendars for the period picker.
 *
 * Display labels are derived here rather than in the picker: reconstructing
 * "FY2024 Q3 (Jul 1 – Sep 30, 2024)" per consumer guarantees terminology drift and
 * puts raw-ISO formatting into five components instead of one. Period definitions
 * stay in UTC; only their *display* is zone-anchored, per the timezone invariant.
 */
export function useFiscalCalendars(): FiscalCalendarsResult {
  const query = useQuery<FiscalCalendar[], ConfigError>({
    queryKey: configurationKeys.fiscalCalendars,
    queryFn: async () => {
      try {
        const { data } = await listFiscalCalendars({ limit: LIST_PAGE_SIZE });
        useAdminConfigStore.getState().setFiscalCalendars(data.items);
        return data.items;
      } catch (err) {
        throw asConfigError(err);
      }
    },
    staleTime: CALENDARS_STALE_MINUTES * 60_000,
    placeholderData: keepPreviousData,
    retry: false,
  });

  const cachedCalendars = useAdminConfigStore(selectFiscalCalendars);
  const jurisdiction = useSessionStore((state) => state.principal?.jurisdiction ?? null);

  const source = query.data ?? cachedCalendars;
  const calendars = useMemo(() => buildCalendarOptions(source, jurisdiction), [source, jurisdiction]);
  const jurisdictions = useMemo(
    () => calendars.map((option) => option.jurisdiction).filter((value, index, all) => all.indexOf(value) === index),
    [calendars],
  );

  return {
    calendars,
    jurisdictions,
    isEmpty: query.isPending === false && !query.isError && calendars.length === 0,
    // Own query timestamp: the config mirror's `fetchedAt` is stamped only by
    // config reads, so it would report these as permanently stale.
    ...readState(query, query.data === undefined || isPastTimestamp(query.dataUpdatedAt, CALENDARS_STALE_MINUTES)),
  };
}

export type DataSourceHealth = 'ok' | 'degraded' | 'down' | 'unknown';
export type DataSourceFreshnessStatus = 'fresh' | 'stale' | 'unknown';

/** Closed label map. Never derive a label or class name from the wire string. */
const HEALTH_LABELS: Record<DataSourceHealth, string> = {
  ok: 'Healthy',
  degraded: 'Degraded',
  down: 'Offline',
  unknown: 'Unknown',
};

export interface DataSourceView {
  id: string;
  name: string;
  kind: DataSourceConfig['kind'];
  baseUrl: string;
  schemaContractId: string;
  timeoutMs: number;
  /** Opaque secret-manager reference for display only — never an input value, href, src or style. */
  credentialReference: string;
  health: DataSourceHealth;
  healthLabel: string;
  freshnessStatus: DataSourceFreshnessStatus;
  lastSyncedAt: string | null;
  lastSyncedLabel: string;
  /** Drives the freshness badge: a stale snapshot is never presented as current (icon + text, never color alone). */
  isStale: boolean;
}

function normalizeHealth(value: DataSourceConfig['health']): DataSourceHealth {
  return value === 'ok' || value === 'degraded' || value === 'down' || value === 'unknown' ? value : 'unknown';
}

function formatSnapshotLabel(iso: string | null): string {
  if (iso === null) return '—';
  const timestamp = Date.parse(iso);
  if (!Number.isFinite(timestamp)) return '—';

  const seconds = Math.max(0, Math.round((Date.now() - timestamp) / 1000));
  try {
    const relative = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
    if (seconds < 60) return relative.format(-seconds, 'second');
    if (seconds < 3600) return relative.format(-Math.round(seconds / 60), 'minute');
    if (seconds < 86_400) return relative.format(-Math.round(seconds / 3600), 'hour');
    return relative.format(-Math.round(seconds / 86_400), 'day');
  } catch {
    return iso.slice(0, 10);
  }
}

function toDataSourceView(source: DataSourceConfig): DataSourceView {
  const lastSyncedAt = typeof source.freshness?.last_snapshot_utc === 'string' ? source.freshness.last_snapshot_utc : null;
  const freshnessStatus: DataSourceFreshnessStatus = source.freshness?.status ?? 'unknown';
  const snapshotTooOld = isPastTimestamp(lastSyncedAt, DATA_SOURCE_SNAPSHOT_STALE_MINUTES);

  return {
    id: source.id,
    name: source.name,
    kind: source.kind,
    baseUrl: source.base_url,
    schemaContractId: source.schema_contract_id,
    timeoutMs: source.timeout_ms,
    credentialReference: source.credential_reference,
    health: normalizeHealth(source.health),
    healthLabel: HEALTH_LABELS[normalizeHealth(source.health)],
    freshnessStatus,
    lastSyncedAt,
    lastSyncedLabel: formatSnapshotLabel(lastSyncedAt),
    isStale: freshnessStatus === 'stale' || freshnessStatus === 'unknown' || snapshotTooOld,
  };
}

export interface DataSourcesResult extends ReadQueryState {
  dataSources: DataSourceView[];
  isEmpty: boolean;
}

/**
 * Data-source connections with the freshness and health fields the health
 * dashboard needs, so a stale snapshot is never rendered as current.
 *
 * Credential *references* only cross this seam (`api/configuration.ts` refuses
 * responses that carry secret material). They are display text: never hydrate them
 * into a form input, or a later save could round-trip them to the API.
 */
export function useDataSources(): DataSourcesResult {
  const query = useQuery<DataSourceConfig[], ConfigError>({
    queryKey: configurationKeys.dataSources,
    queryFn: async () => {
      try {
        const { data } = await listDataSources({ limit: LIST_PAGE_SIZE });
        return data.items;
      } catch (err) {
        throw asConfigError(err);
      }
    },
    staleTime: DATA_SOURCES_STALE_MINUTES * 60_000,
    placeholderData: keepPreviousData,
    retry: false,
  });

  const dataSources = useMemo(() => (query.data ?? []).map(toDataSourceView), [query.data]);

  return {
    dataSources,
    isEmpty: query.isPending === false && !query.isError && dataSources.length === 0,
    ...readState(query, query.data === undefined || isPastTimestamp(query.dataUpdatedAt, DATA_SOURCES_STALE_MINUTES)),
  };
}

export interface UpdateDataSourceVariables {
  id: string;
  patch: DataSourceUpdateRequest;
  signal?: AbortSignal;
}

export interface UpdateDataSourceResult {
  mutate: (variables: UpdateDataSourceVariables) => void;
  mutateAsync: (variables: UpdateDataSourceVariables) => Promise<DataSourceConfig>;
  isPending: boolean;
  isSuccess: boolean;
  isError: boolean;
  error: ConfigError | null;
  /** Known before submit, so the trigger can carry its MFA notice instead of surprising the admin. */
  requiresMfa: boolean;
  /** Step-up in flight (redirect pending) — render as a distinct `role="status" aria-busy` state. */
  isAwaitingMFA: boolean;
  reset: () => void;
}

function assertCredentialReferenceOnly(patch: DataSourceUpdateRequest): void {
  const offending = Object.keys(patch).find((key) => SECRET_FIELD_PATTERN.test(key));
  if (offending === undefined) return;
  // Thrown before dispatch: nothing is sent, cached, logged or placed in a toast.
  throw new ConfigError({
    code: 'VALIDATION',
    title: 'Secret material cannot be saved here',
    message: 'Provide an opaque credential reference — never the secret itself.',
    nextSteps: ['Replace the value with its secret-manager reference, e.g. vault:prod/fin/generic/erp-conn-01.'],
    retryable: false,
  });
}

/**
 * Updates data-source connection metadata behind an MFA step-up.
 *
 * Ordering is load-bearing: the local credential guard runs first, then
 * `requireStepUp` is awaited *inside* `mutationFn` so a denial or cancel aborts
 * before any privileged request is issued. The single-use assertion is a local
 * binding only — never written to the store, web storage, a toast or an error
 * object — and is discarded after the call. A 401/403 after step-up is terminal:
 * the admin must re-trigger explicitly; the assertion is never replayed.
 *
 * `requiresMfa` reads the session's step-up `acr` claim purely to render the
 * pre-submit notice; the server re-validates `acr` and scope on every call.
 */
export function useUpdateDataSource(): UpdateDataSourceResult {
  const queryClient = useQueryClient();
  const { requireStepUp, isChallenging } = useMfaStepUp();
  const requiresMfa = useSessionStore((state) => state.mfaAcr === null);

  const mutation = useMutation<DataSourceConfig, ConfigError, UpdateDataSourceVariables>({
    mutationFn: async ({ id, patch, signal }) => {
      assertCredentialReferenceOnly(patch);

      let assertion: unknown;
      try {
        assertion = await requireStepUp(STEP_UP_REASON);
      } catch (err) {
        throw stepUpToConfigError(err);
      }

      let result: DataSourceConfig;
      try {
        const response = await updateDataSource(id, patch, { signal });
        result = response.data;
      } catch (err) {
        throw toConfigError(err, { stepUpRequired: true });
      }

      // Elevated session `acr` is what the endpoint checks; the assertion has no
      // further use and is dropped with this scope rather than retained anywhere.
      void assertion;
      return result;
    },
    onSuccess: (updated) => {
      // Only the data-source list can change from this write; dropping config and
      // calendar caches would fire reads this PATCH cannot have invalidated.
      void queryClient.invalidateQueries({ queryKey: configurationKeys.dataSources });
      toastBus.push({
        tone: 'success',
        title: 'Data source updated',
        description: `Connection settings for ${updated.name} were saved.`,
      });
    },
    onError: (error) => {
      const mapped = asConfigError(error);
      toastBus.push({ tone: 'error', title: mapped.title, description: mapped.message });
    },
  });

  return {
    mutate: mutation.mutate,
    mutateAsync: mutation.mutateAsync,
    isPending: mutation.isPending,
    isSuccess: mutation.isSuccess,
    isError: mutation.isError,
    error: mutation.error ?? null,
    requiresMfa,
    isAwaitingMFA: isChallenging,
    reset: mutation.reset,
  };
}
