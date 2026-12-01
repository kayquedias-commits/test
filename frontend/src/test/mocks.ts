/**
 * MSW handlers + typed domain factories for the `/api/v1` wire surface: the single
 * deterministic fixture source for every suite in the frontend test matrix.
 *
 * Invariants:
 * - Every value is synthetic and seed-stable — no `Date.now()`, `crypto.randomUUID()`
 *   or `Math.random()` reaches an output, so snapshots and label assertions never flicker.
 * - Defaults return success; every failure mode (401/408/409/429/503/202) is opt-in per
 *   test through `server.use(...)` with the exported `mock*` factories.
 * - No handler may fall through to the network: pair with
 *   `server.listen({ onUnhandledRequest: 'error' })` in the test setup.
 * - `resetMockState()` must run in `afterEach`: it clears the idempotency-key replay map
 *   and the job-step counters, without which a leaked key serves a stale body and a job
 *   never returns to its first state.
 */

import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';

import type {
  DependencyStatus,
  ErrorCode,
  GenerationLogRow,
  HealthStatus,
  NotificationItem,
  Page,
  ProblemDetails,
} from '../types/api';
import type {
  Annotation,
  ApprovalState,
  CellKind,
  DataSection,
  GenerateRequest,
  GenerateResult,
  JobStatus,
  PrecisionMode,
  ReportColumn,
  ReportMetadata,
  ReportResponse,
  ReportRow,
  TypedCell,
} from '../types/report';
import type {
  AppConfiguration,
  DataSourceConfig,
  FiscalCalendar,
  PermissionMatrixEntry,
  PeriodBoundary,
  ReportTemplate,
  Role,
} from '../types/config';

/** Mirrors the `/api` prefix the API client builds requests against. */
export const API_BASE = '/api/v1';

export const FIXED_TS = '2024-07-01T00:00:00Z';
export const FIXED_EXPIRED_TS = '2024-01-01T00:00:00Z';
export const FIXED_FUTURE_TS = '2099-12-31T23:59:59Z';

const FIXED_IAT_EPOCH = 1719792000;
const EXPIRED_EPOCH = 1704067200;
const FAR_FUTURE_EPOCH = 4102444799;

export const CORR_UNAUTHENTICATED = 'corr-mock-0001';
export const CORR_RATE_LIMITED = 'corr-mock-0002';
export const CORR_TIMEOUT = 'corr-mock-0003';
export const CORR_GENERATE = 'corr-mock-0004';
export const CORR_PDF_UNAVAILABLE = 'corr-mock-0005';
export const CORR_CONFLICT = 'corr-mock-0006';
export const CORR_VALIDATION = 'corr-mock-0007';
export const CORR_STEP_UP = 'corr-mock-0008';
export const CORR_MAINTENANCE = 'corr-mock-0009';

/** UTF-8 + ampersand + em-dash: exercising diacritic-safe rendering and CSV quoting. */
export const ENTITY_UNICODE = 'Müller & Fils — Établissements';
/** Quote/comma-laden: exercises the CSV-convention quoting path and `<caption>` escaping. */
export const ENTITY_CSV = '"Acme, Inc." "Quote"';
export const XSS_HTML = '<img src=x onerror=alert(1)>';
export const AUDIT_ACTOR_INJECTION = "user'; DROP TABLE—<b>bold</b>";
/** Spreadsheet-formula text: a compliant renderer emits it as inert text, never a live formula. */
export const CSV_FORMULA_TEXT = '=cmd|"/S" !A1';
/** Carries a `<` so footer rendering is exercised against naive HTML interpolation. */
export const VARIANCE_DISCLOSURE = 'Variance: -0.003 (< materiality threshold)';
export const EMPTY_RESULT_REASON =
  'No records matched the selected filters. Try a broader period or clear the department filter.';

/** Header the MFA step-up challenge token travels on for privileged writes. */
export const STEP_UP_HEADER = 'x-step-up-token';
export const STEP_UP_VALID_TOKEN = 'VALID_STEPUP_MOCK';

const EXPORT_BYTES = 'MOCK-EXPORT-BYTES';
const MS_PER_DAY = 86_400_000;

function id(prefix: string, seed: number): string {
  return `${prefix}-mock-${String(seed).padStart(4, '0')}`;
}

function clone<T>(value: T): T {
  if (Array.isArray(value)) return value.map(clone) as unknown as T;
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      out[key] = clone(entry);
    }
    return out as T;
  }
  return value;
}

/**
 * Per-key override merge: a supplied key replaces that key's whole value (arrays
 * included), so a test overrides `data_sections` wholesale instead of splicing indexes.
 */
function merge<T extends object>(base: T, overrides?: Partial<T>): T {
  const out = clone(base) as Record<string, unknown>;
  if (overrides) {
    for (const [key, value] of Object.entries(overrides as Record<string, unknown>)) {
      if (value !== undefined) out[key] = clone(value);
    }
  }
  return out as T;
}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  try {
    const body: unknown = await request.json();
    return body && typeof body === 'object' ? (body as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function pageParams(request: Request): { cursor: string | null; limit: number } {
  const url = new URL(request.url);
  return {
    cursor: url.searchParams.get('cursor'),
    limit: Number(url.searchParams.get('limit') ?? '25'),
  };
}

/* ------------------------------------------------------------------- factories */

export interface MakeCellOptions {
  kind?: CellKind;
  /** Absent data point: renders the `—` sentinel and must never collapse to `'0.00'`. */
  missing?: boolean;
  zero?: boolean;
  negative?: boolean;
  /** Decimal string only — a `number` here is a compile error by design. */
  value?: string;
  missing_reason?: 'no_data' | 'not_applicable';
}

/**
 * Builds a wire-faithful `TypedCell`. Precedence is missing → explicit value → zero →
 * negative, and the missing shape is structurally distinct (`value: null` plus a
 * `missing_reason`), forcing consumers to branch on the shape rather than on truthiness.
 */
export function makeCell(options: MakeCellOptions = {}): TypedCell {
  const kind = options.kind ?? 'currency';
  if (options.missing) {
    return { kind, value: null, missing_reason: options.missing_reason ?? 'no_data' };
  }
  if (options.value !== undefined) return { kind, value: options.value, missing_reason: null };
  if (options.zero) return { kind, value: '0.00', missing_reason: null };
  if (options.negative) return { kind, value: '-1234.56', missing_reason: null };
  return { kind, value: '1234.56', missing_reason: null };
}

/** Row builder; `cells` is keyed by `ReportColumn.id`. Cell content is never string-interpolated. */
export function makeRow(cells: Record<string, TypedCell>, overrides?: Partial<ReportRow>): ReportRow {
  return merge<ReportRow>(
    { id: id('row', 1), label: 'Revenue', level: 0, is_subtotal: false, cells },
    overrides,
  );
}

function defaultColumns(): ReportColumn[] {
  return [
    { id: 'col-account', label: 'Account', kind: 'text', sortable: true, default_visible: true, width_hint: 240 },
    { id: 'col-amount', label: 'Amount (USD)', kind: 'currency', sortable: true, default_visible: true, width_hint: 160 },
    { id: 'col-rate', label: 'Effective rate', kind: 'rate', sortable: true, default_visible: true, width_hint: 120 },
    { id: 'col-note', label: 'Note', kind: 'text', sortable: false, default_visible: false },
  ];
}

function defaultRows(): ReportRow[] {
  return [
    {
      id: id('row', 1),
      label: 'Revenue',
      account_code: '4000-00',
      level: 0,
      is_subtotal: false,
      cells: {
        'col-account': makeCell({ kind: 'text', value: '4000-00 Revenue' }),
        'col-amount': makeCell(),
        'col-rate': makeCell({ kind: 'rate', value: '0.1235' }),
        'col-note': makeCell({ kind: 'text', value: 'FY24 opening balance' }),
      },
    },
    {
      id: id('row', 2),
      label: XSS_HTML,
      account_code: '5000-00',
      level: 1,
      is_subtotal: false,
      cells: {
        'col-account': makeCell({ kind: 'text', value: ENTITY_CSV }),
        'col-amount': makeCell({ negative: true }),
        'col-rate': makeCell({ kind: 'rate', value: '0.4321' }),
        'col-note': makeCell({ kind: 'text', value: CSV_FORMULA_TEXT }),
      },
    },
    {
      id: id('row', 3),
      label: 'Provisions',
      account_code: '6000-00',
      level: 1,
      is_subtotal: false,
      cells: {
        'col-account': makeCell({ kind: 'text', value: '6000-00 Provisions' }),
        'col-amount': makeCell({ zero: true }),
        'col-rate': makeCell({ kind: 'rate', missing: true }),
        'col-note': makeCell({ kind: 'text', missing: true, missing_reason: 'not_applicable' }),
      },
    },
    {
      id: id('row', 4),
      label: 'Net result',
      account_code: '9000-00',
      level: 0,
      is_subtotal: true,
      cells: {
        'col-account': makeCell({ kind: 'text', value: '9000-00 Net result' }),
        'col-amount': makeCell({ value: '-1234.56' }),
        'col-rate': makeCell({ kind: 'rate', value: '0.1235' }),
        'col-note': makeCell({ kind: 'text', missing: true }),
      },
    },
  ];
}

const SECTION_TITLES = ['Income Statement', ENTITY_CSV, 'Cash Flow'];

function defaultSections(): DataSection[] {
  return SECTION_TITLES.map((title, index) => ({
    id: id('sec', index + 1),
    title,
    columns: defaultColumns(),
    rows: defaultRows(),
    next_cursor: null,
    has_more: false,
    missing_data_flags: index === SECTION_TITLES.length - 1 ? [VARIANCE_DISCLOSURE] : [],
  }));
}

const DEFAULT_PRECISION: PrecisionMode = {
  currency_dp: 2,
  rate_dp: 4,
  rounding: 'half_even',
  negative_convention: 'parentheses',
};

function defaultMetadata(seed: number): ReportMetadata {
  const reportId = id('rpt', seed);
  return {
    report_id: reportId,
    version_no: 1,
    lineage_root_id: reportId,
    previous_version_id: null,
    lifecycle_state: 'pending_review',
    generated_at_utc: FIXED_TS,
    precision: DEFAULT_PRECISION,
    fiscal_calendar: { id: id('fc', 1), label: 'FY2024 EMEA (Jan–Dec, UTC)', jurisdiction: 'EMEA' },
    period: {
      start_utc: '2024-07-01T00:00:00Z',
      end_utc: '2024-09-30T00:00:00Z',
      label: 'FY2024 Q3 (Jul 1 – Sep 30, 2024)',
    },
    entity: { id: id('ent', 1), name: ENTITY_UNICODE },
    report_type: 'income_statement',
    parameter_hash: 'sha256:mock-0001',
    data_snapshot_id: 'snap-mock-0001',
    rounding_variance: '0.02',
  };
}

function linksFor(reportId: string): Record<string, string> {
  return {
    export: `${API_BASE}/reports/${reportId}/export`,
    approve: `${API_BASE}/reports/${reportId}/approve`,
    reject: `${API_BASE}/reports/${reportId}/reject`,
    audit_trail: `${API_BASE}/audit-logs?report_id=${reportId}`,
  };
}

/** Full report artifact; every figure is a decimal string, never a JS number. */
export function makeReport(overrides?: Partial<ReportResponse>, seed = 1): ReportResponse {
  const metadata = defaultMetadata(seed);
  return merge<ReportResponse>(
    {
      report_metadata: metadata,
      data_sections: defaultSections(),
      presentation_hints: {
        default_columns: ['col-account', 'col-amount', 'col-rate'],
        chart_directives: [
          {
            section_id: id('sec', 1),
            suggested_type: 'bar',
            category_column: 'col-account',
            series_columns: ['col-amount'],
          },
        ],
      },
      annotations: [],
      _links: linksFor(metadata.report_id),
    },
    overrides,
  );
}

/** Snapshot older than the 15-minute freshness window; pair with `mockStaleFreshness()`. */
export function makeStaleReport(overrides?: Partial<ReportResponse>, seed = 1): ReportResponse {
  const base = makeReport(undefined, seed);
  return {
    ...base,
    ...overrides,
    report_metadata: {
      ...base.report_metadata,
      ...(overrides?.report_metadata ?? {}),
      generated_at_utc: FIXED_EXPIRED_TS,
      data_snapshot_id: 'snap-mock-stale-0001',
    },
  };
}

/** Empty result set per spec §7: zero rows AND an informative reason driving the empty-state CTA. */
export function makeEmptyResultReport(overrides?: Partial<ReportResponse>, seed = 1): ReportResponse {
  const base = makeReport(undefined, seed);
  return {
    ...base,
    ...overrides,
    data_sections: base.data_sections.map((section) => ({
      ...section,
      rows: [],
      next_cursor: null,
      has_more: false,
      missing_data_flags: [EMPTY_RESULT_REASON],
    })),
  };
}

/** Re-generation lineage: version `i` is regenerated from version `i - 1` under one lineage root. */
export function makeReportWithLineage(n: number, seed = 1): ReportResponse[] {
  const root = id('rpt', seed);
  return Array.from({ length: n }, (_, index) => {
    const versionNo = index + 1;
    const versionId = `${root}-v${versionNo}`;
    return makeReport(
      {
        report_metadata: {
          ...defaultMetadata(seed),
          report_id: versionId,
          version_no: versionNo,
          lineage_root_id: root,
          previous_version_id: versionNo === 1 ? null : `${root}-v${versionNo - 1}`,
          lifecycle_state: versionNo === n ? 'revision_required' : 'archived',
        },
        _links: linksFor(versionId),
      },
      seed,
    );
  });
}

/** Rejection-with-feedback fixture: revision-required state plus the embedded reviewer annotation. */
export function makeRejectedReport(
  overrides?: Partial<ReportResponse>,
  feedback = 'Please re-run with the corrected department filter.',
  seed = 1,
): ReportResponse {
  const base = makeReport(undefined, seed);
  return {
    ...base,
    ...overrides,
    report_metadata: {
      ...base.report_metadata,
      ...(overrides?.report_metadata ?? {}),
      lifecycle_state: 'revision_required' as ApprovalState,
    },
    annotations: [makeAnnotation({ text: feedback, kind: 'flag' }, seed)],
  };
}

export function makeAnnotation(overrides?: Partial<Annotation>, seed = 1): Annotation {
  return merge<Annotation>(
    {
      id: id('ann', seed),
      author_name: 'Controller Bot',
      text: 'Approved as presented.',
      created_at_utc: FIXED_TS,
      kind: 'comment',
    },
    overrides,
  );
}

export function makeJobStatus(overrides?: Partial<JobStatus>, seed = 1): JobStatus {
  return merge<JobStatus>(
    {
      job_id: id('job', seed),
      state: 'queued',
      progress: 0,
      eta_seconds: 30,
      report_id: null,
      error_code: null,
    },
    overrides,
  );
}

/** Audit-log wire shape; the hash-chain fields support the immutability assertions. */
export interface AuditLogEntry {
  event_type: string;
  /** PII-bearing identifier — Admin/Compliance role-gated surfaces only. */
  actor_id: string;
  actor_display_name: string;
  action: string;
  resource_id: string;
  timestamp_utc: string;
  correlation_id: string;
  prev_hash: string;
  entry_hash: string;
}

export function makeAuditEntry(overrides?: Partial<AuditLogEntry>, seed = 1): AuditLogEntry {
  return merge<AuditLogEntry>(
    {
      event_type: 'report_exported',
      actor_id: 'test-analyst-001',
      actor_display_name: AUDIT_ACTOR_INJECTION,
      action: 'export',
      resource_id: id('rpt', seed),
      timestamp_utc: FIXED_TS,
      correlation_id: CORR_GENERATE,
      prev_hash: 'hash-chain-mock-0000',
      entry_hash: 'hash-chain-mock-0001',
    },
    overrides,
  );
}

export function makeGenerationLogRow(overrides?: Partial<GenerationLogRow>, seed = 1): GenerationLogRow {
  return merge<GenerationLogRow>(
    {
      timestamp_utc: FIXED_TS,
      event: 'generation.completed',
      outcome: 'succeeded',
      report_id: id('rpt', seed),
      job_id: null,
      actor_id: 'test-analyst-001',
      error_code: null,
      correlation_id: CORR_GENERATE,
      duration_ms: 4200,
    },
    overrides,
  );
}

function fiscalQuarters(): PeriodBoundary[] {
  return [
    { label: 'FY2024 Q1', fiscal_year: 2024, quarter: 1, start_utc: '2024-01-01T00:00:00Z', end_utc: '2024-03-31T00:00:00Z', cutoff_utc: '2024-04-01T00:00:00Z' },
    { label: 'FY2024 Q2', fiscal_year: 2024, quarter: 2, start_utc: '2024-04-01T00:00:00Z', end_utc: '2024-06-30T00:00:00Z', cutoff_utc: '2024-07-01T00:00:00Z' },
    { label: 'FY2024 Q3', fiscal_year: 2024, quarter: 3, start_utc: '2024-07-01T00:00:00Z', end_utc: '2024-09-30T00:00:00Z', cutoff_utc: '2024-10-01T00:00:00Z' },
    { label: 'FY2024 Q4', fiscal_year: 2024, quarter: 4, start_utc: '2024-10-01T00:00:00Z', end_utc: '2024-12-31T00:00:00Z', cutoff_utc: '2025-01-01T00:00:00Z' },
  ];
}

export function makeFiscalCalendar(overrides?: Partial<FiscalCalendar>, seed = 1): FiscalCalendar {
  return merge<FiscalCalendar>(
    {
      id: id('fc', seed),
      jurisdiction: 'EMEA',
      label: 'FY2024 EMEA (Jan–Dec, UTC)',
      fiscal_year_start_month: 1,
      cutoff_timezone: 'UTC',
      periods: fiscalQuarters(),
      holiday_dates: ['2024-01-01', '2024-12-25'],
    },
    overrides,
  );
}

export function makeTemplate(overrides?: Partial<ReportTemplate>, seed = 1): ReportTemplate {
  return merge<ReportTemplate>(
    {
      id: id('tpl', seed),
      name: 'Monthly P&L — EMEA',
      description: 'Standard management P&L for the closing cycle.',
      report_type: 'income_statement',
      default_period: { kind: 'fiscal_quarter', offset: 'P-1M' },
      filter_schema: [
        { dimension: 'department', label: 'Department', type: 'enum', required: false, allowed_values: ['sales', 'ops'] },
        { dimension: 'account_range', label: 'Account range', type: 'range', required: true },
      ],
      formatting: { precision: DEFAULT_PRECISION, column_visibility_defaults: ['col-account', 'col-amount'] },
      schedule: { cron: '0 6 1 * *', enabled: false, timezone: 'UTC', last_run_at_utc: null, next_run_at_utc: null },
      version_no: 1,
      version_history: [{ version_no: 1, updated_at_utc: FIXED_TS, updated_by: 'test-admin-001' }],
    },
    overrides,
  );
}

export function makeDataSource(overrides?: Partial<DataSourceConfig>, seed = 1): DataSourceConfig {
  return merge<DataSourceConfig>(
    {
      id: id('ds', seed),
      name: 'GL replica',
      kind: 'gl_database',
      base_url: 'https://gl-source.invalid/v1',
      credential_reference: 'vault://mock/gl-0001',
      schema_contract_id: 'sc-gl-0001',
      timeout_ms: 3000,
      breaker_thresholds: { consecutive_failures: 5, open_seconds: 60 },
      freshness: { last_snapshot_utc: FIXED_TS, status: 'fresh' },
      health: 'ok',
    },
    overrides,
  );
}

function permissionMatrix(): PermissionMatrixEntry[] {
  const rows: Array<[Role, string, string, boolean]> = [
    ['viewer', 'view_report', 'report', true],
    ['generator', 'generate_report', 'report', true],
    ['generator', 'export_report', 'report', true],
    ['approver', 'approve_report', 'report', true],
    ['admin', 'assign_roles', 'user', true],
    ['viewer', 'generate_report', 'report', false],
  ];
  return rows.map(([role, action, resource, allowed]) => ({ role, action, resource, allowed }));
}

export function makeConfiguration(overrides?: Partial<AppConfiguration>): AppConfiguration {
  return merge<AppConfiguration>(
    {
      precision: DEFAULT_PRECISION,
      retention_years: 7,
      max_date_range_years: 5,
      jurisdiction: 'EMEA',
      role_permission_matrix: permissionMatrix(),
      version_no: 1,
    },
    overrides,
  );
}

export function makeHealth(overrides?: Partial<HealthStatus>): HealthStatus {
  const dependencies: Record<string, DependencyStatus> = {
    database: { status: 'ok', latency_ms: 12 },
    redis: { status: 'ok', latency_ms: 3 },
    message_queue: { status: 'ok' },
    pdf_service: { status: 'ok', latency_ms: 210 },
  };
  return merge<HealthStatus>(
    { status: 'ok', dependencies, async_queue_depth: 0, version: 'mock-1.0.0' },
    overrides,
  );
}

export function makeNotification(overrides?: Partial<NotificationItem>, seed = 1): NotificationItem {
  return merge<NotificationItem>(
    {
      id: id('ntf', seed),
      event_type: 'report_ready',
      message: 'Your report is ready to review.',
      created_at_utc: FIXED_TS,
      read: false,
      report_id: id('rpt', seed),
    },
    overrides,
  );
}

function b64u(value: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  let binary = '';
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Structurally valid, cryptographically invalid JWT: `alg: none` header plus an
 * `INVALID_TEST_SIG` signature segment, so no fixture can be mistaken for — or replayed
 * against — a real issuer.
 */
function makeSyntheticJwt(payload: Record<string, unknown>): string {
  return `${b64u({ alg: 'none', typ: 'JWT' })}.${b64u(payload)}.INVALID_TEST_SIG`;
}

/** Row-level scope claims, structurally matching the auth-store restriction shape. */
export interface MockDataRestriction {
  jurisdiction?: string | null;
  entity_ids?: string[] | null;
  account_ids?: string[] | null;
  department_ids?: string[] | null;
}

/** Decoded-token view plus its matching bearer string, for route-guard and tokenStore tests. */
export interface MockPrincipal {
  principal: {
    sub: string;
    name: string;
    roles: Role[];
    jurisdiction: string | null;
    data_restrictions: MockDataRestriction | null;
    /** Session auth context; null unless a step-up was performed. */
    mfa_acr: string | null;
  };
  token: string;
}

export interface MakePrincipalOptions {
  roles: Role[];
  jurisdiction?: string | null;
  dataRestrictions?: MockDataRestriction | null;
  /** When true the token carries a fixed past `exp`, for the session-expiry path. */
  expired?: boolean;
  mfaAcr?: string | null;
  sub?: string;
  seed?: number;
}

/** Role/jurisdiction principal plus a matching unsigned token for `tokenStore` decode tests. */
export function makePrincipal(options: MakePrincipalOptions): MockPrincipal {
  const principal = {
    sub: options.sub ?? 'test-analyst-001',
    name: 'Test Analyst',
    roles: options.roles,
    jurisdiction: options.jurisdiction === undefined ? 'EMEA' : options.jurisdiction,
    data_restrictions:
      options.dataRestrictions === undefined
        ? { account_ids: ['acct-0001'], department_ids: null }
        : options.dataRestrictions,
    mfa_acr: options.mfaAcr ?? null,
  };
  const token = makeSyntheticJwt({
    ...principal,
    iss: 'https://issuer.invalid/mock',
    aud: 'financial-reporting-mock',
    jti: id('jti', options.seed ?? 1),
    iat: FIXED_IAT_EPOCH,
    exp: options.expired ? EXPIRED_EPOCH : FAR_FUTURE_EPOCH,
  });
  return { principal, token };
}

/* ------------------------------------------------------ failure response shapes */

function problemBody(
  status: number,
  title: string,
  detail: string,
  code: ErrorCode,
  correlationId: string,
): ProblemDetails {
  return {
    // Unreachable scheme: an RFC 7807 identifier only, never used as an href.
    type: `https://errors.invalid/problem/${code.toLowerCase()}`,
    title,
    status,
    detail,
    correlation_id: correlationId,
    error_code: code,
  };
}

function json(body: unknown, status: number, headers?: HeadersInit): Response {
  return HttpResponse.json(body, {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  });
}

/** Same-origin relative path only — an absolute or `javascript:` value would model an open redirect. */
function redirectContext(request?: Request): string {
  const path = request ? new URL(request.url).pathname : `${API_BASE}/reports/generate`;
  return b64u({ method: request?.method ?? 'POST', path });
}

/** 401 carrying the post-re-auth replay context. */
export function mockUnauthenticated(request?: Request): Response {
  return json(
    problemBody(401, 'Unauthorized', 'Your session has expired. Sign in again to continue.', 'UNAUTHORIZED', CORR_UNAUTHENTICATED),
    401,
    { 'x-redirect-context': redirectContext(request) },
  );
}

/**
 * 429 with `Retry-After` as the authoritative backoff signal. `X-RateLimit-Reset` is a
 * fixed far-future epoch so no test can read a past reset time as "retry immediately".
 */
export function mockRateLimited(retryAfter = 1): Response {
  return json(
    {
      ...problemBody(429, 'Too Many Requests', 'System processing peak load.', 'RATE_LIMITED', CORR_RATE_LIMITED),
      retry_after: retryAfter,
    },
    429,
    {
      'retry-after': String(retryAfter),
      'x-ratelimit-limit': '30',
      'x-ratelimit-remaining': '0',
      'x-ratelimit-reset': String(FAR_FUTURE_EPOCH),
    },
  );
}

/** 408 confirming no partial artifact was persisted, with the correlation ref for IT-support escalation. */
export function mockTimeout(): Response {
  return json(
    problemBody(408, 'Request Timeout', 'Request timed out; no artifact was persisted.', 'TIMEOUT', CORR_TIMEOUT),
    408,
  );
}

/** 409 for a concurrent generation on the same entity/period, phrased with the escape hatch. */
export function mockConcurrentConflict(): Response {
  return json(
    problemBody(
      409,
      'Conflict',
      'A report for this entity/period is already being generated. You can view the in-progress version or retry after it completes.',
      'CONCURRENT_GENERATION_CONFLICT',
      CORR_CONFLICT,
    ),
    409,
  );
}

export interface PdfUnavailableProblem extends ProblemDetails {
  fallback_formats: string[];
}

/** Typed PDF-service degradation: the fallback affordance is in the payload, not a dead toast. */
export function mockPdfUnavailable(): Response {
  const body: PdfUnavailableProblem = {
    ...problemBody(
      503,
      'Service Unavailable',
      'PDF export unavailable — you can still view and download CSV/Excel.',
      'PDF_SERVICE_UNAVAILABLE',
      CORR_PDF_UNAVAILABLE,
    ),
    fallback_formats: ['csv', 'xlsx'],
  };
  return json(body, 503);
}

function queuedBody(jobId: string): GenerateResult {
  return {
    status: 'queued',
    job_id: jobId,
    status_url: `${API_BASE}/reports/jobs/${jobId}`,
    reasons: ['date_range_exceeds_1_year'],
  };
}

/** 202 Accepted. `delayMs` lets a suite assert the in-flight (`aria-busy`) state before the terminal response lands. */
export async function mockAccepted(jobId = 'job-mock-0001', delayMs = 0): Promise<Response> {
  if (delayMs > 0) await new Promise((resolve) => setTimeout(resolve, delayMs));
  return json(queuedBody(jobId), 202);
}

/** 200 with the stale-freshness header the UI must surface as an icon + text badge. */
export function mockStaleFreshness(body: unknown): Response {
  return json(body, 200, { 'x-data-freshness': 'stale (age=900s)' });
}

function exportBlob(resourceId: string): Response {
  // Echoed path params could otherwise inject response headers.
  const safeName = resourceId.replace(/[^A-Za-z0-9_-]/g, '') || 'export';
  return new HttpResponse(new Blob([EXPORT_BYTES], { type: 'application/octet-stream' }), {
    status: 200,
    headers: {
      'content-type': 'application/octet-stream',
      'content-length': String(EXPORT_BYTES.length),
      'content-disposition': `attachment; filename="${safeName}.bin"`,
    },
  });
}

/** Tokens travel only in the Authorization header — never a cookie — so CSRF replay can't authenticate. */
function requireBearer(request: Request): Response | null {
  const header = request.headers.get('authorization');
  return header?.startsWith('Bearer ') ? null : mockUnauthenticated(request);
}

/* ------------------------------------------------------------ handler-side state */

interface StoredResponse {
  status: number;
  body: unknown;
}

const idempotencyStore = new Map<string, StoredResponse>();
const jobStepCounters = new Map<string, number>();

/** Clears generation idempotency replays and async job-step counters. Call from `afterEach`. */
export function resetMockState(): void {
  idempotencyStore.clear();
  jobStepCounters.clear();
}

const JOB_SUCCESS_SEQUENCE: Array<Partial<JobStatus>> = [
  { state: 'queued', progress: 0, eta_seconds: 30 },
  { state: 'running', progress: 25, eta_seconds: 20 },
  { state: 'running', progress: 60, eta_seconds: 10 },
  { state: 'running', progress: 90, eta_seconds: 3 },
  { state: 'succeeded', progress: 100, eta_seconds: 0, report_id: 'rpt-mock-0001' },
];

const JOB_FAILURE_SEQUENCE: Array<Partial<JobStatus>> = [
  { state: 'queued', progress: 0, eta_seconds: 30 },
  { state: 'running', progress: 25, eta_seconds: 20 },
  { state: 'failed', progress: 25, eta_seconds: null, error_code: 'SOURCE_UNAVAILABLE' },
];

/* --------------------------------------------------------------------- handlers */

export const handlers = [
  http.post(`${API_BASE}/reports/generate`, async ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const idempotencyKey = request.headers.get('idempotency-key');
    if (!idempotencyKey) {
      return json(
        problemBody(400, 'Bad Request', 'The Idempotency-Key header is required for generation requests.', 'VALIDATION_FAILED', CORR_VALIDATION),
        400,
      );
    }

    const stored = idempotencyStore.get(idempotencyKey);
    if (stored) return json(stored.body, stored.status);

    const body = (await readJson(request)) as unknown as Partial<GenerateRequest>;
    const entityId = String(body.entity_id ?? '');

    if (entityId === 'ent-mock-timeout') return mockTimeout();
    if (entityId === 'ent-mock-conflict') return mockConcurrentConflict();

    const start = Date.parse(String(body.period_start ?? ''));
    const end = Date.parse(String(body.period_end ?? ''));
    const overOneYear = Number.isFinite(start) && Number.isFinite(end) && end - start > 365 * MS_PER_DAY;

    let outcome: StoredResponse;
    if (overOneYear || body.report_type === 'async-large-range') {
      const jobId = 'job-mock-0001';
      jobStepCounters.set(jobId, 0);
      outcome = { status: 202, body: queuedBody(jobId) };
    } else {
      const reportId = 'rpt-mock-0001';
      const report = makeReport({
        report_metadata: {
          ...defaultMetadata(1),
          report_id: reportId,
          report_type: String(body.report_type ?? 'income_statement'),
          entity: { id: entityId || 'ent-mock-0001', name: ENTITY_UNICODE },
        },
      });
      outcome = { status: 200, body: { status: 'completed', report, _links: linksFor(reportId) } };
    }

    idempotencyStore.set(idempotencyKey, outcome);
    return json(outcome.body, outcome.status);
  }),

  http.get(`${API_BASE}/reports/jobs/:jobId`, ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const jobId = String(params.jobId);
    const sequence = jobId.endsWith('fail') ? JOB_FAILURE_SEQUENCE : JOB_SUCCESS_SEQUENCE;
    const step = jobStepCounters.get(jobId) ?? 0;
    const index = Math.min(step, sequence.length - 1);
    jobStepCounters.set(jobId, step + 1);

    return json(makeJobStatus({ ...sequence[index], job_id: jobId }), 200);
  }),

  http.get(`${API_BASE}/reports/:reportId`, ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const reportId = String(params.reportId);
    if (reportId === 'rpt-mock-empty') return json(makeEmptyResultReport(), 200);
    if (reportId === 'rpt-mock-stale') return mockStaleFreshness(makeStaleReport());

    return json(
      makeReport({
        report_metadata: { ...defaultMetadata(1), report_id: reportId },
        _links: linksFor(reportId),
      }),
      200,
    );
  }),

  http.get(`${API_BASE}/reports`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const { cursor, limit } = pageParams(request);
    const lastPage = cursor === 'cur-mock-0002';
    const count = lastPage ? 1 : Math.min(Math.max(limit, 1), 2);
    const page: Page<ReportResponse> = {
      items: Array.from({ length: count }, (_, index) =>
        makeReport({ report_metadata: { ...defaultMetadata(index + 1), report_id: id('rpt', index + 1) } }),
      ),
      next_cursor: lastPage ? null : 'cur-mock-0002',
      has_more: !lastPage,
    };
    return json(page, 200);
  }),

  http.post(`${API_BASE}/reports/:reportId/approve`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    return json(
      makeReport({ report_metadata: { ...defaultMetadata(1), lifecycle_state: 'approved' } }),
      200,
    );
  }),

  http.post(`${API_BASE}/reports/:reportId/reject`, async ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const body = await readJson(request);
    return json(makeRejectedReport(undefined, String(body.feedback ?? 'Revision required.')), 200);
  }),

  http.post(`${API_BASE}/reports/:reportId/annotations`, async ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const body = await readJson(request);
    return json(
      makeAnnotation({ text: String(body.text ?? ''), kind: body.kind === 'flag' ? 'flag' : 'comment' }),
      201,
    );
  }),

  http.post(`${API_BASE}/reports/:reportId/export`, async ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const reportId = String(params.reportId);
    const body = await readJson(request);
    if (reportId === 'rpt-mock-pdf-unavailable' && String(body.format ?? 'csv') === 'pdf') {
      return mockPdfUnavailable();
    }
    return exportBlob(reportId);
  }),

  http.get(`${API_BASE}/configuration`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;
    return json(makeConfiguration(), 200);
  }),

  http.patch(`${API_BASE}/configuration`, async ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const body = await readJson(request);
    return json(merge(makeConfiguration(), body as unknown as Partial<AppConfiguration>), 200);
  }),

  http.get(`${API_BASE}/fiscal-calendars`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const page: Page<FiscalCalendar> = { items: [makeFiscalCalendar()], next_cursor: null, has_more: false };
    return json(page, 200);
  }),

  http.get(`${API_BASE}/fiscal-calendars/:calendarId`, ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;
    return json(makeFiscalCalendar({ id: String(params.calendarId) }), 200);
  }),

  http.put(`${API_BASE}/fiscal-calendars/:calendarId`, async ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const body = await readJson(request);
    return json(
      merge(makeFiscalCalendar({ id: String(params.calendarId) }), body as unknown as Partial<FiscalCalendar>),
      200,
    );
  }),

  http.get(`${API_BASE}/data-sources`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const page: Page<DataSourceConfig> = {
      items: [
        makeDataSource(undefined, 1),
        makeDataSource(
          {
            name: 'Banking feed',
            kind: 'banking_api',
            freshness: { last_snapshot_utc: FIXED_EXPIRED_TS, status: 'stale' },
            health: 'degraded',
          },
          2,
        ),
      ],
      next_cursor: null,
      has_more: false,
    };
    return json(page, 200);
  }),

  http.get(`${API_BASE}/data-sources/:dataSourceId`, ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;
    return json(makeDataSource({ id: String(params.dataSourceId) }), 200);
  }),

  http.patch(`${API_BASE}/data-sources/:dataSourceId`, async ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const body = await readJson(request);
    return json(
      merge(makeDataSource({ id: String(params.dataSourceId) }), body as unknown as Partial<DataSourceConfig>),
      200,
    );
  }),

  http.get(`${API_BASE}/audit-logs`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const { cursor } = pageParams(request);
    const lastPage = cursor === 'cur-mock-0002';
    const page: Page<AuditLogEntry> = {
      items: [
        makeAuditEntry({ event_type: 'report_generated', action: 'generate' }, 1),
        makeAuditEntry(
          {
            event_type: 'permission_changed',
            action: 'roles.assign',
            prev_hash: 'hash-chain-mock-0001',
            entry_hash: 'hash-chain-mock-0002',
          },
          2,
        ),
      ],
      next_cursor: lastPage ? null : 'cur-mock-0002',
      has_more: !lastPage,
    };
    return json(page, 200);
  }),

  http.post(`${API_BASE}/audit-logs/export`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;
    return exportBlob('audit-trail');
  }),

  http.get(`${API_BASE}/generation-logs`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const page: Page<GenerationLogRow> = {
      items: [
        makeGenerationLogRow(undefined, 1),
        makeGenerationLogRow(
          { event: 'generation.timeout', outcome: 'failed', error_code: 'TIMEOUT', duration_ms: 10_000, correlation_id: CORR_TIMEOUT },
          2,
        ),
        makeGenerationLogRow(
          { event: 'generation.cancelled', outcome: 'cancelled', error_code: 'TIMEOUT', duration_ms: 10_000, correlation_id: CORR_TIMEOUT },
          3,
        ),
      ],
      next_cursor: null,
      has_more: false,
    };
    return json(page, 200);
  }),

  http.post(`${API_BASE}/users/:userId/roles`, async ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    if (request.headers.get(STEP_UP_HEADER) !== STEP_UP_VALID_TOKEN) {
      return json(
        problemBody(403, 'Forbidden', 'Multi-factor verification is required to change roles.', 'INSUFFICIENT_PERMISSION', CORR_STEP_UP),
        403,
      );
    }

    const body = await readJson(request);
    return json({ user_id: String(params.userId), roles: body.roles ?? [] }, 200);
  }),

  http.get(`${API_BASE}/users/:userId/permissions`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;
    return json(permissionMatrix(), 200);
  }),

  http.put(`${API_BASE}/users/:userId/data-restrictions`, async ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const body = await readJson(request);
    return json({ user_id: String(params.userId), ...body }, 200);
  }),

  http.get(`${API_BASE}/notifications`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const page: Page<NotificationItem> = {
      items: [
        makeNotification(undefined, 1),
        makeNotification(
          { event_type: 'report_rejected', message: 'A report you generated needs revision.', read: true, report_id: 'rpt-mock-0002' },
          2,
        ),
      ],
      next_cursor: null,
      has_more: false,
    };
    return json(page, 200);
  }),

  http.post(`${API_BASE}/notifications/:notificationId/read`, ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;
    return json(makeNotification({ id: String(params.notificationId), read: true }), 200);
  }),

  http.get(`${API_BASE}/health`, () => json(makeHealth(), 200)),

  http.get(`${API_BASE}/templates`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const page: Page<ReportTemplate> = {
      items: [
        makeTemplate(undefined, 1),
        makeTemplate(
          { name: 'Quarterly balance sheet — EMEA', report_type: 'balance_sheet', default_period: { kind: 'fiscal_quarter' } },
          2,
        ),
      ],
      next_cursor: null,
      has_more: false,
    };
    return json(page, 200);
  }),

  http.get(`${API_BASE}/templates/:templateId`, ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;
    return json(makeTemplate({ id: String(params.templateId) }), 200);
  }),

  http.post(`${API_BASE}/templates`, async ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const body = await readJson(request);
    return json(makeTemplate(body as unknown as Partial<ReportTemplate>), 201);
  }),

  http.patch(`${API_BASE}/templates/:templateId`, async ({ request, params }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;

    const body = await readJson(request);
    return json(
      merge(makeTemplate({ id: String(params.templateId) }), body as unknown as Partial<ReportTemplate>),
      200,
    );
  }),

  // Token endpoint sits outside the versioned surface, matching the client's auth call path.
  http.post('/auth/token', async ({ request }) => {
    const body = await readJson(request);
    const expired = String(body.grant_type ?? '') === 'expired';
    return json(
      {
        access_token: makePrincipal({ roles: ['generator'], expired }).token,
        token_type: 'Bearer',
        expires_in: 900,
        refresh_token: 'mock-refresh-0001',
      },
      200,
    );
  }),
];

/** Maintenance variant of the token endpoint (IdP outage path). */
export function mockAuthMaintenance() {
  return http.post('/auth/token', () =>
    json(
      problemBody(
        503,
        'Service Unavailable',
        'Authentication is temporarily unavailable for maintenance. Please try again later.',
        'SOURCE_UNAVAILABLE',
        CORR_MAINTENANCE,
      ),
      503,
    ),
  );
}

/** Degraded-dependency health payload (PDF signer degraded, async queue backed up). */
export function mockDegradedHealth() {
  return http.get(`${API_BASE}/health`, () =>
    json(
      makeHealth({
        status: 'degraded',
        dependencies: {
          database: { status: 'ok', latency_ms: 15 },
          redis: { status: 'ok', latency_ms: 4 },
          message_queue: { status: 'ok' },
          pdf_service: { status: 'degraded', detail: 'Upstream signer not responding.' },
        },
        async_queue_depth: 12,
      }),
      200,
    ),
  );
}

/** Forces every generation POST in the active test to answer 429. */
export function mockRateLimitedOnGenerate(retryAfter = 1) {
  return http.post(`${API_BASE}/reports/generate`, () => mockRateLimited(retryAfter));
}

/** Forces every generation POST in the active test to answer 408 with no persisted artifact. */
export function mockTimeoutOnGenerate() {
  return http.post(`${API_BASE}/reports/generate`, () => mockTimeout());
}

/** Forces every generation POST in the active test to route to the async queue. */
export function mockAcceptedOnGenerate(jobId = 'job-mock-0001', delayMs = 0) {
  return http.post(`${API_BASE}/reports/generate`, () => mockAccepted(jobId, delayMs));
}

/** Forces the MFA step-up rejection path (403) on role assignment. */
export function mockStepUpRequired() {
  return http.post(`${API_BASE}/users/:userId/roles`, ({ request }) => {
    const unauthenticated = requireBearer(request);
    if (unauthenticated) return unauthenticated;
    return json(
      problemBody(403, 'Forbidden', 'Multi-factor verification is required to change roles.', 'INSUFFICIENT_PERMISSION', CORR_STEP_UP),
      403,
    );
  });
}

export const server = setupServer(...handlers);
