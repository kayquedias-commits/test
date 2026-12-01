/**
 * Report-domain wire contracts: generation, retrieval, approval, annotation, and job polling.
 *
 * Pure type declarations — zero runtime code (compiles to nothing). Field names
 * mirror backend Pydantic DTOs (snake_case) literally.
 *
 * Every monetary and rate value on the wire is a DECIMAL STRING, never a
 * `number`: IEEE-754 parsing is banned on the display path, so `formatting.ts`
 * operates on the string form directly and no float ever enters the pipeline.
 * The frontend performs zero financial computation — precision, rounding,
 * null-sentinel semantics, and sign conventions arrive from the Generation
 * Engine and are rendered without reinterpretation.
 */

import type { Page, ErrorCode } from './api';

/**
 * Report lifecycle state. Drives status badges and the single accented primary
 * action per screen; `'revision_required'` models the reject-with-feedback →
 * re-generation cycle.
 */
export type ApprovalState =
  | 'draft'
  | 'pending_review'
  | 'approved'
  | 'revision_required'
  | 'archived';

/** Cell data type — selects the formatter and the alignment on the rendering side. */
export type CellKind = 'currency' | 'rate' | 'integer' | 'text' | 'boolean';

/**
 * A single typed table cell carrying backend truth. `value` is a decimal string
 * preserving the backend's precision and sign; `null` means missing and must
 * never be coerced to `0` or rendered as an empty string — render the `—`
 * sentinel instead. `missing_reason` is enum-constrained so no arbitrary
 * backend text reaches a tooltip or footnote.
 */
export interface TypedCell {
  kind: CellKind;
  value: string | null;
  missing_reason?: 'no_data' | 'not_applicable' | null;
}

/** Column descriptor for a data section. */
export interface ReportColumn {
  id: string;
  /** UNTRUSTED template text (admin-authored). Render via textContent or framework escaping only. Never innerHTML. */
  label: string;
  kind: CellKind;
  /** Consumers must mirror this on `<th scope="col" aria-sort>`. */
  sortable: boolean;
  /** Backend-curated default visibility set; respects the ≤ 7 visible-columns grouping budget. */
  default_visible: boolean;
  /** Pixel hint. Clamp to 40–400 before writing an inline style; supply a CSS `min-width` fallback when absent. */
  width_hint?: number;
}

/** A report row; account-hierarchy rows carry `level`/`is_subtotal` for indentation and rollup emphasis. */
export interface ReportRow {
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
  id: string;
  /** UNTRUSTED server text. Render via textContent or framework escaping only. Never innerHTML. */
  label?: string;
  /** UNTRUSTED server text. Render via textContent or framework escaping only. Never innerHTML. */
  account_code?: string;
  /** Hierarchy depth for indentation. Clamp to ≤ 20 before writing a CSS custom property. */
  level?: number;
  is_subtotal?: boolean;
  /** Keyed by `ReportColumn.id`. */
  cells: Record<string, TypedCell>;
}

/** One tabular block of a report — maps to a `<section>` wrapping a `<table>` with a `<caption>`. */
export interface DataSection {
  id: string;
  /** UNTRUSTED template text. Render via textContent or framework escaping only (as `<caption>`). Never innerHTML. */
  title: string;
  columns: ReportColumn[];
  rows: ReportRow[];
  /** Cursor page for this section; `has_more` keeps an empty page unambiguous. */
  next_cursor: string | null;
  has_more: boolean;
  /** UNTRUSTED server strings. Render as text in a flagged-section notice only; never innerHTML. */
  missing_data_flags: string[];
}

/**
 * Per-report precision value object, uniform across every figure in one
 * document. `negative_convention: 'parentheses'` renders negatives as
 * `($1,234.00)` — text, so colour is never the sole signal.
 */
export interface PrecisionMode {
  currency_dp: number;
  rate_dp: number;
  rounding: 'half_even';
  negative_convention: 'parentheses' | 'sign';
}

/** Fiscal calendar the period boundaries were resolved against (never user-local time). */
export interface FiscalCalendarRef {
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
  id: string;
  /** Display-only label. Never serialize into a URL, query string, or document title. */
  label: string;
  jurisdiction: string;
}

/** Report period with a presentation-ready label; routing uses the `_utc` fields, never `label`. */
export interface PeriodInfo {
  start_utc: string;
  end_utc: string;
  /** Pre-formatted for humans (e.g. `'FY2024 Q3 (Jul 1 – Sep 30, 2024)'`). Render as-is; never re-parse or place in a URL. */
  label: string;
}

/** Provenance and formatting metadata for one report version. */
export interface ReportMetadata {
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
  report_id: string;
  version_no: number;
  /** Opaque identifier (UUIDv4/ULID) — parameter-lineage root of a re-generation chain. */
  lineage_root_id?: string | null;
  /** Opaque identifier (UUIDv4/ULID) — the version this one was regenerated from. */
  previous_version_id?: string | null;
  lifecycle_state: ApprovalState;
  generated_at_utc: string;
  precision: PrecisionMode;
  fiscal_calendar: FiscalCalendarRef;
  period: PeriodInfo;
  entity: {
    /** Opaque identifier (UUIDv4/ULID) — the only entity value allowed in a URL. */
    id: string;
    /** UNTRUSTED server text. Render via framework escaping only; never in a URL or document title. Never innerHTML. */
    name: string;
  };
  report_type: string;
  /** Determinism proof: hash of the bound parameter set. Display metadata only. */
  parameter_hash: string;
  /** Opaque identifier of the source-data snapshot this artifact was computed from. */
  data_snapshot_id: string;
  /** Decimal string for the footer disclosure line; render as text, never parsed as a float. */
  rounding_variance: string;
}

/** Backend hint for an optional visualization; the enum keeps the chart-type switch exhaustive. */
export interface ChartDirective {
  section_id: string;
  suggested_type: 'bar' | 'line' | 'area' | 'none';
  category_column: string;
  series_columns: string[];
}

/** Rendering defaults that absorb layout decisions server-side. Column ids reference `ReportColumn.id`. */
export interface PresentationHints {
  default_columns: string[];
  chart_directives: ChartDirective[];
}

/** One dimension filter applied to generation. */
export interface FilterCriterion {
  dimension: 'department' | 'cost_center' | 'account_range';
  op: 'in' | 'between' | 'eq';
  /** UNTRUSTED values rendered as removable chips. Framework escaping only; never interpolated into href/title/alt. */
  values: string[];
}

/**
 * Generation request body. The idempotency key is carried in the
 * `Idempotency-Key` HTTP header, not here. `fiscal_calendar_id` is optional
 * because the backend resolves the entity's configured calendar when omitted.
 */
export interface GenerateRequest {
  report_type: string;
  period_start: string;
  period_end: string;
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
  entity_id: string;
  fiscal_calendar_id?: string;
  filters: FilterCriterion[];
  formatting_options: {
    precision?: Partial<PrecisionMode>;
    column_visibility?: string[];
  };
}

/** Review annotation attached to a report version. */
export interface Annotation {
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
  id: string;
  /** UNTRUSTED server text. Render via textContent or framework escaping only. Never innerHTML. */
  author_name: string;
  /** Free-text approver input, expected pre-sanitized server-side. Framework escaping only; no Markdown→HTML without a sanitizer. Never innerHTML. */
  text: string;
  created_at_utc: string;
  kind: 'comment' | 'flag';
}

/** Full report artifact as returned by generation and retrieval. */
export interface ReportResponse {
  report_metadata: ReportMetadata;
  data_sections: DataSection[];
  presentation_hints: PresentationHints;
  annotations?: Annotation[];
  /** HATEOAS endpoints (export, approve, reject, audit-trail). Validate same-origin `/api/v1/...` before use as href or fetch target; reject javascript:, data:, blob: schemes. */
  _links?: Record<string, string>;
}

/**
 * Discriminated outcome of a generation POST: 200 (`completed`) or 202
 * (`queued`). Switching on `status` makes both the synchronous and the async
 * handling path a compile-time obligation.
 */
export type GenerateResult =
  | {
      status: 'completed';
      report: ReportResponse;
      _links: Record<string, string>;
    }
  | {
      status: 'queued';
      /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
      job_id: string;
      /** Polling endpoint. Validate same-origin before passing to fetch; reject javascript:, data:, blob: schemes. */
      status_url: string;
      /** Free-form backend strings. Map to localized copy; never render raw. */
      reasons?: string[];
    };

/** Async generation job state for polling. */
export interface JobStatus {
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
  job_id: string;
  state: 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';
  /** Completion percentage 0–100. Clamp before writing `aria-valuenow`. */
  progress: number;
  eta_seconds?: number | null;
  /** Opaque identifier (UUIDv4/ULID) — populated once the artifact is persisted. */
  report_id?: string | null;
  error_code?: ErrorCode | null;
}

/** Cursor-paginated slice of report rows. */
export type ReportPage = Page<ReportRow>;
