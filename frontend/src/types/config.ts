import type { Role } from './auth';

export type { Role };

export interface PrecisionConfig {
  currency_dp: number;
  rate_dp: number;
  rounding: 'half_even';
  negative_convention: 'parentheses' | 'sign';
}

export interface ScheduleConfig {
  cron: string;
  enabled: boolean;
  timezone: string;
  last_run_at_utc?: string | null;
  next_run_at_utc?: string | null;
}

export interface FilterSchemaField {
  dimension: string;
  label: string;
  type: 'enum' | 'range' | 'text';
  required: boolean;
  allowed_values?: string[];
}

export interface FormattingConfig {
  precision: PrecisionConfig;
  column_visibility_defaults?: string[];
}

export interface TemplateVersionRef {
  version_no: number;
  updated_at_utc: string;
  updated_by: string;
}

export interface ReportTemplate {
  id: string;
  name: string;
  description?: string;
  report_type: string;
  default_period: {
    kind: 'fiscal_quarter' | 'fiscal_year' | 'month' | 'custom';
    offset?: string;
  };
  filter_schema: FilterSchemaField[];
  formatting: FormattingConfig;
  schedule?: ScheduleConfig | null;
  version_no: number;
  version_history?: TemplateVersionRef[];
}

export interface PeriodBoundary {
  label: string;
  fiscal_year: number;
  quarter?: 1 | 2 | 3 | 4 | null;
  start_utc: string;
  end_utc: string;
  cutoff_utc: string;
}

export interface FiscalCalendar {
  id: string;
  jurisdiction: string;
  label: string;
  fiscal_year_start_month: number;
  cutoff_timezone: string;
  periods: PeriodBoundary[];
  holiday_dates?: string[];
}

export interface DataSourceConfig {
  id: string;
  name: string;
  kind: 'erp' | 'gl_database' | 'banking_api' | 'payroll' | 'other';
  base_url: string;
  // REFERENCE ONLY — secret material never crosses the API
  credential_reference: string;
  schema_contract_id: string;
  timeout_ms: number;
  breaker_thresholds: {
    consecutive_failures: number;
    open_seconds: number;
  };
  freshness?: {
    last_snapshot_utc?: string | null;
    status: 'fresh' | 'stale' | 'unknown';
  } | null;
  health?: 'ok' | 'degraded' | 'down' | 'unknown';
}

export interface PermissionMatrixEntry {
  role: Role | string;
  action: string;
  resource: string;
  allowed: boolean;
}

export interface AppConfiguration {
  precision: PrecisionConfig;
  retention_years: number;
  max_date_range_years: number;
  jurisdiction: string;
  role_permission_matrix: PermissionMatrixEntry[];
  version_no: number;
}

export interface FutureDateWindowConfig {
  allowed_days: number;
}
