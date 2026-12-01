// Typed endpoints for report-template CRUD and the minimal per-template schedule
// attachment. Transport, auth, CSRF, retries and error decoding live in apiClient;
// this module adds only the cheap pre-dispatch guards (name, cron grammar, limit clamp)
// so the editor gets an inline error instead of a network round-trip.
// No caching here: TanStack Query + adminConfigSlice own cache/eviction via useTemplates.

import { apiClient, ApiError } from './client';
import type { ApiResult, Page } from '@/types/api';
import type { FormattingConfig, ReportTemplate, ScheduleConfig } from '@/types/config';

export interface TemplateDraft {
  name: string;
  description?: string;
  report_type: string;
  default_period: ReportTemplate['default_period'];
  filter_defaults: Record<string, string | number | boolean | string[]>;
  formatting: FormattingConfig;
  enabled: boolean;
  schedule?: ScheduleConfig | null;
}

export interface TemplateRequestOptions {
  signal?: AbortSignal;
}

export interface ListTemplatesQuery {
  type?: string;
  cursor?: string | null;
  limit?: number;
}

export type TemplatePatch = Partial<TemplateDraft> & { expectedVersion?: number };

const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 200;

// Anchored alternation-only grammar — no nested quantifiers, so adversarial
// input stays linear (ReDoS-safe). This is a UX gate only: the backend
// scheduler re-validates authoritatively, and the cron string is inert data
// that is never parsed or executed in the browser.
const CRON_SHORTCUT = /^@(?:yearly|annually|monthly|weekly|daily|midnight|hourly)$/;
const CRON_FIELD = String.raw`(?:\*|\d{1,4}(?:-\d{1,4})?(?:,\d{1,4}(?:-\d{1,4})?)*)(?:\/\d{1,2})?`;
const CRON_FIVE_FIELD = new RegExp(`^${CRON_FIELD}(?:\\s+${CRON_FIELD}){4}$`);

function isSupportedCron(cron: string): boolean {
  const value = cron.trim();
  return CRON_SHORTCUT.test(value) || CRON_FIVE_FIELD.test(value);
}

function invalidCronError(): ApiError {
  return new ApiError({
    status: 422,
    errorCode: 'INVALID_CRON',
    detail:
      'Cron expression must be 5 fields (minute hour day month weekday) or a supported shortcut (@daily, @weekly, @monthly, @yearly).',
  });
}

function blankNameError(): ApiError {
  return new ApiError({ status: 422, errorCode: 'VALIDATION_FAILED', detail: 'Template name is required.' });
}

// A schedule payload carrying an unsupported grammar is rejected before dispatch;
// `null`/`undefined` schedule means "no schedule to validate".
function validateSchedule(schedule: ScheduleConfig | null | undefined): void {
  if (schedule && !isSupportedCron(schedule.cron)) throw invalidCronError();
}

export function listTemplates(
  q: ListTemplatesQuery = {},
  opts: TemplateRequestOptions = {},
): Promise<ApiResult<Page<ReportTemplate>>> {
  const requested = Math.floor(q.limit ?? DEFAULT_LIMIT);
  const limit = Number.isFinite(requested) && requested > 0 ? Math.min(requested, MAX_LIMIT) : DEFAULT_LIMIT;
  // Cursor is opaque, untrusted text: passed as a query value (apiClient encodes it
  // via URLSearchParams), never interpolated into markup or composed into a URL.
  return apiClient.request<Page<ReportTemplate>>('/templates', {
    method: 'GET',
    signal: opts.signal,
    query: { type: q.type, cursor: q.cursor ?? undefined, limit },
  });
}

export function getTemplate(id: string, opts: TemplateRequestOptions = {}): Promise<ApiResult<ReportTemplate>> {
  return apiClient.request<ReportTemplate>(`/templates/${encodeURIComponent(id)}`, {
    method: 'GET',
    signal: opts.signal,
  });
}

// async so a failed local guard surfaces as a rejected promise (same failure
// channel as apiClient) instead of a synchronous throw that `.catch` callers miss.
export async function createTemplate(
  dto: TemplateDraft,
  opts: TemplateRequestOptions = {},
): Promise<ApiResult<ReportTemplate>> {
  if (dto.name.trim().length === 0) throw blankNameError();
  validateSchedule(dto.schedule);
  return apiClient.request<ReportTemplate>('/templates', {
    method: 'POST',
    body: dto,
    signal: opts.signal,
  });
}

export async function patchTemplate(
  id: string,
  dto: TemplatePatch,
  opts: TemplateRequestOptions = {},
): Promise<ApiResult<ReportTemplate>> {
  const { expectedVersion, ...body } = dto;
  if (body.name !== undefined && body.name.trim().length === 0) throw blankNameError();
  if (body.schedule !== undefined) validateSchedule(body.schedule);
  const headers =
    typeof expectedVersion === 'number' && Number.isFinite(expectedVersion)
      ? { 'If-Match': `"${expectedVersion}"` }
      : undefined;
  return apiClient.request<ReportTemplate>(`/templates/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body,
    headers,
    signal: opts.signal,
  });
}

export async function setSchedule(
  id: string,
  cfg: ScheduleConfig,
  opts: TemplateRequestOptions = {},
): Promise<ApiResult<ReportTemplate>> {
  validateSchedule(cfg);
  return apiClient.request<ReportTemplate>(`/templates/${encodeURIComponent(id)}/schedule`, {
    method: 'PUT',
    body: cfg,
    signal: opts.signal,
  });
}

export function deleteSchedule(
  id: string,
  opts: TemplateRequestOptions = {},
): Promise<ApiResult<ReportTemplate>> {
  return apiClient.request<ReportTemplate>(`/templates/${encodeURIComponent(id)}/schedule`, {
    method: 'DELETE',
    signal: opts.signal,
  });
}
