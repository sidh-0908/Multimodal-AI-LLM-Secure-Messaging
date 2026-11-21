import { ApiError, apiRequest } from './api';
import { AccountReadCache, withRequestSignal } from './sharedRequest';

import type {
  ReportsResponse,
  ReportPage,
  SecurityCenterSummary,
  SecurityReport,
} from '@/types';

interface ReportDeletionResponse {
  message: string;
  deleted_count: number;
}

let securityCenterSummaryRequest: {
  token: string;
  promise: Promise<SecurityCenterSummary>;
} | null = null;

let securityCenterSummaryCache: {
  token: string;
  value: SecurityCenterSummary;
  expiresAt: number;
} | null = null;
let summaryRevision = 0;
const reportReads = new AccountReadCache(15_000, 8);

interface ReportPageOptions {
  signal?: AbortSignal;
  force?: boolean;
  search?: string;
  filter?: string;
  limit?: number;
  offset?: number;
  cursor?: string;
}

function reportPageEndpoint(options: ReportPageOptions) {
  const params = new URLSearchParams({ view: 'summary', limit: String(options.limit ?? 40), offset: String(options.offset ?? 0), filter: options.filter ?? 'all' });
  if (options.search?.trim()) params.set('search', options.search.trim());
  if (options.cursor) params.set('cursor', options.cursor);
  return `/reports?${params}`;
}

/** Strict Mode and simultaneous consumers share a read; cancellation is per consumer. */
function readReportData<T>(endpoint: string, signal?: AbortSignal, force = false, validate: (value: T) => T = value => value): Promise<T> {
  // Cache small paginated summaries/IDs; retain large evidence trees only while
  // their request is in flight so revisiting pages cannot accumulate payloads.
  return reportReads.read(endpoint, () => apiRequest<T>(endpoint,
    { method: 'GET', cache: 'no-store', timeoutMs: 15_000 }).then(validate),
  { signal, force, cache: endpoint.startsWith('/reports?') || endpoint === '/reports/ids' });
}

function validateReports(reports: SecurityReport[]): SecurityReport[] {
  if (!Array.isArray(reports) || reports.some((report) => !Number.isSafeInteger(report?.report_id) || report.report_id <= 0)
    || new Set(reports.map((report) => report.report_id)).size !== reports.length) {
    throw new ApiError('The server returned invalid saved reports. Please retry.', 200, 'invalid_response');
  }
  return reports;
}

interface SummaryOptions {
  signal?: AbortSignal;
  force?: boolean;
}

function invalidateSecurityCenterSummaryRequest() {
  securityCenterSummaryRequest = null;
  securityCenterSummaryCache = null;
  summaryRevision += 1;
  reportReads.invalidate();
  window.dispatchEvent(new Event('securechat:reports-changed'));
}

function validateSummary(value: SecurityCenterSummary): SecurityCenterSummary {
  const counts = ['unknown_senders', 'threat_reports', 'threat_messages', 'high_risk_reports', 'high_risk_messages', 'reports', 'unknown_sender_analyses', 'active_job_count'] as const;
  const isCount = (count: unknown): count is number => typeof count === 'number' && Number.isSafeInteger(count) && count >= 0;
  if (!value || counts.some((key) => !Number.isSafeInteger(value[key]) || value[key] < 0) ||
    !Number.isSafeInteger(value.report_retention_days) || value.report_retention_days <= 0 ||
    !Array.isArray(value.recent_activity) || value.recent_activity.some((activity) =>
      !activity || !Number.isSafeInteger(activity.report_id) || (activity.report_id ?? 0) <= 0 ||
      typeof activity.status !== 'string' || typeof activity.occurred_at !== 'string' ||
      !Array.isArray(activity.warnings) || activity.warnings.some((warning) => typeof warning !== 'string'),
    ) || !Array.isArray(value.active_jobs) || value.active_jobs.some((job) =>
      !job || typeof job.job_id !== 'string' || !isCount(job.message_id) || job.message_id <= 0 ||
      !isCount(job.chat_id) || job.chat_id <= 0 || !Array.isArray(job.stages) ||
      job.stages.some((stage) => !stage || typeof stage.id !== 'string' || typeof stage.label !== 'string' || typeof stage.status !== 'string') ||
      !isCount(job.completed_stages) || !isCount(job.total_stages) || job.completed_stages > job.total_stages ||
      (job.progress_percent !== null && (!isCount(job.progress_percent) || job.progress_percent > 100)),
    ) || !Array.isArray(value.trend_buckets) || value.trend_buckets.some((day) =>
      !day || typeof day.date !== 'string' || ['reports', 'threat_messages', 'high_risk_messages', 'unknown_senders'].some((key) => !isCount(day[key as keyof typeof day])),
    )) {
    throw new ApiError('The server returned invalid Security Center data. Please retry.', 200, 'invalid_response');
  }
  return value;
}

export const reportService = {
  getCachedSecurityCenterSummary(): SecurityCenterSummary | undefined {
    return securityCenterSummaryCache?.token === (localStorage.getItem('securechat_token') ?? '')
      && securityCenterSummaryCache.expiresAt > Date.now() ? securityCenterSummaryCache.value : undefined;
  },

  getCachedReportPage(options: ReportPageOptions = {}): ReportPage | undefined {
    return reportReads.peek<ReportPage>(reportPageEndpoint(options));
  },

  getSecurityCenterSummary(options: SummaryOptions = {}): Promise<SecurityCenterSummary> {
    if (options.signal?.aborted) return Promise.reject(new DOMException('Request cancelled.', 'AbortError'));
    const token = localStorage.getItem('securechat_token') ?? '';
    if (securityCenterSummaryRequest?.token === token) {
      if (options.signal) return withRequestSignal(securityCenterSummaryRequest.promise, options.signal);
      return securityCenterSummaryRequest.promise;
    }
    if (!options.force && securityCenterSummaryCache?.token === token && securityCenterSummaryCache.expiresAt > Date.now()) {
      return withRequestSignal(Promise.resolve(securityCenterSummaryCache.value), options.signal);
    }

    const revision = summaryRevision;
    const request = apiRequest<SecurityCenterSummary>(
      '/security-center/summary',
      { method: 'GET', cache: 'no-store', timeoutMs: 8_000 },
    ).then(validateSummary).then((value) => {
      if (revision === summaryRevision && (localStorage.getItem('securechat_token') ?? '') === token) {
        securityCenterSummaryCache = { token, value, expiresAt: Date.now() + (value.active_job_count > 0 ? 3_000 : 30_000) };
      }
      return value;
    });
    const requestEntry = { token, promise: request };
    securityCenterSummaryRequest = requestEntry;

    void request.finally(() => {
      if (securityCenterSummaryRequest === requestEntry) {
        securityCenterSummaryRequest = null;
      }
    }).catch(() => {
      // The caller receives the original rejection and renders its retry state.
    });

    return withRequestSignal(request, options.signal);
  },

  invalidateSecurityCenterSummary: invalidateSecurityCenterSummaryRequest,

  async getReports(options: Pick<SummaryOptions, 'signal'> = {}): Promise<SecurityReport[]> {
    const response = await readReportData<ReportsResponse>('/reports', options.signal);
    return validateReports(response?.reports);
  },

  async getReportPage(options: ReportPageOptions = {}): Promise<ReportPage> {
    return readReportData<ReportPage>(reportPageEndpoint(options), options.signal, options.force, response => {
    validateReports(response?.reports);
    if (!Number.isSafeInteger(response.count) || response.count < response.reports.length
      || !Number.isSafeInteger(response.total_count) || response.total_count < response.count
      || response.next_offset !== null && (!Number.isSafeInteger(response.next_offset) || response.next_offset <= (options.offset ?? 0))
      || response.next_cursor != null && typeof response.next_cursor !== 'string'
      || response.numbering_revision != null && typeof response.numbering_revision !== 'string') {
      throw new ApiError('The server returned invalid report pagination. Please retry.', 200, 'invalid_response');
    }
    return response;
    });
  },

  async getReport(reportId: number, options: Pick<SummaryOptions, 'signal'> = {}): Promise<SecurityReport> {
    if (!Number.isSafeInteger(reportId) || reportId <= 0) throw new ApiError('Invalid report identifier.', 400);
    const report = await readReportData<SecurityReport>(`/reports/${reportId}`, options.signal);
    validateReports([report]);
    if (report.report_id !== reportId) throw new ApiError('The server returned a different report. Please retry.', 200, 'invalid_response');
    return report;
  },

  async getReportIds(options: Pick<SummaryOptions, 'signal' | 'force'> = {}): Promise<Array<{ report_id: number }>> {
    const response = await readReportData<{ report_ids: number[] }>('/reports/ids', options.signal, options.force, response => {
    if (!Array.isArray(response?.report_ids) || response.report_ids.some((id) => !Number.isSafeInteger(id) || id <= 0)
      || new Set(response.report_ids).size !== response.report_ids.length) {
      throw new ApiError('The server returned invalid report identifiers. Please retry.', 200, 'invalid_response');
    }
    return response;
    });
    return response.report_ids.map((report_id) => ({ report_id }));
  },

  async deleteReport(reportId: number): Promise<ReportDeletionResponse> {
    const result = await apiRequest<ReportDeletionResponse>(
      `/reports/${encodeURIComponent(String(reportId))}`,
      { method: 'DELETE' },
    );
    invalidateSecurityCenterSummaryRequest();
    return result;
  },

  async deleteAllReports(): Promise<ReportDeletionResponse> {
    const result = await apiRequest<ReportDeletionResponse>(
      '/reports',
      { method: 'DELETE' },
    );
    invalidateSecurityCenterSummaryRequest();
    return result;
  },
};
