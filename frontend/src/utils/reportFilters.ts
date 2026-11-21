import type { SecurityReport } from '@/types';
import { getReportPresentation, type ReportPresentation } from '@/utils/reportPresentation';

export const REPORT_FILTERS = [
  ['all', 'All Reports'], ['threats', 'Threat Detected'], ['safe', 'No Threat Detected'],
  ['undetermined', 'Unable to Determine'], ['high-risk', 'High Risk'], ['medium-risk', 'Medium Risk'],
  ['low-risk', 'Low Risk'], ['complete', 'Complete Analysis'], ['partial', 'Partially Analyzed'],
] as const;
export type SecurityReportFilter = typeof REPORT_FILTERS[number][0];

export function parseSecurityReportFilter(value: string | null): SecurityReportFilter {
  return REPORT_FILTERS.find(([key]) => key === value)?.[0] ?? 'all';
}

/** Count only the persisted assessment; model suggestions do not establish a threat. */
export function matchesSecurityReportFilter(report: SecurityReport, filter: SecurityReportFilter, view: ReportPresentation = getReportPresentation(report)): boolean {
  switch (filter) {
    case 'threats': return view.outcome === 'Threat Detected';
    case 'safe': return view.outcome === 'No Threat Detected';
    case 'undetermined': return view.outcome === 'Unable to Determine';
    case 'high-risk': return view.outcome === 'Threat Detected' && ['High', 'Critical'].includes(view.risk);
    case 'medium-risk': return view.risk === 'Medium';
    case 'low-risk': return view.risk === 'Low';
    case 'complete': return !view.incomplete && ['complete', 'completed'].includes(view.status);
    case 'partial': return ['partial', 'incomplete', 'completed_with_warnings'].includes(view.status) || view.incomplete && ['complete', 'completed'].includes(view.status);
    default: return true;
  }
}

export function matchesReportSearch(report: SecurityReport, query: string, view = getReportPresentation(report)): boolean {
  const normalized = query.trim().toLocaleLowerCase();
  if (!normalized) return true;
  const values = [report.report_id, report.report_number, report.analysis_id, report.sender_id,
    report.sender_status?.replace(/_/g, ' '), view.filename, view.outcome, view.category, view.risk,
    view.status, view.content, view.explanation];
  return values.some((value) => String(value ?? '').toLocaleLowerCase().includes(normalized));
}
