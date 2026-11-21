import type { AnalysisProgressSnapshot, SecurityReport } from '@/types';
import { analysisRetryFailure } from '@/utils/analysisSummary';
import { chatService } from './chatService';
import { reportService } from './reportService';

/** Retry the source message, then reload this permanent report ID. */
export async function retryReportAnalysis(report: SecurityReport, options: {
  signal?: AbortSignal;
  onProgress?: (snapshot: AnalysisProgressSnapshot) => void;
} = {}) {
  const messageId = report.message_id ?? report.analysis_result?.report_metadata?.message_id;
  if (typeof messageId !== 'number' || !Number.isSafeInteger(messageId) || messageId <= 0) {
    throw new Error('The source message is unavailable for retry. The saved report remains available.');
  }
  const message = await chatService.refreshAnalysis(messageId, options);
  if (message.analysis?.report_id !== report.report_id) {
    throw new Error('The refreshed result does not belong to this report. Reload the report before retrying.');
  }
  reportService.invalidateSecurityCenterSummary();
  const updated = await reportService.getReport(report.report_id, { signal: options.signal });
  return { report: updated, error: analysisRetryFailure(message.analysis) };
}
