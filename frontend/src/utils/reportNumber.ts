import type { SecurityReport } from '@/types';

type NumberedReport = Pick<SecurityReport, 'report_number'>;
type IdentifiedReport = Pick<SecurityReport, 'report_id' | 'report_number'>;

/** Legacy collection positions remain separate from the permanent report identity. */
export function getReportNumber(report: NumberedReport | null | undefined): number | null {
  const number = report?.report_number;
  return typeof number === 'number' && Number.isSafeInteger(number) && number > 0 ? number : null;
}

export function formatReportNumber(report: NumberedReport | null | undefined): string {
  const number = getReportNumber(report);
  return number === null ? 'Unavailable' : String(number);
}

/** Every user-facing report label uses the same ID as its route and database row. */
export function formatReportLabel(report: Pick<SecurityReport, 'report_id'> | null | undefined): string {
  const id = report?.report_id;
  return typeof id === 'number' && Number.isSafeInteger(id) && id > 0
    ? `Report #${id}`
    : 'Report ID unavailable';
}

/** Keep loaded rows aligned after one deletion while the authoritative page refreshes. */
export function removeReportFromCollection<T extends IdentifiedReport>(reports: readonly T[], deletedReport: IdentifiedReport): T[] {
  const deletedNumber = getReportNumber(deletedReport);
  return reports.filter((report) => report.report_id !== deletedReport.report_id).map((report) => {
    const number = getReportNumber(report);
    return deletedNumber !== null && number !== null && number > deletedNumber
      ? { ...report, report_number: number - 1 }
      : report;
  });
}
