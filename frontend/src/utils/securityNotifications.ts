/** Count only unique persisted reports, never job IDs or inferred count changes. */
export function newReportIds(reports: ReadonlyArray<{ report_id: number | null }>, previousId: number): number[] {
  return [...new Set(reports.map((item) => item.report_id)
    .filter((id): id is number => typeof id === 'number' && Number.isSafeInteger(id) && id > previousId))].sort((a, b) => a - b);
}

export function readReportCursor(userId: number): number {
  try {
    const value = Number(localStorage.getItem(`securechat_report_alert_cursor_${userId}`));
    return Number.isSafeInteger(value) && value > 0 ? value : 0;
  } catch { return 0; }
}

export function writeReportCursor(userId: number, value: number) {
  try { localStorage.setItem(`securechat_report_alert_cursor_${userId}`, String(value)); } catch { /* In-memory cursor still prevents repeats in this tab. */ }
}
