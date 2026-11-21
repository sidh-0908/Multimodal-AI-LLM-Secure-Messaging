import { useEffect, useRef } from 'react';
import { useAuth } from '@/context/AuthContext';
import { useSettings } from '@/context/SettingsContext';
import { useToast } from '@/context/ToastContext';
import { reportService } from '@/services/reportService';
import { realtimeService } from '@/services/realtimeService';
import { newReportIds, readReportCursor, writeReportCursor } from '@/utils/securityNotifications';
import type { SecurityReport } from '@/types';

/** One account-scoped report subscription across every authenticated page. */
export default function SecurityReportNotifications() {
  const { user, token } = useAuth();
  const { settings, loading, saving, error } = useSettings();
  const { addToast } = useToast();
  const savingRef = useRef(saving);
  savingRef.current = saving;

  useEffect(() => {
    if (!user || !token || loading || error || !settings.notifications) return;
    const userId = user.user_id;
    let stopped = false;
    let cursor: number | null = null;
    let timer: number | undefined;
    let controller: AbortController | null = null;
    let failures = 0;
    let pendingRefresh = false;

    const publishReports = (reports: Pick<SecurityReport, 'report_id'>[]) => {
      if (stopped || savingRef.current || document.visibilityState === 'hidden') return;
      const previous = Math.max(readReportCursor(userId), cursor ?? 0);
      const ids = newReportIds(reports, previous);
      const latest = ids.reduce((highest, id) => Math.max(highest, id), previous);
      if (cursor === null) {
        // Enabling alerts or signing in establishes a baseline, without replaying old reports.
        cursor = latest;
        writeReportCursor(userId, latest);
        return;
      }
      cursor = latest;
      writeReportCursor(userId, latest);
      if (ids.length) addToast('info', `${ids.length} new security report${ids.length === 1 ? '' : 's'} ready. Open Reports to review the saved result.`);
    };

    const check = async (force = false) => {
      if (stopped || controller || document.visibilityState === 'hidden') return;
      window.clearTimeout(timer);
      const request = new AbortController();
      controller = request;
      let delay = 30_000;
      try {
        // The dashboard activity feed contains only five mutable, time-ordered rows.
        // Alerts need every retained report ID so bursts and refreshed older reports
        // cannot hide a newly persisted result or advance the cursor past it.
        const reports = await reportService.getReportIds({ signal: request.signal, force });
        if (stopped || request.signal.aborted) return;
        if (navigator.locks) await navigator.locks.request(`securechat-report-alerts-${userId}`, () => publishReports(reports));
        else publishReports(reports);
        failures = 0;
        // Committed report events trigger immediate refresh. The slow fallback
        // reconciles expiry/missed events without polling dashboard aggregates.
        delay = realtimeService.isConnected() ? 120_000 : 30_000;
      } catch {
        // Connection state is exposed by the shared health indicator; alerts retry quietly.
        delay = Math.min(15_000 * 2 ** Math.min(failures++, 2), 60_000);
      } finally {
        if (controller === request) controller = null;
        if (!stopped) {
          const refresh = pendingRefresh;
          pendingRefresh = false;
          timer = window.setTimeout(() => void check(refresh), refresh ? 80 : delay);
        }
      }
    };
    const onVisible = () => {
      if (document.visibilityState === 'visible') void check();
      else window.clearTimeout(timer);
    };
    const onReportsChanged = () => {
      if (controller) pendingRefresh = true;
      else void check(true);
    };
    void check();
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('securechat:reports-changed', onReportsChanged);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      controller?.abort();
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('securechat:reports-changed', onReportsChanged);
    };
  }, [user, token, settings.notifications, loading, error, addToast]);

  return null;
}
