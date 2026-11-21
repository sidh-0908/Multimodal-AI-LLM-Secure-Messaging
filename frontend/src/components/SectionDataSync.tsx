import { useEffect } from 'react';
import { useAuth } from '@/context/AuthContext';
import { contactService } from '@/services/contactService';
import { reportService } from '@/services/reportService';
import { realtimeService } from '@/services/realtimeService';

/** Invalidate account snapshots after committed changes, regardless of which
 * page is visible or whether optional report notifications are enabled. */
export default function SectionDataSync() {
  const { token } = useAuth();
  useEffect(() => {
    if (!token) return;
    let connected = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let reportsChanged = false;
    let contactsChanged = false;
    const flush = () => {
      timer = undefined;
      if (localStorage.getItem('securechat_token') !== token) return;
      if (reportsChanged) reportService.invalidateSecurityCenterSummary();
      if (contactsChanged) contactService.invalidateContacts();
      reportsChanged = false;
      contactsChanged = false;
    };
    const unsubscribe = realtimeService.subscribe(event => {
      if (localStorage.getItem('securechat_token') !== token) return;
      if (event.type === 'ready') {
        // Initial reads already reflect current data. A reconnect must repair
        // anything that changed while this authenticated connection was down.
        if (connected) { reportsChanged = true; contactsChanged = true; }
        connected = true;
      } else if (event.type === 'report.changed') reportsChanged = true;
      else if (event.type === 'chat.changed' && event.contact_user_id != null) {
        contactsChanged = true;
        reportsChanged = true;
      }
      if ((reportsChanged || contactsChanged) && timer === undefined) timer = setTimeout(flush, 80);
    });
    return () => { unsubscribe(); clearTimeout(timer); };
  }, [token]);
  return null;
}
