import type { AppSettings, SecurityPreferences } from '@/types';
import type { SecurityPreferenceUpdate } from '@/services/settingsService';

interface PreferencesClient {
  getSecurityPreferences: (options?: { signal?: AbortSignal }) => Promise<SecurityPreferences>;
  saveSecurityPreferences: (update: SecurityPreferenceUpdate, options?: { signal?: AbortSignal }) => Promise<SecurityPreferences>;
}

interface Snapshot {
  settings: AppSettings;
  hasConfirmedSettings: boolean;
  loading: boolean;
  saving: boolean;
  error: string;
}

const DEFAULT_SETTINGS: AppSettings = {
  aiSecurityProtection: true,
  unknownSenderScanning: true,
  savedContactAnalysis: false,
  notifications: true,
  darkMode: true,
};

function mapPreferences(value: SecurityPreferences): AppSettings {
  return {
    aiSecurityProtection: value.ai_protection_enabled,
    unknownSenderScanning: value.unknown_sender_scanning_enabled,
    savedContactAnalysis: false,
    notifications: value.security_notifications_enabled,
    darkMode: value.dark_mode_enabled,
  };
}

function cancelled(): DOMException {
  return new DOMException('The account session changed. Request cancelled.', 'AbortError');
}

/** Account-scoped request state; there are no timers or background settings polls. */
export class SettingsState {
  readonly initialSnapshot: Snapshot = { settings: { ...DEFAULT_SETTINGS }, hasConfirmedSettings: false, loading: true, saving: false, error: '' };
  session: string | null = null;
  private snapshot: Snapshot = this.initialSnapshot;
  private listeners = new Set<() => void>();
  private sequence = 0;
  private controller: AbortController | null = null;
  private loaded = false;

  constructor(private readonly client: PreferencesClient) {}

  getSnapshot = (): Snapshot => this.snapshot;

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  private publish(next: Partial<Snapshot>) {
    this.snapshot = { ...this.snapshot, ...next };
    this.listeners.forEach((listener) => listener());
  }

  private cancel() {
    this.sequence += 1;
    this.controller?.abort();
    this.controller = null;
  }

  connect = (session: string | null) => {
    this.cancel();
    this.session = session;
    this.loaded = false;
    this.publish({ ...this.initialSnapshot, settings: { ...DEFAULT_SETTINGS }, loading: Boolean(session) });
    if (session) void this.reload();
  };

  disconnect = () => {
    this.cancel();
    this.session = null;
    this.loaded = false;
  };

  reload = async (): Promise<void> => {
    if (!this.session || this.snapshot.saving) return;
    this.cancel();
    const sequence = this.sequence;
    const controller = new AbortController();
    this.controller = controller;
    this.loaded = false;
    this.publish({ loading: true, error: '' });
    try {
      const value = await this.client.getSecurityPreferences({ signal: controller.signal });
      if (sequence !== this.sequence) return;
      this.loaded = true;
      this.publish({ settings: mapPreferences(value), hasConfirmedSettings: true });
    } catch (failure) {
      if (sequence !== this.sequence) return;
      this.publish({ error: failure instanceof Error ? failure.message : 'Account preferences could not be loaded.' });
    } finally {
      if (sequence === this.sequence) {
        this.controller = null;
        this.publish({ loading: false });
      }
    }
  };

  update = async (partial: Partial<AppSettings>): Promise<void> => {
    if (partial.savedContactAnalysis === true) throw new Error('Saved-contact analysis is disabled by the server privacy policy.');
    const update: SecurityPreferenceUpdate = {};
    if (partial.aiSecurityProtection !== undefined) update.ai_protection_enabled = partial.aiSecurityProtection;
    if (partial.unknownSenderScanning !== undefined) update.unknown_sender_scanning_enabled = partial.unknownSenderScanning;
    if (partial.notifications !== undefined) update.security_notifications_enabled = partial.notifications;
    if (partial.darkMode !== undefined) update.dark_mode_enabled = partial.darkMode;
    if (partial.savedContactAnalysis !== undefined) update.saved_contact_analysis_enabled = false;
    if (!Object.keys(update).length) return;
    if (!this.session || !this.loaded) throw new Error('Load your account preferences before changing them.');
    if (this.snapshot.saving) throw new Error('A preference is still being saved.');
    this.cancel();
    const sequence = this.sequence;
    const controller = new AbortController();
    this.controller = controller;
    const previous = this.snapshot.settings;
    this.publish({ settings: { ...previous, ...partial, savedContactAnalysis: false }, saving: true, error: '' });
    try {
      const value = await this.client.saveSecurityPreferences(update, { signal: controller.signal });
      if (sequence !== this.sequence) throw cancelled();
      this.publish({ settings: mapPreferences(value) });
    } catch (failure) {
      if (sequence !== this.sequence) throw cancelled();
      this.publish({ settings: previous, error: failure instanceof Error ? failure.message : 'Account preferences could not be saved.' });
      throw failure;
    } finally {
      if (sequence === this.sequence) {
        this.controller = null;
        this.publish({ saving: false });
      }
    }
  };

  reset = () => {
    this.cancel();
    this.loaded = false;
    this.publish({ ...this.initialSnapshot, settings: { ...DEFAULT_SETTINGS }, loading: false });
  };
}
