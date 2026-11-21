import { createContext, useContext, useState, useEffect, useSyncExternalStore, type ReactNode } from 'react';
import { useAuth } from '@/context/AuthContext';
import { settingsService } from '@/services/settingsService';
import { SettingsState } from '@/utils/settingsState';
import type { AppSettings } from '@/types';

interface SettingsContextValue {
  settings: AppSettings;
  hasConfirmedSettings: boolean;
  loading: boolean;
  saving: boolean;
  error: string;
  updateSettings: (partial: Partial<AppSettings>) => Promise<void>;
  reloadSettings: () => Promise<void>;
  resetSettings: () => void;
}

const SettingsContext = createContext<SettingsContextValue | undefined>(undefined);

export function SettingsProvider({ children }: { children: ReactNode }) {
  const { token } = useAuth();
  const [store] = useState(() => new SettingsState(settingsService));
  const snapshot = useSyncExternalStore(store.subscribe, store.getSnapshot);
  // Hide the previous account's preferences before the session effect runs.
  const state = store.session === token ? snapshot : store.initialSnapshot;

  useEffect(() => {
    store.connect(token);
    return () => store.disconnect();
  }, [store, token]);

  useEffect(() => {
    const theme = state.settings.darkMode ? 'dark' : 'light';
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
  }, [state.settings.darkMode]);

  return (
    <SettingsContext.Provider value={{ ...state, updateSettings: store.update, reloadSettings: store.reload, resetSettings: store.reset }}>
      {children}
    </SettingsContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useSettings() {
  const context = useContext(SettingsContext);
  if (!context) throw new Error('useSettings must be used within SettingsProvider');
  return context;
}
