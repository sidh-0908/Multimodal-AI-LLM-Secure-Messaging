import { useCallback, useEffect, useId, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Bell, ChevronRight, Cpu, Eye, Info, LoaderCircle, LogOut, Moon,
  Palette, Settings as SettingsIcon, Shield, Trash2, UserRound, Users,
} from 'lucide-react';
import Avatar from '@/components/ui/Avatar';
import Button from '@/components/ui/Button';
import Input from '@/components/ui/Input';
import Modal from '@/components/ui/Modal';
import WarningIcon from '@/components/ui/WarningIcon';
import { useAuth } from '@/context/AuthContext';
import { useSettings } from '@/context/SettingsContext';
import { useToast } from '@/context/ToastContext';
import { accountService } from '@/services';
import { applicationService, type ApplicationInfo } from '@/services/applicationService';
import type { AppSettings } from '@/types';
import { redactDiagnosticText } from '@/utils/diagnostics';

import '@/settings-page.css';

type SettingKey = keyof AppSettings;
const settingDescriptions: Record<SettingKey, { title: string; description: string; detail: string }> = {
  aiSecurityProtection: {
    title: 'AI Security Protection', description: 'Automatically analyze eligible unknown-sender content',
    detail: 'This account preference controls automatic analysis of eligible incoming content from unknown senders. Turning it off prevents future automatic scans and cancels queued automatic work. Work already running may finish. Saved-contact conversations remain excluded.',
  },
  unknownSenderScanning: {
    title: 'Unknown Sender Scanning', description: 'Scan content received from unknown senders when protection is enabled',
    detail: 'Unknown-sender scanning requires AI Security Protection to be enabled. Your saved scanning preference is retained while protection is off. The server applies both preferences when scheduling automatic analysis.',
  },
  savedContactAnalysis: {
    title: 'Saved Contact Analysis', description: 'Unavailable: the server protects saved-contact conversations from automatic analysis',
    detail: 'The server always excludes saved-contact conversations from automatic analysis. This control is unavailable and cannot enable analysis of saved contacts.',
  },
  darkMode: {
    title: 'Dark Mode', description: 'Use the dark appearance preference for the application',
    detail: 'Your appearance preference is saved to your account and applies throughout the application, including navigation, conversations, reports and Security Center. Turn Dark Mode off to use the light appearance.',
  },
  notifications: {
    title: 'Security Alerts', description: 'Show in-app notifications when new security reports arrive',
    detail: 'When enabled, new persisted security reports generate in-app alerts while the application is open. Reports are checked while this tab is visible, and repeated checks do not announce the same report again. This setting does not request browser notification permission.',
  },
};

export default function Settings() {
  const { user, token, logout } = useAuth();
  const { settings, hasConfirmedSettings, updateSettings, resetSettings, loading, saving, error, reloadSettings } = useSettings();
  const { addToast } = useToast();
  const navigate = useNavigate();
  const [pendingSetting, setPendingSetting] = useState<SettingKey | null>(null);
  const [selectedSetting, setSelectedSetting] = useState<SettingKey | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deletePassword, setDeletePassword] = useState('');
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [appInfo, setAppInfo] = useState<ApplicationInfo | null>(null);
  const [appLoading, setAppLoading] = useState(true);
  const [appError, setAppError] = useState('');
  const appRequest = useRef<AbortController | null>(null);
  const deleteInFlight = useRef(false);
  const mounted = useRef(false);
  const currentToken = useRef(token);
  currentToken.current = token;

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  const loadApplicationInfo = useCallback(async () => {
    appRequest.current?.abort();
    const controller = new AbortController();
    appRequest.current = controller;
    setAppLoading(true);
    setAppError('');
    try {
      const value = await applicationService.getInfo({ signal: controller.signal });
      if (!controller.signal.aborted) setAppInfo(value);
    } catch (failure) {
      if (!controller.signal.aborted) setAppError(failure instanceof Error ? failure.message : 'Application information is unavailable.');
    } finally {
      if (!controller.signal.aborted) setAppLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadApplicationInfo();
    return () => appRequest.current?.abort();
  }, [loadApplicationInfo, token]);

  const toggleSetting = async (key: SettingKey) => {
    if (saving || loading || key === 'savedContactAnalysis') return;
    const initiatedToken = token;
    setPendingSetting(key);
    try {
      await updateSettings({ [key]: !settings[key] });
    } catch (failure) {
      if (initiatedToken === currentToken.current && !(failure instanceof DOMException && failure.name === 'AbortError')) {
        addToast('error', redactDiagnosticText(failure instanceof Error ? failure.message : 'Could not save this preference. The previous value was restored.'));
      }
    } finally {
      if (initiatedToken === currentToken.current) setPendingSetting(null);
    }
  };

  const handleLogout = () => {
    try {
      logout();
      navigate('/login', { replace: true });
    } catch {
      addToast('error', 'Your active session was cleared, but the browser could not clear its saved sign-in data.');
    }
  };

  const closeDelete = () => {
    if (deleteInFlight.current) return;
    setDeleteOpen(false);
    setDeletePassword('');
    setDeleteError('');
  };

  const handleDelete = async () => {
    if (deleteInFlight.current) return;
    if (!deletePassword) { setDeleteError('Enter your password to confirm account deletion.'); return; }
    const initiatedToken = token;
    const isCurrentSession = () => mounted.current && initiatedToken === currentToken.current;
    deleteInFlight.current = true;
    setDeleting(true);
    setDeleteError('');
    try {
      const result = await accountService.deleteAccount(deletePassword);
      if (!isCurrentSession()) return;
      try { localStorage.removeItem(`securechat_chats_${user?.user_id}`); } catch { /* Server deletion has already succeeded. */ }
      resetSettings();
      try { logout(); } catch { /* The deleted account is invalid server-side; auth state was cleared. */ }
      if ((result.files_removal_pending ?? 0) > 0) addToast('warning', `Your account was deleted; ${result.files_removal_pending} file(s) are pending removal.`);
      else addToast('success', 'Your account was deleted.');
      navigate('/login', { replace: true });
    } catch (failure) {
      if (isCurrentSession()) setDeleteError(redactDiagnosticText(failure instanceof Error ? failure.message : 'Could not delete your account. Please retry.'));
    } finally {
      deleteInFlight.current = false;
      if (isCurrentSession()) setDeleting(false);
    }
  };

  const unavailable = loading || saving || Boolean(error);
  const row = (key: SettingKey, icon: ReactNode, tone: string) => <SettingRow key={key}
    settingKey={key} icon={icon} tone={tone} title={settingDescriptions[key].title} description={settingDescriptions[key].description}
    enabled={key === 'savedContactAnalysis' ? false : settings[key]} loading={loading} known={hasConfirmedSettings || key === 'savedContactAnalysis'}
    saving={saving && pendingSetting === key} disabled={unavailable || key === 'savedContactAnalysis' || (key === 'unknownSenderScanning' && !settings.aiSecurityProtection)}
    note={key === 'savedContactAnalysis' ? 'Always excluded by server policy'
      : !hasConfirmedSettings ? 'Saved preference unavailable'
      : key === 'unknownSenderScanning' && !settings.aiSecurityProtection ? 'Paused while AI Security Protection is off'
        : key === 'darkMode' ? 'Your appearance preference is saved to your account' : 'Saved to your account'}
    onToggle={() => void toggleSetting(key)} onDetails={() => setSelectedSetting(key)} />;

  const infoValue = (key: keyof ApplicationInfo) => appInfo?.[key] || (appLoading ? 'Loading…' : 'Unavailable');

  return <div className="settings-page">
    <div className="settings-page-inner">
      <header className="settings-page-header">
        <CircuitArt />
        <div className="settings-heading-emblem" aria-hidden="true"><SettingsIcon /><span /></div>
        <div><h1>Settings</h1><p>Manage your security and application preferences</p></div>
      </header>

      {error && <div className="settings-error" role="alert"><WarningIcon /><div><p>{redactDiagnosticText(error)}</p><span>{hasConfirmedSettings ? 'The previous saved values are retained. Retry to reconnect to your account preferences.' : 'Your saved preferences are unavailable. Retry to load them from your account.'}</span></div>
        <button type="button" disabled={loading || saving} onClick={() => void reloadSettings()}><LoaderCircle aria-hidden="true" className={loading ? 'settings-is-spinning' : ''} />Retry preferences</button>
      </div>}

      <SettingsPanel title="Security" icon={<Shield />} variant="security" order={0}>
        <div className="settings-security-body">
          <div className="settings-rows">
            {row('aiSecurityProtection', <Cpu />, 'cyan')}
            {row('unknownSenderScanning', <Eye />, 'blue')}
            {row('savedContactAnalysis', <Users />, 'slate')}
          </div>
          <SettingsOrb variant="shield" />
        </div>
        <p className="settings-panel-note"><Info aria-hidden="true" />Protection preferences are saved to your account. The server always excludes saved contacts from automatic analysis.</p>
      </SettingsPanel>

      <SettingsPanel title="Appearance" icon={<Palette />} variant="appearance" order={1}>
        <div className="settings-single-row">{row('darkMode', <Moon />, 'violet')}</div><SettingsOrb variant="moon" />
      </SettingsPanel>

      <SettingsPanel title="Notifications" icon={<Bell />} variant="notifications" order={2}>
        <div className="settings-single-row">{row('notifications', <Bell />, 'amber')}</div><SettingsOrb variant="bell" />
      </SettingsPanel>

      <SettingsPanel title="Account" icon={<UserRound />} variant="account" order={3}>
        <div className="settings-account-body">
          <Avatar name={user?.name || user?.username} id={user?.user_id === undefined ? undefined : String(user.user_id)} size="lg" className="settings-account-avatar" />
          <div className="settings-account-copy"><strong>{user?.name || user?.username || 'User'}</strong><span>Username: {user?.username || 'Unavailable'}</span><span>User ID: {user?.user_id ?? 'Unavailable'}</span></div>
          <div className="settings-account-actions"><button type="button" onClick={handleLogout}><LogOut aria-hidden="true" />Logout</button>
            <button type="button" onClick={() => { setDeleteError(''); setDeletePassword(''); setDeleteOpen(true); }}><Trash2 aria-hidden="true" />Delete account</button></div>
        </div>
      </SettingsPanel>

      <SettingsPanel title="About" icon={<Info />} variant="about" order={4}>
        <div className="settings-about-grid" aria-busy={appLoading}>
          <dl><InfoRow label="Application" value={infoValue('application')} /><InfoRow label="Project" value={infoValue('project')} /><InfoRow label="Version" value={infoValue('version')} /></dl>
          <dl><InfoRow label="AI Model" value={formatModelName(infoValue('model'))} /><InfoRow label="Runtime" value={infoValue('runtime')} /><InfoRow label="AI Type" value={infoValue('ai_type')} /><InfoRow label="Project Type" value={infoValue('project_type')} /></dl>
        </div>
        {appError ? <div className="settings-about-error" role="alert"><span>{redactDiagnosticText(appError)}</span><button type="button" onClick={() => void loadApplicationInfo()} disabled={appLoading}>Retry application information</button></div>
          : <p className="settings-about-note"><Info aria-hidden="true" />This application demonstrates multimodal AI-LLM based security analysis of unknown-sender messages using evidence extraction, cross-evidence verification, multimodal content processing and local LLM reasoning.</p>}
      </SettingsPanel>

      <p className="settings-retention-note">Security reports are retained for 30 days and permanently removed by the backend when they expire.</p>
    </div>

    <Modal open={selectedSetting !== null} onClose={() => setSelectedSetting(null)} title={selectedSetting ? settingDescriptions[selectedSetting].title : undefined} size="md">
      {selectedSetting && <div className="settings-preference-details"><p>{settingDescriptions[selectedSetting].detail}</p>
        <p><strong>{selectedSetting === 'savedContactAnalysis' ? 'Server policy: ' : 'Account preference: '}</strong>{selectedSetting === 'savedContactAnalysis' ? 'Off' : loading ? 'Loading saved value' : !hasConfirmedSettings ? 'Unavailable' : settings[selectedSetting] ? 'On' : 'Off'}</p>
        {hasConfirmedSettings && selectedSetting === 'unknownSenderScanning' && !settings.aiSecurityProtection && <p>Automatic scanning is currently paused because AI Security Protection is off.</p>}
        {saving && <p role="status">Saving the updated preference…</p>}
        {error && <p role="alert">{redactDiagnosticText(error)}</p>}
        <p className="settings-detail-retention">Security reports retain the existing 30-day expiration policy.</p>
      </div>}
    </Modal>

    <Modal open={deleteOpen} onClose={closeDelete} title="Delete account" size="sm" footer={<div className="flex justify-end gap-2">
      <Button variant="secondary" onClick={closeDelete} disabled={deleting}>Cancel</Button>
      <Button variant="danger" icon={<Trash2 className="h-4 w-4" />} loading={deleting} onClick={() => void handleDelete()}>Delete account</Button>
    </div>}>
      <form className="settings-delete-form" onSubmit={(event) => { event.preventDefault(); void handleDelete(); }}>
        <div className="settings-delete-warning"><WarningIcon variant="triangle" /><p>This permanently disables your account and removes your contacts and private reports. Shared chat history remains available to the other person and will show you as Deleted Account.</p></div>
        <Input label="Confirm with your password" type="password" autoComplete="current-password" value={deletePassword} onChange={(event) => setDeletePassword(event.target.value)} disabled={deleting} />
        {deleteError && <p role="alert" className="settings-delete-error">{deleteError}</p>}
      </form>
    </Modal>
  </div>;
}

function SettingRow({ settingKey, icon, tone, title, description, enabled, disabled, known, loading, saving, note, onToggle, onDetails }: {
  settingKey: SettingKey; icon: ReactNode; tone: string; title: string; description: string;
  enabled: boolean; disabled: boolean; known: boolean; loading: boolean; saving: boolean; note: string; onToggle: () => void; onDetails: () => void;
}) {
  const id = useId();
  return <div className={`settings-row ${loading ? 'is-loading' : ''} ${saving ? 'is-saving' : ''}`} data-setting={settingKey} data-tone={tone}>
    <span className="settings-row-icon" aria-hidden="true">{icon}</span>
    <div className="settings-row-copy"><h3 id={`${id}-label`}>{title}</h3><p id={`${id}-description`}>{description}</p>
      <span className="settings-row-save-note" role={saving ? 'status' : undefined}>{loading ? 'Loading saved preference…' : saving ? <><LoaderCircle aria-hidden="true" />Saving preference…</> : note}</span>
    </div>
    {known ? <button type="button" className="settings-switch" role="switch" aria-checked={enabled} aria-labelledby={`${id}-label`} aria-describedby={`${id}-description`}
      aria-busy={loading || saving} disabled={disabled} onClick={onToggle}><span /></button>
      : <span className="settings-switch-unavailable" role="status" aria-label={`${title}: ${loading ? 'Loading saved preference' : 'Saved preference unavailable'}`}>—</span>}
    <button type="button" className="settings-row-details" onClick={onDetails} aria-label={`About ${title}`}><ChevronRight aria-hidden="true" /></button>
  </div>;
}

function SettingsPanel({ title, icon, variant, order, children }: { title: string; icon: ReactNode; variant: string; order: number; children: ReactNode }) {
  const titleId = useId();
  return <section className={`settings-panel settings-panel-${variant}`} aria-labelledby={titleId} style={{ '--settings-order': order } as CSSProperties}>
    <CircuitArt /><header className="settings-panel-heading"><span aria-hidden="true">{icon}</span><h2 id={titleId}>{title}</h2></header>{children}
  </section>;
}

function SettingsOrb({ variant }: { variant: 'shield' | 'moon' | 'bell' }) {
  const gradientId = useId();
  return <div className={`settings-orb settings-orb-${variant}`} aria-hidden="true"><span className="settings-orb-halo" /><span className="settings-orb-ring settings-orb-ring-one" /><span className="settings-orb-ring settings-orb-ring-two" /><span className="settings-orb-ring settings-orb-ring-three" /><span className="settings-orb-ring settings-orb-ring-four" /><span className="settings-orb-particle" />
    {variant === 'shield' ? <div className="settings-shield-art"><svg viewBox="0 0 132 146">
      <defs><linearGradient id={`${gradientId}-edge`} x1="0" y1="0" x2="1" y2="1"><stop stopColor="#94ffff" /><stop offset=".34" stopColor="#02d5fa" /><stop offset=".72" stopColor="#0871b9" /><stop offset="1" stopColor="#00e8ff" /></linearGradient>
        <radialGradient id={`${gradientId}-face`} cx=".38" cy=".3" r=".85"><stop stopColor="#0b92c4" /><stop offset=".45" stopColor="#054d7f" /><stop offset="1" stopColor="#011c39" /></radialGradient></defs>
      <path d="M66 9C50 20 34 26 16 29v43c0 30 20 50 50 65 30-15 50-35 50-65V29C97 26 82 20 66 9Z" fill={`url(#${gradientId}-edge)`} stroke="#1cecff" strokeWidth="1.5" />
      <path d="M66 18C51 29 39 33 24 36v36c0 25 16 43 42 57 26-14 42-32 42-57V36C93 33 79 28 66 18Z" fill={`url(#${gradientId}-face)`} stroke="#36e5ff" strokeWidth="1.5" />
      <path d="M66 29C54 36 44 40 35 42v31c0 18 11 31 31 44 20-13 31-26 31-44V42C85 39 76 35 66 29Z" fill="none" stroke="#00c9f4" strokeOpacity=".45" />
      <path d="M24 36 66 18v111C40 115 24 97 24 72Z" fill="#5fefff" opacity=".08" />
      <path d="m47 72 13 14 28-32" fill="none" stroke="#2df7ff" strokeWidth="8" strokeLinecap="round" strokeLinejoin="round" />
    </svg></div> : variant === 'moon' ? <Moon className="settings-orb-symbol" /> : <Bell className="settings-orb-symbol" />}
  </div>;
}

function CircuitArt() {
  return <svg className="settings-circuit-art" viewBox="0 0 1200 260" preserveAspectRatio="none" aria-hidden="true">
    <g><path d="M10 220C190 220 190 300 360 148S560 36 720 136 880 240 1200 8M10 224C190 224 194 304 364 152S564 40 724 140 884 244 1200 12M10 228C190 228 198 308 368 156S568 44 728 144 888 248 1200 16M10 232C190 232 202 312 372 160S572 48 732 148 892 252 1200 20M100 250C350 260 380 44 600 106S800 210 920 94 1050 60 1200 36" /></g>
    <path className="settings-circuit-stream" d="M10 220C190 220 190 300 360 148S560 36 720 136 880 240 1200 8" />
    <g className="settings-circuit-particles"><circle cx="360" cy="148" r="2.7" /><circle cx="570" cy="78" r="1.8" /><circle cx="720" cy="136" r="2.4" /><circle cx="930" cy="143" r="2.7" /><circle cx="1020" cy="90" r="1.5" /><circle cx="1080" cy="60" r="1.8" /></g>
  </svg>;
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return <div><dt>{label}</dt><dd>{value}</dd></div>;
}

function formatModelName(value: string) {
  const qwen = /^qwen(\d+(?:\.\d+)?):(\d+(?:\.\d+)?)b$/i.exec(value);
  return qwen ? `Qwen${qwen[1]} ${qwen[2]}B` : value;
}
