import { useCallback, useEffect, useId, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity, Bell, Box, BrainCircuit, Check, ChevronRight, CircleHelp,
  Cpu, Database, FileArchive, FileBarChart, FileImage, FileText, GitBranch, Info,
  Layers, LoaderCircle, LockKeyhole, Mail, Play, RefreshCw, Server, Shield,
  ShieldAlert, ShieldCheck, Users,
} from 'lucide-react';
import AnalysisWarningDetails from '@/components/chat/AnalysisWarningDetails';
import WarningIcon from '@/components/ui/WarningIcon';
import { useHealthCheck } from '@/hooks/useHealthCheck';
import { useSettings } from '@/context/SettingsContext';
import { useToast } from '@/context/ToastContext';
import { reportService } from '@/services';
import type { AppSettings, SecurityCenterActivity, SecurityCenterSummary } from '@/types';
import { formatAnalysisStatus } from '@/utils/analysisDisplay';
import { getDashboardProgress, getDashboardStages, uniqueWarnings } from '@/utils/securityDashboard';

export default function SecurityCenter() {
  const { isConnected, health, checking, recheck } = useHealthCheck(60_000);
  const { settings, hasConfirmedSettings, loading: loadingSettings, saving: savingSettings, error: settingsError, updateSettings, reloadSettings } = useSettings();
  const { addToast } = useToast();
  const [summary, setSummary] = useState<SecurityCenterSummary | null>(() => reportService.getCachedSecurityCenterSummary() ?? null);
  const [loadingSummary, setLoadingSummary] = useState(summary === null);
  const [refreshingSummary, setRefreshingSummary] = useState(false);
  const [summaryError, setSummaryError] = useState('');
  const [selectedJobId, setSelectedJobId] = useState('');
  const requestRef = useRef<AbortController | null>(null);
  const loadedRef = useRef(summary !== null);
  const manualRefreshRef = useRef(false);
  const lastRefreshRef = useRef(0);
  const [visible, setVisible] = useState(() => document.visibilityState === 'visible');

  const loadSummary = useCallback(async (force = false) => {
    if (requestRef.current) return;
    const controller = new AbortController();
    requestRef.current = controller;
    setSummaryError('');
    if (loadedRef.current) setRefreshingSummary(true);
    else setLoadingSummary(true);
    try {
      const result = await reportService.getSecurityCenterSummary({ signal: controller.signal, force });
      if (!controller.signal.aborted) { loadedRef.current = true; setSummary(result); }
    } catch (error) {
      if (!controller.signal.aborted) setSummaryError(error instanceof Error ? error.message : 'Security data could not be loaded.');
    } finally {
      if (requestRef.current === controller) requestRef.current = null;
      if (!controller.signal.aborted) { setLoadingSummary(false); setRefreshingSummary(false); }
    }
  }, []);

  useEffect(() => {
    void loadSummary();
    const onVisibility = () => {
      setVisible(document.visibilityState === 'visible');
      if (document.visibilityState === 'visible') void loadSummary(true);
    };
    const onReportsChanged = () => {
      requestRef.current?.abort();
      requestRef.current = null;
      if (document.visibilityState === 'visible') void loadSummary(true);
    };
    document.addEventListener('visibilitychange', onVisibility);
    window.addEventListener('securechat:reports-changed', onReportsChanged);
    return () => {
      requestRef.current?.abort(); requestRef.current = null;
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('securechat:reports-changed', onReportsChanged);
    };
  }, [loadSummary]);

  const activeCount = summary?.active_job_count ?? summary?.active_jobs?.length ?? 0;
  useEffect(() => {
    if (!visible) return;
    const timer = window.setInterval(() => void loadSummary(true), activeCount > 0 ? 5_000 : 60_000);
    return () => window.clearInterval(timer);
  }, [activeCount, loadSummary, visible]);

  const refreshDashboard = async () => {
    if (manualRefreshRef.current || requestRef.current || Date.now() - lastRefreshRef.current < 1_000) return;
    manualRefreshRef.current = true; lastRefreshRef.current = Date.now();
    try { await Promise.allSettled([loadSummary(true), recheck(), reloadSettings()]); }
    finally { manualRefreshRef.current = false; }
  };
  const savePreference = async (key: keyof AppSettings, value: boolean) => {
    try { await updateSettings({ [key]: value }); addToast('success', 'Protection preference saved.'); }
    catch (error) { addToast('error', error instanceof Error ? error.message : 'Preference could not be saved.'); }
  };

  const backendLabel = !health && checking ? 'Checking backend' : isConnected ? 'Backend Connected' : 'Backend Unavailable';
  const modelLabel = health?.ollama_status === 'available' ? 'Available' : health?.ollama_status === 'model_missing' ? 'Model missing' : health?.ollama_status === 'unavailable' ? 'Unavailable' : checking ? 'Checking' : 'Unknown';
  const model = health?.model || 'qwen3:4b';
  const trends = summary?.trend_buckets ?? [];
  const stats = [
    { label: 'Threats Detected', detail: 'Distinct messages with validated threats', value: summary?.threat_messages, icon: ShieldAlert, tone: 'red', to: '/reports?filter=threats', data: trends.map((day) => day.threat_messages) },
    { label: 'Unknown Senders', detail: 'Distinct sender identities', value: summary?.unknown_senders, icon: Users, tone: 'amber', to: '/unknown', data: summary ? [summary.unknown_senders] : [] },
    { label: 'High-Risk Messages', detail: 'Distinct high or critical messages', value: summary?.high_risk_messages, icon: WarningIcon, tone: 'orange', to: '/reports?filter=high-risk', data: trends.map((day) => day.high_risk_messages) },
    { label: 'Reports', detail: `${summary?.report_retention_days ?? 30}-day retention`, value: summary?.reports, icon: FileBarChart, tone: 'cyan', to: '/reports', data: trends.map((day) => day.reports) },
  ];
  const jobs = summaryError ? [] : (summary?.active_jobs ?? []).filter((job) => job.status === 'queued' || job.status === 'running');
  const job = jobs.find((item) => item.job_id === selectedJobId) ?? jobs.find((item) => item.status === 'running') ?? jobs[0];
  const stages = getDashboardStages(job);
  const progress = getDashboardProgress(job);
  const currentStage = job?.stages.find((stage) => stage.id === job.current_stage_id);
  const waiting = job?.status === 'queued' || currentStage?.status === 'waiting';
  const pipelineStatus = summaryError ? 'Status unavailable' : loadingSummary ? 'Loading pipeline' : !job ? 'No active analysis' : waiting ? 'Waiting for analysis capacity' : job.current_stage || 'Analyzing incoming content';
  const busy = loadingSummary || refreshingSummary || checking;

  return (
    <div className="security-center-page" aria-label="Security Center">
      <div className="security-center-content security-center-enter">
        <header className="sc-header">
          <SecurityArtwork />
          <div className="sc-heading"><ShieldCheck className="sc-title-shield" aria-hidden="true" /><div><h1>Security <span>Center</span></h1><p>AI-powered security monitoring and threat analysis</p></div></div>
          <div className="sc-header-status">
            <div className="sc-header-actions"><span className={`sc-connection ${isConnected ? 'is-online' : 'is-offline'}`} role="status"><StatusDot online={isConnected} pulse={visible && isConnected} />{backendLabel}</span><button className="sc-button" type="button" onClick={() => void refreshDashboard()} disabled={busy} aria-label="Refresh Security Center data and backend health"><RefreshCw className={busy ? 'sc-spin' : ''} aria-hidden="true" />{refreshingSummary || checking ? 'Refreshing' : 'Refresh'}</button></div>
            <div className="sc-model-status"><BrainCircuit aria-hidden="true" /><span>Ollama <strong>({model})</strong></span><span className={`sc-badge ${modelLabel === 'Available' ? 'tone-green' : 'tone-amber'}`}>{modelLabel}</span></div>
          </div>
        </header>
        {summaryError && <div className="sc-error" role="alert"><WarningIcon /><p>{summary ? 'Showing the last received data. ' : ''}{summaryError}</p><button type="button" className="sc-button" disabled={refreshingSummary} onClick={() => void loadSummary(true)}>Retry</button></div>}
        <section className="sc-stats" aria-label="Security summary" aria-busy={loadingSummary}>
          {stats.map((stat) => <Link key={stat.label} to={stat.to} className={`sc-stat sc-panel tone-${stat.tone}`}><stat.icon className="sc-stat-icon" aria-hidden="true" /><div className="sc-stat-copy"><h2>{stat.label}</h2><div className="sc-stat-number" aria-live="polite">{loadingSummary ? <Skeleton className="sc-number-skeleton" /> : <AnimatedNumber value={stat.value} />}</div><p>{stat.detail}</p></div><span className="sc-arrow" aria-hidden="true"><ChevronRight /></span><MiniChart values={stat.data} label={stat.label === 'Unknown Senders' ? 'Current distinct sender count' : 'Daily counts over the past seven days'} /></Link>)}
        </section>
        <section className="sc-panel sc-activity" aria-labelledby="sc-activity-title" aria-busy={loadingSummary}>
          <div className="sc-panel-heading"><div className="sc-heading-label"><Activity className={activeCount && visible && !summaryError ? 'sc-activity-pulse' : ''} aria-hidden="true" /><h2 id="sc-activity-title">Recent Analysis Activity</h2><span className={`sc-live ${summaryError ? 'is-stale' : ''}`}><StatusDot online={!summaryError && !!summary} pulse={visible && activeCount > 0} />{summaryError ? 'Refresh failed' : !visible ? 'Updates paused' : refreshingSummary ? 'Updating' : 'Live updates'}</span></div><div className="sc-activity-actions">{summary?.last_successful_ai_analysis && <p>Last successful local AI analysis: <Timestamp value={summary.last_successful_ai_analysis} /></p>}<Link className="sc-button sc-button-small" to="/reports">View All</Link></div></div>
          {loadingSummary ? <div className="sc-activity-list" aria-label="Loading recent activity">{[0, 1, 2, 3, 4].map((row) => <Skeleton key={row} className="sc-row-skeleton" />)}</div> : !summary?.recent_activity.length ? <div className="sc-empty"><FileBarChart aria-hidden="true" /><p>{summaryError ? 'Recent reports are unavailable.' : 'No retained security reports yet.'}</p><span>Results from incoming unknown-sender analyses appear here.</span></div> : <ul className="sc-activity-list">{summary.recent_activity.map((activity) => <ActivityRow key={`report-${activity.report_id}`} activity={activity} />)}</ul>}
        </section>
        <div className="sc-bottom-grid">
          <section className="sc-panel sc-pipeline" aria-labelledby="sc-pipeline-title">
            <div className="sc-panel-heading"><div className="sc-heading-label"><GitBranch aria-hidden="true" /><h2 id="sc-pipeline-title">Analysis Pipeline</h2></div></div>
            {jobs.length > 1 && <label className="sc-job-select">Active message<select value={job?.job_id ?? ''} onChange={(event) => setSelectedJobId(event.target.value)}>{jobs.map((item) => <option key={item.job_id} value={item.job_id}>Message {item.message_number ?? item.message_id} · {formatAnalysisStatus(item.status)}</option>)}</select><span>{activeCount} active</span></label>}
            <div className="sc-pipeline-body"><ol className="sc-stages">{stages.map((stage) => <li key={stage.id} className={`sc-stage status-${stage.status}`}><span className="sc-stage-symbol">{stage.status === 'completed' ? <Check /> : stage.status === 'running' ? <LoaderCircle className="sc-spin" /> : ['warning', 'failed'].includes(stage.status) ? <WarningIcon /> : stage.status === 'unavailable' ? <CircleHelp /> : <span />}</span><span className="sc-stage-label">{stage.label}{stage.id === 'model' && <small>({model})</small>}</span><span className="sc-stage-status">{!job ? summaryError ? 'Unavailable' : 'Idle' : stage.status === 'waiting' ? 'Waiting' : formatAnalysisStatus(stage.status)}</span></li>)}</ol>
              <div className="sc-pipeline-meter"><div className={`sc-ring ${job?.status === 'running' && progress === null ? 'sc-ring-indeterminate' : ''}`}><svg viewBox="0 0 120 120" aria-hidden="true"><circle className="sc-ring-track" cx="60" cy="60" r="49" /><circle className="sc-ring-fill" cx="60" cy="60" r="49" strokeDasharray="308" strokeDashoffset={progress ? 308 * (1 - progress.percent / 100) : job ? 235 : 308} /></svg><div>{progress ? <><strong>{progress.completed}<span>/{progress.total}</span></strong><span>Stages done</span></> : <><ShieldCheck aria-hidden="true" /><span>{waiting ? job?.status === 'queued' ? 'Queued' : 'Waiting' : job ? 'Analyzing' : summaryError ? 'Unavailable' : 'Standing by'}</span></>}</div></div><p className="sc-current-stage" role="status">{pipelineStatus}</p><p className="sc-stage-detail">{job ? currentStage?.detail || (waiting ? 'Your message remains in the persisted queue.' : 'Inspecting content locally.') : summaryError ? 'Reconnect to retrieve current analysis status.' : 'Unknown-sender analyses will appear here.'}</p>{job && <div className="sc-progress-track" role="progressbar" aria-label="Completed backend stages, not model inference progress" aria-valuemin={0} aria-valuemax={100} {...(progress ? { 'aria-valuenow': progress.percent } : {})}><span className={progress ? '' : 'sc-indeterminate'} style={progress ? { width: `${progress.percent}%` } : undefined} /></div>}{progress && <span className="sc-progress-caption">{progress.percent}% of stages complete</span>}{job && <Link to={`/unknown/${job.chat_id}`} className="sc-text-link">Open conversation <ChevronRight aria-hidden="true" /></Link>}</div>
            </div>
            <Expandable title="Pipeline details" icon={<Info />}><p>The six display groups map to the existing backend workflow. Text/OCR and content inspection share file-inspection events. Local LLM analysis includes consistency validation. The ring counts completed backend stages; it does not estimate inference time.</p>{job ? <ul className="sc-technical-stages">{job.stages.map((stage) => <li key={stage.id}><span>{stage.label}</span><strong>{formatAnalysisStatus(stage.status)}</strong>{stage.detail && <small>{stage.detail}</small>}</li>)}</ul> : <p>No queued or running receiver job was returned.</p>}</Expandable>
          </section>
          <section className="sc-panel sc-engine" aria-labelledby="sc-engine-title">
            <div className="sc-panel-heading"><div className="sc-heading-label"><Cpu aria-hidden="true" /><h2 id="sc-engine-title">AI Engine</h2></div></div>
            <dl className="sc-engine-rows"><EngineRow icon={<Layers />} label="AI Type"><span className="sc-engine-tag">Local / Open-Source</span></EngineRow><EngineRow icon={<Box />} label="Model">{health?.model || (checking ? 'Checking' : 'Unavailable')}</EngineRow><EngineRow icon={<Play />} label="Runtime">Ollama</EngineRow><EngineRow icon={<Server />} label="Backend Status"><HealthValue online={isConnected} label={checking && !health ? 'Checking' : isConnected ? 'Connected' : 'Unavailable'} /></EngineRow><EngineRow icon={<Database />} label="Database"><HealthValue online={health?.database === 'connected'} label={health?.database === 'connected' ? 'Connected' : health?.database === 'unavailable' ? 'Unavailable' : 'Unknown'} /></EngineRow><EngineRow icon={<BrainCircuit />} label="Ollama Service"><HealthValue online={['available', 'model_missing'].includes(health?.ollama_status ?? '')} label={['available', 'model_missing'].includes(health?.ollama_status ?? '') ? 'Connected' : health?.ollama_status === 'unavailable' ? 'Unavailable' : 'Unknown'} /></EngineRow><EngineRow icon={<ShieldCheck />} label="Configured Model"><HealthValue online={health?.ollama_status === 'available'} label={modelLabel} /></EngineRow><EngineRow icon={<Activity />} label="Inference Check"><span className={health?.inference_status === 'failed' ? 'sc-text-red' : ''}>{health?.inference_status === 'ready' ? 'Recently verified' : health?.inference_status === 'failed' ? 'Failed' : 'Not run by health polling'}</span></EngineRow></dl>
            <Expandable title="AI Engine details" icon={<Info />}><p>Model availability checks the configured model in Ollama. Dashboard refresh never starts inference. A reachable service or installed model does not verify a successful analysis.</p>{health?.version && <p>Backend version: {health.version}</p>}<p>Refresh checks backend, database, service, and model availability again.</p></Expandable>
          </section>
          <section className="sc-panel sc-preferences" aria-labelledby="sc-preferences-title" aria-busy={loadingSettings || savingSettings}>
            <div className="sc-panel-heading"><div className="sc-heading-label"><LockKeyhole aria-hidden="true" /><h2 id="sc-preferences-title">Protection Preferences</h2></div><Link className="sc-arrow" to="/settings" aria-label="Open all settings"><ChevronRight /></Link></div>
            <div className="sc-preference-rows"><Preference icon={<ShieldCheck />} label="AI Security Protection" enabled={settings.aiSecurityProtection} known={hasConfirmedSettings} disabled={loadingSettings || savingSettings || !!settingsError} onChange={(value) => void savePreference('aiSecurityProtection', value)} /><Preference icon={<Shield />} label="Unknown Sender Scanning" enabled={settings.unknownSenderScanning} known={hasConfirmedSettings} disabled={loadingSettings || savingSettings || !!settingsError || !settings.aiSecurityProtection} onChange={(value) => void savePreference('unknownSenderScanning', value)} /><Preference icon={<LockKeyhole />} label="Saved Contact Analysis" enabled={false} disabled description="Unavailable: saved-contact conversations are excluded by server policy." /><Preference icon={<Bell />} label="Security Notifications" enabled={settings.notifications} known={hasConfirmedSettings} disabled={loadingSettings || savingSettings || !!settingsError} onChange={(value) => void savePreference('notifications', value)} /></div>
            {settingsError ? <div className="sc-settings-error" role="alert"><p>{settingsError}</p><button className="sc-text-link" type="button" disabled={loadingSettings} onClick={() => void reloadSettings()}>Retry preferences</button></div> : <p className="sc-save-status" role="status">{loadingSettings ? 'Loading saved preferences…' : savingSettings ? 'Saving preference…' : 'Preferences saved to your account'}</p>}
            <div className="sc-policy-note"><Info aria-hidden="true" /><p>Automatic analysis applies to incoming unknown senders only. Saved-contact conversations stay excluded by server policy.</p></div>
          </section>
        </div>
        <Expandable title="Detection summary & counting rules" icon={<ShieldAlert />} className="sc-counting-details"><dl className="sc-summary-counts"><EngineRow label="Threat messages">{summary?.threat_messages ?? 'Unavailable'}</EngineRow><EngineRow label="Threat reports">{summary?.threat_reports ?? 'Unavailable'}</EngineRow><EngineRow label="High-risk messages">{summary?.high_risk_messages ?? 'Unavailable'}</EngineRow><EngineRow label="Retained reports">{summary?.reports ?? 'Unavailable'}</EngineRow></dl><p>Threat and high-risk cards count distinct message identities across retained reports. Re-analysis can create multiple report snapshots for a message. Unknown Senders counts distinct identities currently represented in Unknown. Report totals include historical retained snapshots.</p></Expandable>
      </div>
    </div>
  );
}

function ActivityRow({ activity }: { activity: SecurityCenterActivity }) {
  const failed = ['failed', 'timeout'].includes(activity.status);
  const limited = ['partial', 'unsupported', 'completed_with_warnings'].includes(activity.status);
  const tone = failed ? 'red' : limited ? 'amber' : activity.status === 'completed' ? 'green' : 'muted';
  const name = activity.filename || activity.content_analyzed || 'Message content';
  const explanation = activity.explanation?.trim() || (activity.summary !== activity.threat_outcome ? activity.summary : '');
  const Icon = /\.(zip|rar|7z|tar|gz)\b/i.test(name) ? FileArchive : /\.(png|jpe?g|gif|webp|bmp)\b/i.test(name) ? FileImage : /\.(eml|msg)\b/i.test(name) ? Mail : FileText;
  const warnings = uniqueWarnings([...(activity.warnings ?? []), activity.error]);
  return <li className={`sc-activity-row security-center-activity-row tone-${tone}`}><Icon className="sc-file-icon" aria-hidden="true" /><span className={`sc-badge tone-${tone}`}>{formatAnalysisStatus(activity.status)}</span><Timestamp value={activity.occurred_at} /><div className="sc-activity-copy"><h3>{name}</h3><p><strong className={activity.threat_outcome === 'Threat Detected' ? 'sc-threat-outcome' : activity.threat_outcome === 'No Threat Detected' ? 'sc-safe-outcome' : ''}>{activity.threat_outcome === 'Threat Detected' ? `${activity.threat_category || 'Threat Detected'} · ${activity.risk_level || 'Risk unavailable'}` : activity.threat_outcome || 'Assessment unavailable'}</strong>{explanation && ` — ${explanation}`}</p></div>{warnings.length > 0 && <div className="sc-warning-icons"><AnalysisWarningDetails label={`Report ${activity.report_id ?? 'analysis'} limitations (${warnings.length})`} detail={warnings.join('\n\n')} failed={failed} /></div>}{activity.report_id != null ? <Link to={`/reports/${activity.report_id}`} className="sc-button sc-button-small sc-report-link" aria-label={`View report ${activity.report_id} for ${name}`}>View report <ChevronRight aria-hidden="true" /></Link> : <span className="sc-report-unavailable">Report unavailable</span>}</li>;
}

function AnimatedNumber({ value }: { value: number | undefined }) {
  const [display, setDisplay] = useState(value);
  const previous = useRef(value);
  useEffect(() => {
    const startValue = previous.current; previous.current = value;
    if (value === undefined || startValue === undefined || window.matchMedia('(prefers-reduced-motion: reduce)').matches) { setDisplay(value); return; }
    let frame = 0; const start = performance.now();
    const tick = (now: number) => { const fraction = Math.min(1, (now - start) / 380); setDisplay(Math.round(startValue + (value - startValue) * (1 - (1 - fraction) ** 3))); if (fraction < 1) frame = requestAnimationFrame(tick); };
    frame = requestAnimationFrame(tick); return () => cancelAnimationFrame(frame);
  }, [value]);
  return <span className="security-center-stat-value">{display?.toLocaleString() ?? '—'}</span>;
}
function MiniChart({ values, label }: { values: number[]; label: string }) {
  const max = Math.max(1, ...values);
  return <div className="sc-mini-chart" role="img" aria-label={`${label}: ${values.join(', ') || 'unavailable'}`}>{values.map((value, index) => <span key={index} className="sc-mini-bar" style={{ height: `${value > 0 ? Math.max(8, value / max * 100) : 2}%`, '--bar-delay': `${index * 55}ms` } as CSSProperties} />)}</div>;
}
function Preference({ icon, label, enabled, disabled, known = true, description, onChange }: { icon: ReactNode; label: string; enabled: boolean; disabled?: boolean; known?: boolean; description?: string; onChange?: (value: boolean) => void }) {
  const id = useId();
  return <div className="sc-preference"><span className="sc-preference-icon" aria-hidden="true">{icon}</span><span id={id}>{label}</span>{known ? <button type="button" role="switch" aria-checked={enabled} aria-labelledby={id} aria-describedby={description ? `${id}-description` : undefined} disabled={disabled} className={`sc-switch ${enabled ? 'is-on' : ''}`} onClick={() => onChange?.(!enabled)}><span /></button> : <span className="sc-switch sc-preference-unavailable" role="status" aria-label={`${label}: Saved preference unavailable`}>—</span>}{description && <span id={`${id}-description`} className="sr-only">{description}</span>}</div>;
}
function EngineRow({ icon, label, children }: { icon?: ReactNode; label: string; children: ReactNode }) { return <div className="sc-engine-row"><dt>{icon && <span aria-hidden="true">{icon}</span>}{label}</dt><dd>{children}</dd></div>; }
function HealthValue({ online, label }: { online: boolean; label: string }) { return <span className={`sc-health-value ${online ? 'is-online' : 'is-unknown'}`}><StatusDot online={online} />{label}</span>; }
function StatusDot({ online, pulse }: { online: boolean; pulse?: boolean }) { return <span aria-hidden="true" className={`sc-status-dot ${online ? 'is-online' : ''} ${pulse ? 'security-center-status-dot-online' : ''}`} />; }
function Timestamp({ value }: { value: string }) { return <time dateTime={value.replace(' ', 'T')}>{value}</time>; }
function Skeleton({ className }: { className: string }) { return <span className={`sc-skeleton ${className}`} aria-label="Loading" />; }
function Expandable({ title, icon, children, className = '' }: { title: string; icon: ReactNode; children: ReactNode; className?: string }) {
  const [open, setOpen] = useState(false); const id = useId();
  return <div className={`sc-expandable ${open ? 'is-open' : ''} ${className}`}><button type="button" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>{icon}<span>{title}</span><ChevronRight /></button><div className="sc-expand-grid"><div id={id} className="sc-expand-content" aria-hidden={!open}>{children}</div></div></div>;
}
function SecurityArtwork() {
  const id = useId().replace(/:/g, '');
  return <svg className="sc-security-art" viewBox="0 0 650 180" fill="none" aria-hidden="true">
    <defs><radialGradient id={`${id}-globe`}><stop stopColor="#003b62" stopOpacity=".55" /><stop offset="1" stopColor="#00162f" stopOpacity=".2" /></radialGradient><linearGradient id={`${id}-shield`} x1="385" y1="40" x2="440" y2="135" gradientUnits="userSpaceOnUse"><stop stopColor="#02f3dc" /><stop offset="1" stopColor="#1475ff" /></linearGradient><filter id={`${id}-glow`} x="-100%" y="-100%" width="300%" height="300%"><feGaussianBlur stdDeviation="3" /></filter></defs>
    <g stroke="#00ceef" strokeOpacity=".32"><ellipse cx="342" cy="124" rx="251" ry="41" transform="rotate(-12 342 124)" /><ellipse cx="341" cy="126" rx="264" ry="57" transform="rotate(17 341 126)" /><path d="M20 146Q68-33 166 92T355 51T625 101" /><path d="M67 112Q235-61 425 84T614 34" stroke="#9781ff" /></g>
    <g transform="translate(210 4)"><circle cx="131" cy="123" r="113" fill={`url(#${id}-globe)`} stroke="#00d9ff" strokeOpacity=".75" /><ellipse cx="131" cy="123" rx="74" ry="113" stroke="#00d9ff" strokeOpacity=".32" /><ellipse cx="131" cy="123" rx="32" ry="113" stroke="#00d9ff" strokeOpacity=".3" /><ellipse cx="131" cy="123" rx="111" ry="45" stroke="#00d9ff" strokeOpacity=".32" /><ellipse cx="131" cy="123" rx="101" ry="79" stroke="#00d9ff" strokeOpacity=".24" /><path d="M19 123H244M131 10V236M38 60L223 186M41 184L220 58" stroke="#00d9ff" strokeOpacity=".17" /><path d="M82 24L60 44 68 58 47 72 54 88 83 91 95 112 84 129 93 153 112 181 125 171 130 147 147 121 140 99 118 92 101 69 112 53 104 38ZM162 26L177 44 166 61 181 77 211 73 219 91 196 109 180 103 166 121 147 116 151 93 140 72 149 53Z" fill="#00c6ed" fillOpacity=".12" stroke="#00d9ff" strokeOpacity=".55" strokeDasharray="2 2" /></g>
    <g className="sc-art-shield"><path d="M411 40L441 52V79C441 105 411 123 411 123S381 105 381 79V52L411 40Z" fill="#004a76" fillOpacity=".8" stroke={`url(#${id}-shield)`} strokeWidth="3" /><path d="M411 52L430 60V79C430 94 411 108 411 108S392 94 392 79V60L411 52Z" stroke="#00e6ff" strokeOpacity=".75" strokeWidth="2" /><path d="M403 78L409 84 420 71" stroke="#00f1df" strokeWidth="3.5" strokeLinecap="round" strokeLinejoin="round" /></g>
    {[{ x: 91, y: 44, c: '#00edff' }, { x: 148, y: 76, c: '#02dcff' }, { x: 213, y: 28, c: '#ce77ff' }, { x: 485, y: 59, c: '#ffae42' }, { x: 560, y: 43, c: '#00dcff' }].map((dot, index) => <g key={dot.x} style={{ '--node-delay': `${index * 350}ms` } as CSSProperties} className="sc-art-node"><circle cx={dot.x} cy={dot.y} r="8" fill={dot.c} opacity=".45" filter={`url(#${id}-glow)`} /><circle cx={dot.x} cy={dot.y} r="3" fill={dot.c} /></g>)}
  </svg>;
}
