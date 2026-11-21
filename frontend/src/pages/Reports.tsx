import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { CalendarDays, ChevronDown, Clock3, FileSearch, FileText, Filter, LoaderCircle, RefreshCw, Search, ShieldAlert, ShieldCheck, Trash2, TriangleAlert, X } from 'lucide-react';
import Modal from '@/components/ui/Modal';
import Button from '@/components/ui/Button';
import ReportDetails from '@/components/reports/ReportDetails';
import ConfidenceIndicator from '@/components/analysis/ConfidenceIndicator';
import { confidenceStrength } from '@/utils/confidence';
import ReportsActionsMenu from '@/components/reports/ReportsActionsMenu';
import { useAuth } from '@/context/AuthContext';
import { useToast } from '@/context/ToastContext';
import { reportService } from '@/services/reportService';
import { ApiError } from '@/services/api';
import { formatAnalysisStatus } from '@/utils/analysisDisplay';
import { redactDiagnosticText } from '@/utils/diagnostics';
import { REPORT_FILTERS, parseSecurityReportFilter } from '@/utils/reportFilters';
import { formatReportCreatedAt, formatReportTimestamp, getReportPresentation, type ReportPresentation } from '@/utils/reportPresentation';
import { formatReportLabel, removeReportFromCollection } from '@/utils/reportNumber';
import type { SecurityReport } from '@/types';
import '@/reports.css';

type DeleteConfirmation = { type: 'one'; report: SecurityReport } | { type: 'all' };
type ReportSnapshot = { session: string | null; query: string; records: SecurityReport[]; total: number | null; matches: number; nextOffset: number | null; nextCursor: string | null; numberingRevision: string | null };

export default function Reports() {
  const { token } = useAuth();
  const { addToast } = useToast();
  const navigate = useNavigate();
  const { reportId: reportIdParam } = useParams<{ reportId?: string }>();
  const reportIdParamRef = useRef(reportIdParam);
  reportIdParamRef.current = reportIdParam;
  const [searchParams, setSearchParams] = useSearchParams();
  const reportFilter = parseSecurityReportFilter(searchParams.get('filter'));
  const filterSearch = searchParams.toString() ? `?${searchParams.toString()}` : '';
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const queryKey = JSON.stringify([reportFilter, debouncedSearch]);
  const [snapshot, setSnapshot] = useState<ReportSnapshot>(() => {
    const page = reportService.getCachedReportPage({ filter: reportFilter, search: debouncedSearch });
    return { session: token, query: queryKey, records: page?.reports ?? [], total: page?.total_count ?? null,
      matches: page?.count ?? 0, nextOffset: page?.next_offset ?? null, nextCursor: page?.next_cursor ?? null,
      numberingRevision: page?.numbering_revision ?? null };
  });
  const snapshotRef = useRef(snapshot);
  snapshotRef.current = snapshot;
  const reports = useMemo(() => snapshot.session === token && snapshot.query === queryKey ? snapshot.records : [], [snapshot, token, queryKey]);
  const [loading, setLoading] = useState(snapshot.total === null);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [loadingMore, setLoadingMore] = useState(false);
  const [newReportIds, setNewReportIds] = useState<Set<number>>(new Set());
  const [deleteConfirmation, setDeleteConfirmation] = useState<DeleteConfirmation | null>(null);
  const [deleteError, setDeleteError] = useState('');
  const [deleting, setDeleting] = useState(false);
  const deletionInProgress = useRef<symbol | null>(null);
  const requestController = useRef<AbortController | null>(null);
  const loaded = useRef(snapshot.total !== null);
  const knownIds = useRef<Set<number>>(new Set());
  const mounted = useRef(false);
  const currentToken = useRef(token);
  currentToken.current = token;
  const [detail, setDetail] = useState<{ session: string | null; report: SecurityReport } | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [detailMissing, setDetailMissing] = useState(false);
  const [detailRevision, setDetailRevision] = useState(0);
  const detailController = useRef<AbortController | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search.trim()), search.trim() ? 200 : 0);
    return () => window.clearTimeout(timer);
  }, [search]);

  useEffect(() => {
    mounted.current = true;
    setSearch(''); setDebouncedSearch(''); setDeleteConfirmation(null);
    deletionInProgress.current = null; setDeleting(false); setDeleteError('');
    return () => { mounted.current = false; };
  }, [token]);

  const loadReports = useCallback(async (background = false, append = false, force = false) => {
    if (deletionInProgress.current) return;
    if (requestController.current) return;
    const previous = snapshotRef.current;
    if (append && (previous.session !== token || previous.query !== queryKey || previous.nextOffset === null)) return;
    // Keep an expanded list stable until the user explicitly refreshes it.
    if (background && previous.query === queryKey && previous.records.length > 40) return;
    const controller = new AbortController();
    requestController.current = controller;
    setLoadingMore(append);
    if (loaded.current) setRefreshing(true);
    else setLoading(true);
    setError('');
    try {
      let page = await reportService.getReportPage({ signal: controller.signal, search: debouncedSearch, filter: reportFilter,
        offset: append ? previous.nextOffset ?? 0 : 0, cursor: append ? previous.nextCursor ?? undefined : undefined, force });
      if (controller.signal.aborted || currentToken.current !== token) return;
      let appendPage = append;
      // A deletion, expiry, or arrival can renumber every retained report. Do not
      // combine pages taken from different versions of that collection.
      if (append && previous.numberingRevision !== null && page.numbering_revision != null
        && previous.numberingRevision !== page.numbering_revision) {
        page = await reportService.getReportPage({ signal: controller.signal, search: debouncedSearch, filter: reportFilter });
        appendPage = false;
      }
      const list = page.reports;
      if (controller.signal.aborted || currentToken.current !== token) return;
      if (!appendPage) setNewReportIds(loaded.current ? new Set(list.filter((report) => !knownIds.current.has(report.report_id)).map((report) => report.report_id)) : new Set());
      const records = appendPage ? [...new Map([...previous.records, ...list].map((report) => [report.report_id, report])).values()] : list;
      const numberingRevision = page.numbering_revision ?? null;
      const numberingChanged = previous.numberingRevision !== null && numberingRevision !== null
        && previous.numberingRevision !== numberingRevision;
      knownIds.current = new Set(records.map((report) => report.report_id));
      loaded.current = true;
      setSnapshot({ session: token, query: queryKey, records, total: page.total_count, matches: page.count, nextOffset: page.next_offset, nextCursor: page.next_cursor ?? null, numberingRevision });
      const selectedId = Number(reportIdParamRef.current);
      const selectedRow = records.find((report) => report.report_id === selectedId);
      if (selectedRow) {
        setDetail((current) => current?.session === token && current.report.report_id === selectedId
          ? { ...current, report: { ...current.report, report_number: selectedRow.report_number } }
          : current);
      } else if (numberingChanged && Number.isSafeInteger(selectedId) && selectedId > 0) {
        // A direct link or filtered-out report has no loaded row to reconcile.
        setDetailRevision((revision) => revision + 1);
      }
    } catch (failure) {
      if (!controller.signal.aborted && currentToken.current === token) setError(redactDiagnosticText(failure instanceof Error ? failure.message : 'Reports could not be loaded. Check your connection and retry.'));
    } finally {
      if (requestController.current === controller) requestController.current = null;
      if (!controller.signal.aborted && currentToken.current === token) { setLoading(false); setRefreshing(false); setLoadingMore(false); }
    }
  }, [token, queryKey, debouncedSearch, reportFilter]);
  const loadReportsRef = useRef(loadReports);
  loadReportsRef.current = loadReports;

  useEffect(() => {
    loaded.current = snapshotRef.current.session === token && snapshotRef.current.query === queryKey && snapshotRef.current.total !== null;
    knownIds.current = new Set();
    setNewReportIds(new Set());
    void loadReports();
    const onReportsChanged = () => {
      if (deletionInProgress.current) return;
      requestController.current?.abort(); requestController.current = null;
      void loadReports(true, false, true);
    };
    const onVisible = () => { if (document.visibilityState === 'visible') void loadReports(true); };
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible' && !deletionInProgress.current) void loadReports(true);
    }, 30_000);
    window.addEventListener('securechat:reports-changed', onReportsChanged);
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      requestController.current?.abort();
      requestController.current = null;
      window.clearInterval(timer);
      window.removeEventListener('securechat:reports-changed', onReportsChanged);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [loadReports, queryKey, token]);

  useEffect(() => {
    setDetail(null); setDetailError(''); setDetailMissing(false);
    if (!reportIdParam) { setDetailLoading(false); return; }
    const reportId = Number(reportIdParam);
    if (!/^[1-9]\d*$/.test(reportIdParam) || !Number.isSafeInteger(reportId)) { setDetailMissing(true); setDetailLoading(false); return; }
    const controller = new AbortController();
    detailController.current = controller;
    setDetailLoading(true);
    void reportService.getReport(reportId, { signal: controller.signal }).then((report) => {
      if (!controller.signal.aborted && currentToken.current === token) setDetail({ session: token, report });
    }).catch((failure: unknown) => {
      if (controller.signal.aborted || currentToken.current !== token) return;
      if (failure instanceof ApiError && failure.statusCode === 404) setDetailMissing(true);
      else setDetailError(redactDiagnosticText(failure instanceof Error ? failure.message : 'The saved report could not be loaded.'));
    }).finally(() => {
      if (!controller.signal.aborted && currentToken.current === token) setDetailLoading(false);
    });
    return () => { controller.abort(); if (detailController.current === controller) detailController.current = null; };
  }, [reportIdParam, token, detailRevision]);
  const selectedReport = useMemo(() => {
    if (detail?.session !== token || String(detail.report.report_id) !== reportIdParam) return null;
    const row = reports.find((report) => report.report_id === detail.report.report_id);
    return row ? { ...detail.report, report_number: row.report_number } : detail.report;
  }, [detail, token, reportIdParam, reports]);
  const reportRouteUnavailable = Boolean(reportIdParam && detailMissing);
  const presentations = useMemo(() => new Map(reports.map((report) => [report.report_id, getReportPresentation(report)])), [reports]);
  const reportCountKnown = snapshot.session === token && snapshot.total !== null;
  const totalCount = reportCountKnown ? snapshot.total! : 0;
  const querying = loading || !error && (snapshot.query !== queryKey || snapshot.session !== token);

  const askDelete = (confirmation: DeleteConfirmation) => { setDeleteError(''); setDeleteConfirmation(confirmation); };
  const confirmDelete = async () => {
    if (!deleteConfirmation || deletionInProgress.current) return;
    const confirmation = deleteConfirmation;
    const initiatedToken = token;
    const operation = Symbol('report-deletion');
    const isCurrent = () => mounted.current && currentToken.current === initiatedToken && deletionInProgress.current === operation;
    let reloadAfterDeletion = false;
    deletionInProgress.current = operation; setDeleting(true); setDeleteError('');
    // An older pre-mutation read must never resurrect a deleted report.
    requestController.current?.abort(); requestController.current = null;
    try {
      const result = confirmation.type === 'one' ? await reportService.deleteReport(confirmation.report.report_id) : await reportService.deleteAllReports();
      if (!isCurrent()) return;
      setSnapshot((current) => ({ ...current,
        records: confirmation.type === 'one' ? result.deleted_count > 0
          ? removeReportFromCollection(current.records, confirmation.report)
          : current.records.filter((report) => report.report_id !== confirmation.report.report_id) : [],
        total: current.total === null ? null : Math.max(0, current.total - result.deleted_count),
        matches: confirmation.type === 'all' ? 0 : Math.max(0, current.matches - (current.records.some((report) => report.report_id === confirmation.report.report_id) ? result.deleted_count : 0)),
        nextOffset: null, nextCursor: null,
      }));
      setDetail((current) => {
        if (!current || current.session !== initiatedToken) return current;
        if (confirmation.type === 'all') return null;
        if (result.deleted_count === 0) return current;
        const report = removeReportFromCollection([current.report], confirmation.report)[0];
        return report ? { ...current, report } : null;
      });
      if (confirmation.type === 'all' || reportIdParam === String(confirmation.report.report_id)) navigate(`/reports${filterSearch}`, { replace: true });
      setDeleteConfirmation(null);
      addToast(result.deleted_count === 0 ? 'info' : 'success', result.deleted_count === 0 ? 'There are no reports to delete.' : confirmation.type === 'one' ? 'Security report permanently deleted.' : `${result.deleted_count} security reports permanently deleted.`);
      // Reload authoritative counts and concurrent arrivals after confirmation.
      reloadAfterDeletion = true;
    } catch (failure) {
      if (!isCurrent()) return;
      if (failure instanceof ApiError && failure.statusCode === 404 && confirmation.type === 'one') {
        setDeleteConfirmation(null);
        addToast('info', 'This report was already deleted or expired. The report list has been refreshed.');
        if (reportIdParam === String(confirmation.report.report_id)) navigate(`/reports${filterSearch}`, { replace: true });
        reloadAfterDeletion = true;
      } else {
        setDeleteError(redactDiagnosticText(failure instanceof Error ? failure.message : 'The report could not be deleted. Retry the request.'));
        reloadAfterDeletion = true;
      }
    } finally {
      const current = isCurrent();
      if (deletionInProgress.current === operation) deletionInProgress.current = null;
      if (current) {
        setDeleting(false); setRefreshing(false);
        if (reloadAfterDeletion) void loadReportsRef.current();
      } else if (mounted.current && !deletionInProgress.current) void loadReportsRef.current();
    }
  };

  return <div className="reports-page">
    <header className="reports-header"><ReportCircuits /><div className="reports-heading"><FileText aria-hidden="true" /><div><h1>Reports <span className="reports-count" aria-label={reportCountKnown ? `${totalCount} total reports` : loading ? 'Loading report count' : 'Report count unavailable'}>{reportCountKnown ? totalCount : '—'}</span></h1><p>Retained for 30 days · Each report keeps its original ID</p></div></div>
      <div className="reports-header-actions"><button type="button" className="reports-icon-button" aria-label="Refresh reports" disabled={loading || refreshing || deleting} onClick={() => void loadReports(false, false, true)}><RefreshCw className={refreshing ? 'reports-spinning' : ''} /></button>
        <ReportsActionsMenu disabledRefresh={loading || refreshing || deleting} disabledDelete={!totalCount || deleting} onRefresh={() => void loadReports(false, false, true)} onDeleteAll={() => askDelete({ type: 'all' })} /></div>
    </header>

    <div className="reports-toolbar"><div className="reports-search"><Search aria-hidden="true" /><input type="search" aria-label="Search reports" placeholder="Search reports…" value={search} onChange={(event) => setSearch(event.target.value)} />{search && <button type="button" aria-label="Clear search" onClick={() => setSearch('')}><X /></button>}</div>
      <div className="reports-filter"><Filter aria-hidden="true" /><select aria-label="Filter reports" value={reportFilter} onChange={(event) => { const next = new URLSearchParams(searchParams); if (event.target.value === 'all') next.delete('filter'); else next.set('filter', event.target.value); setSearchParams(next); }}>{REPORT_FILTERS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select><ChevronDown aria-hidden="true" /></div>
    </div>
    <div className="reports-list-status" role="status" aria-live="polite">{refreshing ? <><LoaderCircle className="reports-spinning" />{loadingMore ? 'Loading more reports…' : 'Refreshing saved reports…'}</> : !querying && reportCountKnown ? `${reports.length} shown · ${snapshot.matches} of ${totalCount} reports match · Times shown in IST` : 'Saved analysis results · Times shown in IST'}</div>
    {error && <div className="reports-notice reports-error" role="alert"><TriangleAlert /><div><strong>Reports could not be refreshed</strong><p>{error}</p>{reports.length > 0 && <p>The last loaded reports remain visible.</p>}</div><button type="button" onClick={() => void loadReports(false, false, true)}>Retry</button></div>}
    {reportRouteUnavailable && <div className="reports-notice" role="alert"><FileSearch /><div><strong>Report unavailable</strong><p>This report may have expired or been deleted, or may belong to another account.</p></div><button type="button" onClick={() => navigate(`/reports${filterSearch}`, { replace: true })}>Back to reports</button></div>}

    {querying ? <div className="reports-list" aria-label="Loading reports" aria-busy="true">{[0, 1, 2, 3].map((key) => <div key={key} className="reports-card reports-skeleton"><span /><div><i /><i /><i /></div></div>)}</div>
      : reports.length ? <div className="reports-list" aria-label="Security reports" aria-busy={loadingMore}>{reports.map((report, index) => <ReportCard key={report.report_id} report={report} view={presentations.get(report.report_id)!} fresh={newReportIds.has(report.report_id)} order={index}
        onOpen={() => navigate(`/reports/${report.report_id}${filterSearch}`)} onDelete={() => askDelete({ type: 'one', report })} />)}{snapshot.nextOffset !== null && <button type="button" className="reports-load-more" disabled={refreshing || deleting} onClick={() => void loadReports(false, true)}>{loadingMore ? 'Loading…' : `Show more reports (${Math.max(0, snapshot.matches - reports.length)} remaining)`}</button>}</div>
        : !error && <div className="reports-empty"><FileSearch aria-hidden="true" /><h2>{totalCount ? 'No reports match your search' : 'No security reports yet'}</h2><p>{totalCount ? 'Try a different report number, filename, sender or result.' : 'Saved security analyses of eligible unknown-sender content will appear here.'}</p>{(search || reportFilter !== 'all') && <button type="button" onClick={() => { setSearch(''); const next = new URLSearchParams(searchParams); next.delete('filter'); setSearchParams(next); }}>Clear search and filters</button>}</div>}

    <Modal open={Boolean(reportIdParam) && !reportRouteUnavailable && !deleteConfirmation} onClose={() => navigate(`/reports${filterSearch}`)} title={selectedReport ? `Security ${formatReportLabel(selectedReport)}` : 'Security Report'} size="report" className="reports-dialog" contentClassName="reports-dialog-content">
      {detailLoading && <p role="status" className="report-detail-muted">Loading saved report…</p>}
      {detailError && <div role="alert" className="reports-notice"><p>{detailError}</p><button type="button" onClick={() => setDetailRevision((value) => value + 1)}>Retry</button></div>}
      {selectedReport && <ReportDetails key={selectedReport.report_id} report={selectedReport} onDelete={() => askDelete({ type: 'one', report: selectedReport })}
        onRefresh={(report) => {
          setDetail({ session: token, report });
          setSnapshot((current) => ({ ...current, records: current.records.map((row) => row.report_id === report.report_id ? report : row) }));
        }} />}
    </Modal>
    <Modal open={Boolean(deleteConfirmation)} onClose={() => { if (!deletionInProgress.current) setDeleteConfirmation(null); }} title={deleteConfirmation?.type === 'all' ? 'Delete all reports' : 'Delete security report'} size="sm" footer={<div className="flex justify-end gap-2"><Button variant="secondary" disabled={deleting} onClick={() => setDeleteConfirmation(null)}>Cancel</Button><Button variant="danger" loading={deleting} onClick={() => void confirmDelete()}>Delete {deleteConfirmation?.type === 'all' ? 'all reports' : 'report'}</Button></div>}>
      <p className="text-sm text-slate-300">{deleteConfirmation?.type === 'one' ? `Permanently delete ${formatReportLabel(deleteConfirmation.report)}?` : `Permanently delete all ${totalCount} security reports in your account?`} This removes the saved report. It does not delete shared chat history. This action cannot be undone.</p>
      {deleteError && <p role="alert" className="mt-3 text-sm text-red-300">{deleteError}</p>}
    </Modal>
  </div>;
}

function ReportCard({ report, view, onOpen, onDelete, fresh, order }: { report: SecurityReport; view: ReportPresentation; onOpen: () => void; onDelete: () => void; fresh: boolean; order: number }) {
  const Icon = view.tone === 'threat' ? ShieldAlert : view.tone === 'safe' ? ShieldCheck : TriangleAlert;
  const reportLabel = formatReportLabel(report);
  return <article className={`reports-card reports-tone-${view.tone}${fresh ? ' reports-card-new' : ''}`} data-report-id={report.report_id} data-status={view.status} style={{ '--report-order': Math.min(order, 5) } as CSSProperties}>
    <ReportCircuits /><button type="button" className="reports-card-open" onClick={onOpen} aria-label={`Open ${reportLabel}: ${view.outcome}`} />
    <div className="reports-status-icon" aria-hidden="true"><Icon /></div>
    <div className="reports-card-body"><div className="reports-card-heading"><h2>{reportLabel}</h2><span className="reports-badge reports-outcome">{view.outcome}</span>{view.category && <span className="reports-badge reports-category" title={view.category}>{view.category}</span>}<span className={`reports-badge reports-processing ${view.incomplete ? 'is-limited' : 'is-complete'}`}>{formatAnalysisStatus(view.status)}</span><span className={`reports-badge reports-risk risk-${view.risk.toLowerCase()}`}>{view.risk}</span></div>
      <div className="reports-card-meta"><span>{report.sender_status === 'saved_contact' ? 'Saved Contact' : 'Unknown Sender'}</span><span>Sender ID: {report.sender_id}</span>{view.filename && <span className="reports-file" title={view.filename}><FileText aria-hidden="true" />File: {view.filename}</span>}<span className="reports-date"><CalendarDays aria-hidden="true" />{report.created_at ? `Created ${formatReportCreatedAt(report.created_at)}` : formatReportTimestamp(report.analysis_date, report.analysis_time)}</span></div>
      <div className="reports-confidence-panel"><div><h3>Confidence score</h3><p>{view.confidence.explanation}</p><div className="confidence-evidence-quality"><span>Evidence count: {view.confidence.evidence_count}</span><span>Evidence quality: {view.confidence.evidence_quality}</span><span>Analysis completion: {view.confidence.analysis_completion_status?.replace(/_/g, ' ')}</span></div><small className="confidence-provisional">Provisional methodology-based estimate</small></div><div className="reports-confidence-value"><ConfidenceIndicator assessment={view.confidence} compact /><strong>{confidenceStrength(view.confidence.score)}</strong></div></div>
      <div className="reports-expiry"><Clock3 aria-hidden="true" /><span>Expires: {formatReportTimestamp(report.expires_at)}</span></div><p className="reports-card-summary">{view.explanation}</p>
    </div><button type="button" className="reports-delete reports-icon-button" aria-label={`Delete ${reportLabel}`} onClick={onDelete}><Trash2 /></button>
  </article>;
}

function ReportCircuits() {
  return <svg className="reports-circuits" viewBox="0 0 800 210" preserveAspectRatio="none" aria-hidden="true"><g><path d="M0 180C180 190 180 30 370 80S600 160 800 0M0 185C180 195 185 35 375 85S600 165 800 5M0 190C180 200 190 40 380 90S600 170 800 10M0 195C180 205 195 45 385 95S600 175 800 15M0 200C180 210 200 50 390 100S600 180 800 20M40 210C210 190 240 45 400 100S620 165 800 35" /></g><path className="reports-circuit-current" d="M0 190C180 200 190 40 380 90S600 170 800 10" /><g className="reports-circuit-particles"><circle cx="370" cy="85" r="2" /><circle cx="630" cy="120" r="2.4" /><circle cx="575" cy="133" r="1.5" /><circle cx="695" cy="70" r="1.2" /><circle cx="460" cy="112" r="1.8" /></g></svg>;
}
