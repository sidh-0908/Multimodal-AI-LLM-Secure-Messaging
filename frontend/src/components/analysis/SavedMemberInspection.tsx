import { formatAnalysisStatus, getSavedMemberInspection } from '@/utils/analysisDisplay';
import { redactDiagnosticText } from '@/utils/diagnostics';

type SavedNode = Record<string, unknown>;
const record = (value: unknown): SavedNode => value && typeof value === 'object' && !Array.isArray(value) ? value as SavedNode : {};

export default function SavedMemberInspection({ node }: { node: SavedNode }) {
  const saved = getSavedMemberInspection(node);
  const filename = String(node.filename ?? record(node.file_info).filename ?? 'Archive member');
  return (
    <div className="mt-3 min-w-0 space-y-3" aria-label={`Saved inspection of ${filename}`}>
      {saved.fields.length > 0 && <dl className="grid min-w-0 gap-1 text-xs">{saved.fields.map(({ label, value }) => (
        <div key={label} className="flex min-w-0 flex-wrap gap-x-2"><dt className="text-slate-500">{label}:</dt><dd className="min-w-0 break-words text-slate-300 [overflow-wrap:anywhere]">{value}</dd></div>
      ))}</dl>}
      {saved.coverageNotes.length > 0 && <ul aria-label="Member inspection coverage" className="space-y-1 text-xs text-slate-400">{saved.coverageNotes.map((note) => <li key={note} className="break-words [overflow-wrap:anywhere]">{redactDiagnosticText(note)}</li>)}</ul>}
      {saved.text && <details className="min-w-0 rounded-lg border border-slate-700/50 p-3">
        <summary className="cursor-pointer text-xs font-medium text-slate-300">Extracted member text</summary>
        <pre tabIndex={0} aria-label={`Extracted text from ${filename}`} className="mt-2 max-h-64 min-w-0 overflow-auto whitespace-pre-wrap break-words text-xs text-slate-300 [overflow-wrap:anywhere]">{saved.text}</pre>
      </details>}
      {saved.findings !== null && <div className="min-w-0 space-y-2 text-xs text-slate-300" aria-label="Saved member findings">
        <p>{saved.findings.length} canonical finding{saved.findings.length === 1 ? '' : 's'} saved for this member.</p>
        {saved.findings.map((finding, index) => <div key={finding.id || index} className="min-w-0 space-y-1 rounded-lg border border-slate-700/50 p-2">
          <p className="break-words font-medium [overflow-wrap:anywhere]">{finding.kind}</p>
          <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere]">{finding.text}</p>
          {finding.location && <p className="break-words text-slate-400 [overflow-wrap:anywhere]">{finding.location}</p>}
          {finding.explanation && <p className="break-words text-slate-400 [overflow-wrap:anywhere]">{finding.explanation}</p>}
        </div>)}
      </div>}
    </div>
  );
}

export function ArchiveMemberDetails({ node, path = '', depth = 0 }: { node: SavedNode; path?: string; depth?: number }) {
  const info = record(node.file_info);
  const security = record(node.security_analysis);
  const filename = String(node.filename ?? info.filename ?? 'Uploaded archive');
  const memberPath = String(node.relative_archive_path ?? (path ? `${path}!/${filename}` : filename));
  const children = Array.isArray(security.members_analyzed) ? security.members_analyzed
    .filter((child): child is SavedNode => Boolean(child) && typeof child === 'object' && !Array.isArray(child)) : [];
  return (
    <details open={depth === 0} className="mt-2 min-w-0 rounded-lg border border-slate-700/50 p-3">
      <summary className="cursor-pointer break-words text-sm text-slate-300 [overflow-wrap:anywhere]">{filename} · {formatAnalysisStatus(node.analysis_status)}</summary>
      <div className="mt-2 min-w-0 space-y-2">
        {depth > 0 && <>
          <p className="break-words text-xs text-slate-400 [overflow-wrap:anywhere]">Archive path: {memberPath}</p>
          {typeof node.extraction_status === 'string' && <p className="text-xs text-slate-400">Extraction status: {formatAnalysisStatus(node.extraction_status)}</p>}
          {[node.message, node.error, record(node.content_extraction).limitation].filter((entry): entry is string => typeof entry === 'string' && Boolean(entry.trim())).map((entry, index) => <p key={index} className="break-words text-xs text-slate-400 [overflow-wrap:anywhere]">{redactDiagnosticText(entry)}</p>)}
          <SavedMemberInspection node={node} />
        </>}
        {children.map((child, index) => <ArchiveMemberDetails key={index} node={record(child)} path={memberPath} depth={depth + 1} />)}
      </div>
    </details>
  );
}
