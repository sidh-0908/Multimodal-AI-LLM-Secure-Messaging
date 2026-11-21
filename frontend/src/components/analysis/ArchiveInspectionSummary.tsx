import type { ArchiveInspectionStats } from '@/utils/analysisDisplay';

interface ArchiveInspectionSummaryProps {
  stats: ArchiveInspectionStats | null;
}

function count(value: number | null | undefined): string {
  return value == null ? 'Unavailable' : value.toLocaleString();
}

export default function ArchiveInspectionSummary({ stats }: ArchiveInspectionSummaryProps) {
  if (!stats) return null;

  return (
    <section aria-label="Archive inspection statistics" className="mb-3 rounded-md border border-slate-700/50 bg-slate-950/40 p-3">
      <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-300">
        Archive inspection · {stats.format}
      </h4>
      <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs sm:grid-cols-3">
        <div><dt className="inline text-slate-500">Entries: </dt><dd className="inline text-slate-300">{count(stats.entries)}</dd></div>
        <div><dt className="inline text-slate-500">Directories: </dt><dd className="inline text-slate-300">{count(stats.directories)}</dd></div>
        <div><dt className="inline text-slate-500">File members: </dt><dd className="inline text-slate-300">{count(stats.fileMembers)}</dd></div>
        <div><dt className="inline text-slate-500">Supported: </dt><dd className="inline text-slate-300">{count(stats.supported)}</dd></div>
        <div><dt className="inline text-slate-500">Extracted: </dt><dd className="inline text-slate-300">{count(stats.extracted)}</dd></div>
        <div><dt className="inline text-slate-500">Inspected: </dt><dd className="inline text-slate-300">{count(stats.inspected)} / {count(stats.fileMembers)}</dd></div>
        <div><dt className="inline text-slate-500">Encrypted: </dt><dd className="inline text-slate-300">{count(stats.encrypted)}</dd></div>
        <div><dt className="inline text-slate-500">Unsupported: </dt><dd className="inline text-slate-300">{count(stats.unsupported)}</dd></div>
        <div><dt className="inline text-slate-500">Skipped: </dt><dd className="inline text-slate-300">{count(stats.skipped)}</dd></div>
        <div><dt className="inline text-slate-500">Failed: </dt><dd className="inline text-slate-300">{count(stats.failed)}</dd></div>
        <div><dt className="inline text-slate-500">Incomplete: </dt><dd className="inline text-slate-300">{count(stats.incomplete)}</dd></div>
        <div className="col-span-2 sm:col-span-3"><dt className="inline text-slate-500">Uncompressed bytes: </dt><dd className="inline text-slate-300">{count(stats.bytesInspected)} / {count(stats.bytesAvailable)}</dd></div>
        <div className="col-span-2 sm:col-span-3"><dt className="inline text-slate-500">Expanded bytes: </dt><dd className="inline text-slate-300">{count(stats.bytesExpanded)}</dd></div>
      </dl>
    </section>
  );
}
