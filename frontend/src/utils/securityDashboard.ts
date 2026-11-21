import type { SecurityCenterJob, AnalysisProgressStageStatus } from '@/types';

export interface DashboardStage {
  id: string;
  label: string;
  status: AnalysisProgressStageStatus;
}

// These are presentation groups of the existing pipeline, not a second workflow.
const groups = [
  { id: 'sender', label: 'Unknown sender detection', sources: [] },
  { id: 'text', label: 'Text & OCR analysis', sources: ['file_inspection'] },
  { id: 'content', label: 'File type & content analysis', sources: ['url_detection', 'file_inspection', 'evidence_extraction'] },
  { id: 'evidence', label: 'Cross-checking evidence', sources: ['cross_verification'] },
  { id: 'model', label: 'Local LLM analysis', sources: ['local_llm_analysis', 'consistency_validation'] },
  { id: 'report', label: 'Saving security report', sources: ['report_persistence'] },
] as const;

const pipelineStageIds = new Set<string>(groups.flatMap((group) => [...group.sources]));

export function getDashboardStages(job: SecurityCenterJob | undefined): DashboardStage[] {
  const active = job?.status === 'running';
  return groups.map((group) => {
    let status: AnalysisProgressStageStatus = 'pending';
    if (job && group.id === 'sender') {
      // The server only returns recipient-owned, verified unknown-sender jobs.
      status = 'completed';
    } else if (job) {
      const sources = group.sources.map((id) => job.stages.find((stage) => stage.id === id));
      if (sources.some((stage) => !stage || stage.status === 'unavailable')) status = 'unavailable';
      else if (sources.some((stage) => stage?.status === 'failed')) status = 'failed';
      else if (sources.some((stage) => stage?.status === 'warning')) status = 'warning';
      else if (active && sources.some((stage) => stage?.status === 'waiting')) status = 'waiting';
      else if (active && sources.some((stage) => stage?.status === 'running')) status = 'running';
      else if (sources.every((stage) => stage?.status === 'skipped')) status = 'skipped';
      else if (sources.every((stage) => stage?.status === 'completed' || stage?.status === 'skipped')) status = 'completed';
    }
    return { id: group.id, label: group.label, status };
  });
}

/** Never derive a time or model percentage: only count actual backend stage events. */
export function getDashboardProgress(job: SecurityCenterJob | undefined) {
  if (!job || job.status !== 'running' || job.stages.length !== pipelineStageIds.size ||
    new Set(job.stages.map((stage) => stage.id)).size !== pipelineStageIds.size || job.stages.some(
    (stage) => !pipelineStageIds.has(stage.id) ||
      !['pending', 'running', 'completed', 'warning', 'failed', 'skipped'].includes(stage.status),
  )) return null;
  const completed = job.stages.filter((stage) => stage.status === 'completed').length;
  return { completed, total: job.stages.length, percent: Math.min(99, Math.round(completed / job.stages.length * 100)) };
}

export function uniqueWarnings(values: readonly unknown[]): string[] {
  const seen = new Set<string>();
  return values.filter((value): value is string => {
    if (typeof value !== 'string' || !value.trim()) return false;
    const key = value.trim().toLocaleLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).map((value) => value.trim());
}
