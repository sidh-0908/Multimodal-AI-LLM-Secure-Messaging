type Data = Record<string, unknown>;
const record = (value: unknown): Data => value && typeof value === 'object' && !Array.isArray(value) ? value as Data : {};
const text = (value: unknown) => typeof value === 'string' ? value : '';
const count = (value: unknown): number | null => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
const observedSeverityOrder = ['Info', 'Low', 'Warning', 'Medium', 'High', 'Critical'];
const observedSeverity = (value: unknown): string | null => {
  const label = text(value).trim().toLowerCase();
  if (label === 'informational' || label === 'info') return 'Info';
  if (label === 'warn' || label === 'warning') return 'Warning';
  return observedSeverityOrder.find((level) => level.toLowerCase() === label) ?? null;
};
const isRecordedLogObservation = (finding: Data): boolean => {
  const scopes = Array.isArray(finding.observation_scopes) ? finding.observation_scopes : [];
  return finding.kind === 'security_log_indicator'
    || text(finding.extraction_method).startsWith('security_log_rules_')
    || finding.observation_scope === 'reported_security_log_signal'
    || scopes.includes('reported_security_log_signal')
    // Historical saved log records sometimes omit their rule/scope metadata.
    || Object.prototype.hasOwnProperty.call(finding, 'recorded_severity');
};

/** Canonical observations and scanner counts remain separate from model claims. */
export function getAnalysisSummary(value: unknown) {
  const analysis = record(value);
  const file = record(analysis.file_analysis);
  const log = record(file.log_analysis);
  const model = record(analysis.llm_analysis);
  const criteria = record(record(analysis.confidence_assessment).criteria);
  const canonical = record(analysis.cross_verification).normalized_evidence;
  const findings = new Map<string, Data>();
  if (Array.isArray(canonical)) for (const item of canonical) {
    const finding = record(item);
    if (typeof finding.id !== 'string' || /^(llm|local_llm|ollama|model)(_|$)/i.test(text(finding.source))
      || /^(llm|local_llm|ollama|model_interpretation)/i.test(text(finding.extraction_method))) continue;
    findings.set(finding.id, finding);
  }
  const severityOrder = ['Low', 'Medium', 'High', 'Critical'];
  const severities = [...findings.values()].map((finding) => severityOrder.find((level) => level.toLowerCase() === text(finding.severity).toLowerCase()));
  const highestSeverity = severities.filter((level): level is string => Boolean(level))
    .sort((a, b) => severityOrder.indexOf(b) - severityOrder.indexOf(a))[0] ?? null;
  const observedSeverities = [...findings.values()].flatMap((finding) => {
    const values = isRecordedLogObservation(finding)
      ? (Array.isArray(finding.recorded_severity) ? finding.recorded_severity : [finding.recorded_severity])
      : [finding.severity];
    return values.map(observedSeverity).filter((level): level is string => Boolean(level));
  });
  const highestObservedSeverity = observedSeverities
    .sort((a, b) => observedSeverityOrder.indexOf(b) - observedSeverityOrder.indexOf(a))[0] ?? null;
  const roots = new Set<string>();
  for (const finding of findings.values()) {
    const provenance = Array.isArray(finding.provenance) && finding.provenance.length ? finding.provenance : [finding];
    for (const entry of provenance) {
      const source = record(entry);
      const rootHash = text(source.container_sha256) || text(source.file_sha256);
      roots.add(rootHash ? `file:${rootHash.toLowerCase()}` : `source:${text(source.source ?? finding.source)}`);
    }
  }
  const sources = Array.isArray(canonical) ? roots.size : count(criteria.independent_source_count);
  const eventCounts = Object.entries(record(log.event_counts)).filter((entry): entry is [string, number] => count(entry[1]) !== null);
  const reason = text(record(analysis.refresh_attempt).error)
    || (Array.isArray(analysis.processing_errors) ? analysis.processing_errors.find((item) => typeof item === 'string') as string : '')
    || text(model.technical_error ?? analysis.technical_error);
  return {
    isLog: Object.keys(log).length > 0,
    deterministicStatus: text(analysis.deterministic_analysis_status ?? log.status) || 'unavailable',
    modelStatus: text(analysis.model_verification_status ?? model.model_verification_status ?? analysis.analysis_status) || 'unavailable',
    uniqueFindings: Array.isArray(canonical) ? findings.size : count(criteria.direct_finding_count),
    parsedEvents: count(log.parsed_event_count), eventCounts,
    highestSeverity: highestSeverity ?? (Array.isArray(canonical) ? null : text(criteria.highest_supported_severity) || null),
    highestObservedSeverity: highestObservedSeverity ?? (Array.isArray(canonical) ? null : observedSeverity(criteria.highest_observed_severity)),
    independentSources: sources,
    corroboration: sources !== null && sources >= 2 && criteria.independent_cross_source_corroboration === true,
    partialReason: reason || '',
  };
}

export function analysisRetryFailure(value: unknown): string | null {
  const analysis = record(value);
  const attempt = record(analysis.refresh_attempt);
  if (attempt.status === 'failed') return text(attempt.error) || 'Retry failed; the saved analysis was preserved.';
  const status = text(analysis.processing_status ?? analysis.analysis_status);
  const model = record(analysis.llm_analysis);
  if (['partial', 'incomplete', 'failed', 'unsupported'].includes(status) || model.analysis_status === 'incomplete') {
    return getAnalysisSummary(value).partialReason || 'Analysis remains incomplete; deterministic findings are retained.';
  }
  return null;
}
