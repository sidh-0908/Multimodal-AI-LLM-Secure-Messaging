import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

// Load the real utility dependencies, including alias imports, without a browser.
const modules = new Map();
async function moduleUrl(path) {
  if (modules.has(path)) return modules.get(path);
  const source = await readFile(new URL(`../src/${path}.ts`, import.meta.url), 'utf8');
  let code = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText;
  for (const match of code.matchAll(/from ['"]@\/([^'"]+)['"]/g)) {
    code = code.replaceAll(match[0], `from '${await moduleUrl(match[1])}'`);
  }
  const url = `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
  modules.set(path, url);
  return url;
}
const { getReportPresentation, formatReportCrossMatches, formatReportTimestamp, formatReportCreatedAt } = await import(await moduleUrl('utils/reportPresentation'));
const { matchesSecurityReportFilter, matchesReportSearch, parseSecurityReportFilter } = await import(await moduleUrl('utils/reportFilters'));
const { buildReportHtml } = await import(await moduleUrl('utils/reportExport'));
const { getReportNumber, formatReportLabel, formatReportNumber, removeReportFromCollection } = await import(await moduleUrl('utils/reportNumber'));

const report = (extra = {}) => ({
  report_id: 317, report_number: 2, analysis_id: 29, sender_id: 8, sender_status: 'unknown_sender',
  analysis_date: '2026-10-24', analysis_time: '04:24:17', expires_at: '2026-11-23 04:24:17',
  content_analyzed: '', evidence: [], explanation: 'Saved explanation',
  threat_category: 'Unknown', risk_level: 'Low', analysis_status: 'completed',
  threat_assessment: { outcome: 'No Threat Detected', risk_level: 'Low', recommended_action: 'May Open' },
  ...extra,
});

test('report labels use permanent IDs while collection positions remain separate metadata', () => {
  assert.equal(getReportNumber(report()), 2);
  assert.equal(formatReportLabel(report()), 'Report #317');
  assert.equal(formatReportNumber(report({ report_number: 123 })), '123');
  for (const report_number of [undefined, null, 0, -1, 1.5, '2', NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
    const saved = report({ report_number });
    assert.equal(getReportNumber(saved), null);
    assert.equal(formatReportLabel(saved), 'Report #317');
    assert.equal(formatReportNumber(saved), 'Unavailable');
  }
});

test('invalid or missing report IDs never fall back to collection positions or other record IDs', () => {
  for (const report_id of [undefined, null, 0, -1, 1.5, '317', NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(formatReportLabel(report({ report_id, report_number: 123, message_id: 456, analysis_id: 789 })),
      'Report ID unavailable');
  }
  for (const saved of [undefined, null, {}, { report_number: 123 }]) {
    assert.equal(formatReportLabel(saved), 'Report ID unavailable');
  }
});

test('deleting a report compacts filtered or paged numbers while preserving stable IDs and saved evidence', () => {
  const records = [report({ report_id: 907, report_number: 7, content_analyzed: 'Latest saved evidence' }),
    report({ report_id: 3, report_number: 2, content_analyzed: 'Earlier saved evidence' })];
  const before = structuredClone(records);
  // The deleted report need not be present in the loaded page or filter.
  const compacted = removeReportFromCollection(records, { report_id: 504, report_number: 3 });
  assert.deepEqual(compacted.map(({ report_id, report_number }) => [report_id, report_number]), [[907, 6], [3, 2]]);
  assert.equal(compacted[0].content_analyzed, records[0].content_analyzed);
  assert.equal(compacted[0].threat_assessment, records[0].threat_assessment);
  assert.deepEqual(compacted.map(formatReportLabel), records.map(formatReportLabel));
  assert.deepEqual(records, before);
  const deleted = removeReportFromCollection(records, records[1]);
  assert.deepEqual(deleted.map(({ report_id, report_number }) => [report_id, report_number]), [[907, 6]]);
});

test('collection compaction leaves displayed and exported report identity unchanged', () => {
  const saved = report({ report_id: 907, report_number: 7 });
  const [remaining] = removeReportFromCollection([saved], { report_id: 504, report_number: 3 });
  assert.equal(remaining.report_number, 6);
  assert.equal(formatReportLabel(saved), 'Report #907');
  assert.equal(formatReportLabel(remaining), 'Report #907');
  for (const current of [saved, remaining]) {
    const html = buildReportHtml(current);
    assert.match(html, /Security analysis report #907/);
    assert.match(html, /Report ID: 907/);
    assert.doesNotMatch(html, /Security analysis report #[67]</);
  }
});

test('deletion with an unavailable display number never guesses new collection numbers', () => {
  const records = [report({ report_id: 907, report_number: 7 }), report({ report_id: 504, report_number: undefined })];
  assert.deepEqual(removeReportFromCollection(records, records[1]), [records[0]]);
});

test('missing, partial, failed, and unsupported inspection cannot grant clearance or pass the safe filter', () => {
  for (const analysis_status of [undefined, 'partial', 'failed', 'unsupported', 'completed_with_warnings']) {
    const saved = report({ analysis_status });
    const view = getReportPresentation(saved);
    assert.equal(view.outcome, 'Unable to Determine');
    assert.equal(view.risk, 'Undetermined');
    assert.equal(view.action, 'Do Not Open Until Verified');
    assert.equal(matchesSecurityReportFilter(saved, 'safe'), false);
    assert.equal(matchesSecurityReportFilter(saved, 'undetermined'), true);
  }
});

test('completed reports with file limitations remain incomplete across list, filters, and export', () => {
  const saved = report({ analysis_result: { file_analysis: { analysis_status: 'partial', content_extraction: { status: 'partial', limitation: 'Embedded objects were skipped.' } } } });
  assert.equal(getReportPresentation(saved).incomplete, true);
  assert.equal(matchesSecurityReportFilter(saved, 'complete'), false);
  assert.equal(matchesSecurityReportFilter(saved, 'partial'), true);
  const html = buildReportHtml(saved);
  assert.match(html, />Unable to Determine</);
  assert.match(html, /Embedded objects were skipped/);
  assert.match(html, /Do Not Open Until Verified/);
  assert.doesNotMatch(html, />No Threat Detected</);
});

test('confirmed threats retain their saved risk during partial inspection; model suggestions alone do not establish threats', () => {
  const saved = report({ analysis_status: 'partial', threat_category: 'Phishing', threat_assessment: { outcome: 'Threat Detected', risk_level: 'Medium', recommended_action: 'Do Not Open' } });
  assert.equal(getReportPresentation(saved).outcome, 'Threat Detected');
  assert.equal(matchesSecurityReportFilter(saved, 'threats'), true);
  assert.equal(matchesSecurityReportFilter(saved, 'medium-risk'), true);
  assert.equal(matchesSecurityReportFilter(saved, 'high-risk'), false);
  const suggestion = report({ threat_assessment: undefined, analysis_result: { llm_analysis: { threat_category: 'Phishing', risk_level: 'High' } } });
  assert.equal(getReportPresentation(suggestion).outcome, 'Unable to Determine');
  assert.equal(matchesSecurityReportFilter(suggestion, 'threats'), false);
});

test('partial archive exports never present a clean model opinion as a threat category', () => {
  const saved = report({ analysis_status: 'partial',
    threat_assessment: { outcome: 'Unable to Determine', risk_level: 'Undetermined', recommended_action: 'Cannot Determine Safely' },
    analysis_result: { model_threat_category: 'No Threat Detected',
      llm_analysis: { model_threat_category: 'No Threat Detected' },
      file_analysis: { category: 'archive', analysis_status: 'partial', file_info: { filename: 'document.rar' },
        security_analysis: { archive_format: 'RAR archive', content_inspection: 'metadata_only',
          member_count: 1, members_incomplete_count: 1, message: 'Archive contents were not fully inspected.' } } },
  });
  const html = buildReportHtml(saved);
  assert.match(html, />Unable to Determine</);
  assert.match(html, />Undetermined</);
  assert.match(html, /not fully inspected/);
  assert.doesNotMatch(html, />No Threat Detected</);
  assert.doesNotMatch(html, /Model category \(preliminary\)/);
});

test('archive exports retain measured extraction counts without treating extracted content as inspected or safe', () => {
  const saved = report({ analysis_status: 'completed', analysis_result: {
    llm_analysis: { analysis_status: 'complete', threat_category: 'No Threat Detected' },
    file_analysis: { category: 'archive', analysis_status: 'partial', file_info: { filename: 'documents.7z' },
      security_analysis: { archive_format: '7z', regular_file_members_count: 3,
        members_supported_count: 2, members_extracted_count: 2, members_inspected_count: 1,
        members_unsupported_count: 1, members_incomplete_count: 2,
        total_expanded_bytes: 1250, total_uncompressed_bytes_inspected: 1250,
        total_uncompressed_bytes_available: 1500 } },
  } });
  const html = buildReportHtml(saved);
  for (const text of ['Supported: 2', 'Extracted: 2', 'Inspected: 1 / 3', 'Unsupported: 1', 'Expanded bytes: 1250']) {
    assert.ok(html.includes(text), text);
  }
  assert.equal(getReportPresentation(saved).outcome, 'Unable to Determine');
  assert.equal(matchesSecurityReportFilter(saved, 'safe'), false);
  assert.doesNotMatch(html, />No Threat Detected</);
  assert.doesNotMatch(html, /May Open/);
  const old = structuredClone(saved);
  delete old.analysis_result.file_analysis.security_analysis.members_supported_count;
  delete old.analysis_result.file_analysis.security_analysis.members_extracted_count;
  delete old.analysis_result.file_analysis.security_analysis.total_expanded_bytes;
  const legacyHtml = buildReportHtml(old);
  assert.match(legacyHtml, /Supported: Unavailable/);
  assert.match(legacyHtml, /Extracted: Unavailable/);
  assert.match(legacyHtml, /Expanded bytes: Unavailable/);
});

test('explicit archive inspection failures override stale complete counts in reports, filters and export', () => {
  for (const field of ['analysis_status', 'status']) {
    for (const status of ['partial', 'failed', 'unsupported', 'encrypted_not_inspected', 'timeout']) {
      const saved = report({ analysis_result: { file_analysis: {
        category: 'archive', analysis_status: 'analyzed', file_info: { filename: 'stale.rar' },
        security_analysis: { archive_format: 'rar', regular_file_members_count: 1,
          members_extracted_count: 1, members_inspected_count: 1, members_incomplete_count: 0,
          [field]: status, message: 'The saved member inspection did not complete.' },
      } } });
      const view = getReportPresentation(saved);
      assert.equal(view.incomplete, true, `${field}: ${status}`);
      assert.equal(view.outcome, 'Unable to Determine');
      assert.equal(matchesSecurityReportFilter(saved, 'safe'), false);
      const html = buildReportHtml(saved);
      assert.match(html, /The saved member inspection did not complete/);
      assert.doesNotMatch(html, />No Threat Detected</);
      assert.doesNotMatch(html, /May Open/);
    }
  }
});

test('file metadata and extracted content survive older saved snapshots with empty top-level metadata', () => {
  const saved = report({ report_metadata: {}, analysis_result: {
    report_metadata: { model_name: 'saved-model' },
    file_analysis: { file_info: { filename: 'Archive Review.rtf', size_bytes: 1200 }, content_extraction: { text: 'Full extracted document text' } },
  } });
  const view = getReportPresentation(saved);
  assert.equal(view.filename, 'Archive Review.rtf');
  assert.equal(view.content, 'Full extracted document text');
  assert.equal(view.metadata.model_name, 'saved-model');
  assert.equal(matchesReportSearch(saved, 'archive review'), true);
  assert.equal(matchesReportSearch(saved, 'EXTRACTED document'), true);
  const html = buildReportHtml(saved);
  assert.match(html, /Full extracted document text/);
  assert.match(html, /1,200 bytes/);
  assert.match(html, /saved-model/);
});

test('persisted combined content wins over file-only text and saved evidence supplies a fallback', () => {
  const analysis_result = { file_analysis: { extracted_text: 'File text alone' }, evidence: { message_text: 'Message source', document_text: 'Document source' } };
  assert.equal(getReportPresentation(report({ content_analyzed: 'Combined persisted content', analysis_result })).content, 'Combined persisted content');
  assert.equal(getReportPresentation(report({ analysis_result: { evidence: analysis_result.evidence } })).content, 'Message source\n\nDocument source');
});

test('canonical IDs deduplicate findings and suppress unverified legacy notes from the canonical count', () => {
  const finding = { id: 'canonical-17', source: 'document', kind: 'credential_request', matched_evidence: 'Password requested', extraction_method: 'document_text' };
  const saved = report({ evidence: ['Model note repeated'], analysis_result: { cross_verification: { normalized_evidence: [finding, { ...finding, source: 'url' }] } } });
  assert.equal(getReportPresentation(saved).evidence.length, 1);
  const html = buildReportHtml(saved);
  assert.match(html, /\(1 distinct findings\)/);
  assert.equal((html.match(/canonical-17/g) ?? []).length, 1);
  assert.match(html, /document via document_text/);
  assert.equal(getReportPresentation(report({ evidence: ['Unverified note'], analysis_result: { cross_verification: { normalized_evidence: [] } } })).evidence.length, 0);
});

test('both textual and structured saved cross-source matches remain visible', () => {
  const matches = ['Saved text match', { source_a: 'document', source_b: 'url', match_type: 'credential_request', description: 'A password request matched the URL.' }];
  assert.deepEqual(formatReportCrossMatches(matches), ['Saved text match', 'A password request matched the URL. · document / url · credential request']);
  const html = buildReportHtml(report({ analysis_result: { cross_verification: { cross_evidence_matches: matches } } }));
  assert.match(html, /A password request matched the URL/);
  assert.match(html, /document \/ url/);
});

test('legacy numeric confidence becomes zero available support in presentation and export', () => {
  const saved = report({ confidence_assessment: { score: 99, display: '99%', status: 'scored', method: 'legacy_checklist' } });
  assert.equal(getReportPresentation(saved).confidence.score, 0);
  const html = buildReportHtml(saved);
  assert.match(html, />0%</);
  assert.match(html, /historical score not recorded/);
  assert.doesNotMatch(html, /99%/);
});

test('saved confidence values and their explanation survive presentation and printable export', () => {
  const confidence = { score: 74, method: 'evidence_weighted_classification_v3',
    explanation: 'Inspection findings support the saved classification.', evidence_count: 4,
    evidence_quality: 'Strong', analysis_completion_status: 'completed', components: { applied_ceiling: 80 } };
  const saved = report({ analysis_result: { confidence_assessment: confidence } });
  const view = getReportPresentation(saved);
  assert.equal(view.confidence.score, 74);
  assert.equal(view.confidence.explanation, confidence.explanation);
  const html = buildReportHtml(saved);
  assert.match(html, />74%</);
  assert.match(html, /Inspection findings support the saved classification/);
  assert.match(html, /Evidence count<\/div><div class="value">4</);
  assert.match(html, /Evidence quality<\/div><div class="value">Strong</);
  assert.match(html, /evidence_weighted_classification_v3/);
  assert.match(html, /not a statistically calibrated probability/);
  const aliases = report({ confidence_score: 31, confidence_method: confidence.method,
    confidence_explanation: 'Retrospective estimate from retained evidence.', analysis_result: null });
  assert.equal(getReportPresentation(aliases).confidence.score, 31);
  assert.match(buildReportHtml(aliases), />31%</);
  assert.match(buildReportHtml(aliases), /Retrospective estimate from retained evidence/);
});

test('printable reports keep the opened stable identity and escape untrusted content', () => {
  const unsafe = '<script>window.bad=true</script><img src=x onerror="bad()"> & Unicode सुरक्षित संदेश';
  const html = buildReportHtml(report({ content_analyzed: unsafe, explanation: unsafe, report_metadata: { filename: unsafe } }));
  assert.match(html, /Security analysis report #317/);
  assert.match(html, /Collection position \(may change\): 2/);
  assert.match(html, /Report ID: 317/);
  assert.match(html, /&lt;script&gt;window.bad=true&lt;\/script&gt;/);
  assert.match(html, /सुरक्षित संदेश/);
  assert.doesNotMatch(html, /<script>|<img/);
});

test('report times use IST consistently for SQLite and explicit UTC timestamps', () => {
  assert.equal(formatReportTimestamp('2026-10-24', '04:24:17'), formatReportTimestamp('2026-10-23T22:54:17Z'));
  assert.match(formatReportTimestamp('2026-10-24', '04:24:17'), /24 Oct 2026.*04:24.*IST/);
  assert.equal(formatReportTimestamp('invalid'), 'Unavailable');
  assert.equal(parseSecurityReportFilter('invented-filter'), 'all');
  assert.equal(parseSecurityReportFilter('high-risk'), 'high-risk');
});

test('creation times stored by SQLite in UTC display in IST without shifting explicit zones twice', () => {
  const expected = formatReportTimestamp('2026-10-24', '15:00:00');
  assert.equal(formatReportCreatedAt('2026-10-24 09:30:00'), expected);
  assert.equal(formatReportCreatedAt('2026-10-24T09:30:00Z'), expected);
  assert.equal(formatReportCreatedAt('2026-10-24T15:00:00+05:30'), expected);
  assert.equal(formatReportCreatedAt('invalid'), 'Unavailable');
});
