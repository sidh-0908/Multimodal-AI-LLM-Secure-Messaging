"""Persist small report-list projections without copying or changing saved evidence."""

import json
import re
import base64

from ai_engine.confidence import ensure_result_confidence, validate_confidence_assessment
from ai_engine.assessment import is_completed_document_inspection
from backend.database import is_historical_confidence

REPORT_SUMMARY_POLICY_VERSION = "6"
SQLITE_MAX_INTEGER = 9223372036854775807


def _record(value):
    return value if isinstance(value, dict) else {}


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def _strings(value):
    return [item.strip() for item in value if isinstance(item, str) and item.strip()] if isinstance(value, list) else []


def _coalesce(value, fallback):
    return fallback if value is None else value


def _saved(row):
    try:
        return _record(json.loads(row["analysis_result"]))
    except (TypeError, ValueError):
        return {}


def build_report_summary(row):
    """Match the card's completeness rules, retaining only its displayed fields.

    Full evidence, source text and recursive file trees stay in reports and are
    returned by the detail endpoint. Search retains the complete saved text in
    the separate index, so truncating a card does not narrow search results.
    """
    saved = _saved(row)
    file = _record(saved.get("file_analysis"))
    security = _record(file.get("security_analysis"))
    extraction = _record(file.get("content_extraction"))
    file_info = _record(file.get("file_info"))
    metadata = _record(saved.get("report_metadata"))
    evidence = _record(saved.get("evidence"))
    assessment = _record(saved.get("threat_assessment"))
    llm = _record(saved.get("llm_analysis"))
    status = _text(saved.get("analysis_status")).lower() or "failed"
    accounting = _record(security.get("archive_accounting"))
    archive = file.get("category") == "archive" or isinstance(security.get("archive_format"), str) or isinstance(security.get("archive_accounting"), dict)
    archive_counts = [security.get("members_incomplete_count"), _coalesce(security.get("members_encrypted_count"), accounting.get("encrypted")),
                      _coalesce(security.get("members_unsupported_count"), accounting.get("unsupported")), _coalesce(accounting.get("skipped"), security.get("members_skipped_count")),
                      _coalesce(security.get("members_failed_count"), accounting.get("failed"))]
    file_limited = bool(re.search(r"partial|unsupported|failed|incomplete|unknown|warning|timeout|encrypted", " ".join(
        _text(value) for value in [file.get("analysis_status"), security.get("analysis_status"),
                                   security.get("status"), extraction.get("status")]), re.I))
    file_limited = file_limited or archive and any(isinstance(count, (int, float)) and count > 0 for count in archive_counts)
    archive_members = _coalesce(security.get("regular_file_members_count"), security.get("members_discovered_count"))
    archive_coverage_incomplete = (isinstance(archive_members, (int, float)) and archive_members >= 0
        and any(isinstance(count, (int, float)) and 0 <= count < archive_members
                for count in (security.get("members_inspected_count"), security.get("members_extracted_count"))))
    file_limited = file_limited or archive and (archive_coverage_incomplete
        or security.get("member_count_known") is False
        or security.get("container_password_required") is True
        or security.get("content_inspection") == "metadata_only")
    warnings = []
    for field in (saved.get("processing_warnings"), saved.get("analysis_limitations"), saved.get("processing_errors"), _record(saved.get("consistency_check")).get("warnings")):
        warnings.extend(_strings(field))
    warnings.extend(filter(None, [_text(file.get("error")), _text(saved.get("technical_error")),
        _text(extraction.get("limitation")) if file_limited else "", _text(security.get("message")) if file_limited else ""]))
    warnings = list(dict.fromkeys(warnings))
    incomplete = status not in {"completed", "complete"} or file_limited or bool(warnings)
    if is_completed_document_inspection(saved) and not file_limited:
        incomplete = False
    # The response normalizer also rejects a safe root status contradicted by
    # failed/unsupported model or file state. Apply the same protection here.
    processing_failed = (file.get("analysis_status") in {"unsupported", "unsupported_or_corrupt", "failed", "partial"}
        or llm.get("analysis_status") in {"failed", "incomplete"})
    outcome = assessment.get("outcome")
    outcome = "Threat Detected" if outcome == "Threat Detected" else "No Threat Detected" if outcome == "No Threat Detected" and not incomplete and not processing_failed else "Unable to Determine"
    risk = assessment.get("risk_level") or "Undetermined" if outcome != "Unable to Determine" else "Undetermined"
    canonical_assessment = dict(assessment)
    canonical_assessment.update(outcome=outcome, risk_level=risk)
    confidence_context = {**saved, "threat_assessment": canonical_assessment}
    ensure_result_confidence(confidence_context, historical=is_historical_confidence(saved))
    confidence = confidence_context["confidence_assessment"]
    validate_confidence_assessment(confidence)
    filename = next((value for value in [_text(metadata.get("filename")), _text(file_info.get("filename")), _text(file.get("filename")), _text(file.get("file_name"))] if value), "")
    content = next((value for value in [_text(row["content_analyzed"]), _text(extraction.get("extracted_text")), _text(extraction.get("text")), _text(file.get("extracted_text")), _text(_record(saved.get("extracted_evidence")).get("extracted_text"))] if value), "")
    if not content:
        content = "\n\n".join(_text(evidence.get(key)) for key in ["message_text", "image_text", "pdf_text", "document_text", "spreadsheet_text", "presentation_text"] if _text(evidence.get(key)))
    explanation = row["explanation"] or _text(assessment.get("explanation"))
    # Keep archive accounting used by the shared presentation helper, without
    # attaching member payloads, nested evidence or parser output to every card.
    small_security = {key: value for key, value in security.items() if key in {
        "status", "analysis_status", "message", "archive_format", "analysis_type", "archive_accounting", "archive_entry_count", "member_count", "directory_count",
        "container_password_required", "member_encryption_status_known", "member_count_known", "content_inspection",
        "regular_file_members_count", "members_discovered_count", "members_inspected_count", "members_incomplete_count", "members_encrypted_count",
        "members_supported_count", "members_extracted_count", "total_expanded_bytes",
        "members_unsupported_count", "members_skipped_count", "members_failed_count", "total_uncompressed_bytes_inspected", "total_uncompressed_bytes_available"}}
    extraction_fields = {"status", "limitation", "text_extraction_status", "ocr_status", "configured_inspection_complete",
        "inspection_scope", "coverage_notes", "character_truncated"}
    extraction_details = _record(file.get("content_extraction_details")) or _record(extraction.get("details"))
    small_extraction = {key: value for key, value in extraction.items() if key in extraction_fields}
    small_details = {key: value for key, value in extraction_details.items() if key in extraction_fields}
    small_file = {"analysis_status": file.get("analysis_status"), "category": file.get("category"), "error": file.get("error"),
        "security_analysis": small_security, "content_extraction": small_extraction,
        "content_extraction_status": file.get("content_extraction_status"), "content_extraction_details": small_details}
    model_status = saved.get("model_verification_status") or llm.get("model_verification_status")
    small_model = {"analysis_status": llm.get("analysis_status"), "model_verification_status": model_status}
    category = (_text(row["threat_category"]) or _text(llm.get("threat_category"))) if outcome == "Threat Detected" else ""
    summary = {"content_analyzed": "", "evidence": [], "explanation": explanation, "threat_category": category if outcome == "Threat Detected" else row["threat_category"],
        "risk_level": risk, "analysis_status": status, "threat_assessment": canonical_assessment,
        "confidence_assessment": confidence, "processing_warnings": warnings, "analysis_limitations": [],
        "report_metadata": {"filename": filename}, "recommended_action": assessment.get("recommended_action"),
        "model_verification_status": model_status, "deterministic_analysis_status": saved.get("deterministic_analysis_status"),
        "analysis_result": {"analysis_status": status, "file_analysis": small_file,
            "model_verification_status": model_status, "llm_analysis": small_model,
            "deterministic_analysis_status": saved.get("deterministic_analysis_status")}}
    for field in ("confidence_score", "confidence_method", "confidence_explanation", "confidence_calibration_status", "confidence_components"):
        summary[field] = confidence_context[field]
        summary["analysis_result"][field] = confidence_context[field]
    summary["analysis_result"]["confidence_assessment"] = confidence
    summary["confidence"] = confidence["score"]
    search_values = [filename, (row["sender_status"] or "").replace("_", " "), outcome, category, risk, status, content, explanation]
    return summary, {"outcome": outcome, "risk": risk, "status": status, "incomplete": int(incomplete),
        "search_text": "\x1f".join(str(value or "").lower() for value in search_values)}


def ensure_report_summaries(connection, recipient_id=None, report_id=None):
    """Backfill only absent/invalidated projections; saved history is untouched."""
    scope = []
    args = []
    if recipient_id is not None:
        scope.append("r.recipient_id = ?")
        args.append(recipient_id)
    if report_id is not None:
        scope.append("r.report_id = ?")
        args.append(report_id)
    rows = connection.execute("SELECT r.* FROM reports r LEFT JOIN report_list_index s ON s.report_id = r.report_id "
        "WHERE s.report_id IS NULL" + (" AND " + " AND ".join(scope) if scope else ""), args).fetchall()
    for row in rows:
        summary, index = build_report_summary(row)
        connection.execute("""INSERT OR IGNORE INTO report_list_index
            (report_id, outcome, risk, status, incomplete, summary_json, search_text)
            VALUES (?, ?, ?, ?, ?, ?, ?)""", (row["report_id"], index["outcome"], index["risk"], index["status"], index["incomplete"], json.dumps(summary, ensure_ascii=False), index["search_text"]))
    return len(rows)


def initialize_report_summary_index(connection):
    """Idempotent additive migration; updates invalidate only derived data."""
    connection.execute("""CREATE TABLE IF NOT EXISTS report_list_index (
        report_id INTEGER PRIMARY KEY REFERENCES reports(report_id) ON DELETE CASCADE,
        outcome TEXT NOT NULL, risk TEXT NOT NULL, status TEXT NOT NULL,
        incomplete INTEGER NOT NULL, summary_json TEXT NOT NULL, search_text TEXT NOT NULL
    )""")
    connection.execute("""CREATE TRIGGER IF NOT EXISTS invalidate_report_list_index
        AFTER UPDATE OF analysis_result, content_analyzed, threat_category, risk_level, explanation, sender_status ON reports
        BEGIN DELETE FROM report_list_index WHERE report_id = NEW.report_id; END""")
    connection.execute("""CREATE INDEX IF NOT EXISTS idx_reports_recipient_created_at
        ON reports(recipient_id, created_at DESC, report_id DESC)""")
    connection.execute("""CREATE TABLE IF NOT EXISTS report_list_index_metadata (
        key TEXT PRIMARY KEY, value TEXT NOT NULL
    )""")
    version = connection.execute("SELECT value FROM report_list_index_metadata WHERE key='policy_version'").fetchone()
    if version is None or version[0] != REPORT_SUMMARY_POLICY_VERSION:
        # A presentation-policy change rebuilds derived data once. Historical
        # report snapshots, IDs and retention timestamps are never rewritten.
        connection.execute("DELETE FROM report_list_index")
        connection.execute("INSERT OR REPLACE INTO report_list_index_metadata(key,value) VALUES('policy_version',?)", (REPORT_SUMMARY_POLICY_VERSION,))
    ensure_report_summaries(connection)


REPORT_FILTERS = {"all", "threats", "safe", "undetermined", "high-risk", "medium-risk", "low-risk", "complete", "partial"}


def list_report_summaries(connection, recipient_id, now, *, limit=40, offset=0, search="", filter="all", cursor=None):
    if type(offset) is not int or not 0 <= offset <= SQLITE_MAX_INTEGER:
        raise ValueError("Invalid report offset")
    ensure_report_summaries(connection, recipient_id)
    if connection.in_transaction:
        connection.commit()
    # Counts and page records must describe the same committed read snapshot.
    connection.execute("BEGIN")
    scope = "r.recipient_id = ? AND r.expires_at > ?"
    args = [recipient_id, now]
    collection = connection.execute(
        "SELECT COUNT(*), COALESCE(MAX(r.report_id), 0) FROM reports r WHERE " + scope,
        args,
    ).fetchone()
    total_count = collection[0]
    # Only collection membership changes compact the existing saved numbers.
    # Counts detect deletion/expiry and the monotonic ID detects new arrivals,
    # including an arrival and deletion between successive page requests.
    numbering_revision = f"{total_count}:{collection[1]}"
    clauses = {
        "threats": "s.outcome = 'Threat Detected'", "safe": "s.outcome = 'No Threat Detected'",
        "undetermined": "s.outcome = 'Unable to Determine'",
        "high-risk": "s.outcome = 'Threat Detected' AND s.risk IN ('High', 'Critical')",
        "medium-risk": "s.risk = 'Medium'", "low-risk": "s.risk = 'Low'",
        "complete": "s.incomplete = 0 AND s.status IN ('complete', 'completed', 'completed_with_warnings')",
        "partial": "(s.status IN ('partial', 'incomplete') OR s.incomplete = 1 AND s.status IN ('complete', 'completed', 'completed_with_warnings'))",
    }
    if filter in clauses:
        scope += " AND (" + clauses[filter] + ")"
    needle = search.strip().lower()
    if needle:
        scope += " AND (instr(s.search_text, ?) > 0 OR instr(CAST(r.report_id AS TEXT), ?) > 0 OR instr(CAST(r.report_number AS TEXT), ?) > 0 OR instr(CAST(r.analysis_id AS TEXT), ?) > 0 OR instr(CAST(r.sender_id AS TEXT), ?) > 0)"
        args += [needle] * 5
    joined = " FROM reports r JOIN report_list_index s ON s.report_id = r.report_id WHERE "
    count = connection.execute("SELECT COUNT(*)" + joined + scope, args).fetchone()[0]
    page_scope, page_args = scope, list(args)
    requested_offset = offset
    if cursor:
        try:
            boundary = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
            if (not isinstance(boundary, list) or len(boundary) != 2 or not isinstance(boundary[0], str)
                or type(boundary[1]) is not int or not 0 < boundary[1] <= SQLITE_MAX_INTEGER):
                raise ValueError("Invalid report cursor")
        except (ValueError, TypeError, UnicodeError) as error:
            raise ValueError("Invalid report cursor") from error
        page_scope += " AND (COALESCE(r.created_at, ''), r.report_id) < (?, ?)"
        page_args += boundary
        offset = 0
    rows = connection.execute("SELECT r.report_id, r.report_number, r.analysis_id, r.sender_id, r.recipient_id, r.sender_status, "
        "r.analysis_date, r.analysis_time, r.expires_at, r.created_at, s.summary_json" + joined + page_scope
        + " ORDER BY r.created_at DESC, r.report_id DESC LIMIT ? OFFSET ?", page_args + [limit + 1, offset]).fetchall()
    has_more = len(rows) > limit
    rows = rows[:limit]
    reports = []
    for row in rows:
        report = dict(row)
        report.update(json.loads(report.pop("summary_json")))
        reports.append(report)
    next_cursor = None
    if has_more and rows:
        last = rows[-1]
        next_cursor = base64.urlsafe_b64encode(json.dumps([last["created_at"] or "", last["report_id"]], separators=(",", ":")).encode()).decode().rstrip("=")
    return {"reports": reports, "count": count, "total_count": total_count,
        "numbering_revision": numbering_revision,
        "next_offset": requested_offset + len(rows) if has_more else None, "next_cursor": next_cursor}
