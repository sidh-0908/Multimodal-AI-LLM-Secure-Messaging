"""Validated mapping from model/file evidence to the five report outcomes."""

from __future__ import annotations

from ai_engine.security_log import (
    highest_log_severity, log_finding_rule_severity, log_finding_supports_threat,
    log_finding_support_issues,
)


OUTCOME_NO_THREAT = "No Threat Detected"
OUTCOME_THREAT = "Threat Detected"
OUTCOME_UNDETERMINED = "Unable to Determine"

RECOMMENDATIONS = {
    (OUTCOME_NO_THREAT, "Low"): "May Open",
    (OUTCOME_THREAT, "Medium"): "Do Not Open Until Verified",
    (OUTCOME_THREAT, "High"): "Do Not Open",
    (OUTCOME_THREAT, "Critical"): "Do Not Open; Quarantine if supported",
    (OUTCOME_UNDETERMINED, "Undetermined"): "Cannot Determine Safely",
}

ANALYSIS_STATUSES_REQUIRING_UNDETERMINED = frozenset({
    "partial", "unsupported", "unsupported_or_corrupt", "failed", "incomplete",
})


def is_completed_document_inspection(value: object) -> bool:
    """Recognize completed scoped inspection without discarding real failures.

    Only declared coverage notes may accompany this outcome. An arbitrary
    warning or missing model verification cannot turn into a completed result.
    This policy is shared by saved-response and report-list normalization.
    """
    if not isinstance(value, dict):
        return False
    assessment = value.get("threat_assessment")
    file = value.get("file_analysis")
    model = value.get("llm_analysis")
    if not all(isinstance(item, dict) for item in (assessment, file, model)):
        return False
    extraction = file.get("content_extraction_details")
    if not isinstance(extraction, dict):
        extraction = file.get("content_extraction")
    extraction = extraction if isinstance(extraction, dict) else {}
    consistency = value.get("consistency_check")
    consistency = consistency if isinstance(consistency, dict) else {}
    scoped_outcome = (
        assessment.get("scope") in {"inspected_document_content", "inspected_archive_content"}
        and assessment.get("outcome") == OUTCOME_NO_THREAT
        and assessment.get("risk_level") == "Low"
        and assessment.get("recommended_action") == "Review Inspected Scope"
    ) or (
        assessment.get("scope") in {"observed_document_content", "observed_archive_content"}
        and assessment.get("outcome") == OUTCOME_THREAT
        and assessment.get("risk_level") in {"Medium", "High", "Critical"}
        and is_valid_threat_assessment(assessment)
    )
    if (
        not scoped_outcome
        or assessment.get("attachment_safety") != "not_assessed"
        or assessment.get("analysis_status") in ANALYSIS_STATUSES_REQUIRING_UNDETERMINED
        or value.get("analysis_status") not in {"complete", "completed", "completed_with_warnings"}
        or file.get("category") not in {"document", "pdf", "archive"}
        or file.get("analysis_status") != "analyzed"
        or (file.get("content_extraction_status") or extraction.get("status")) != "extracted"
        or extraction.get("status") not in {None, "extracted"}
        or extraction.get("text_extraction_status") not in {None, "extracted"}
        or extraction.get("ocr_status") not in {None, "completed", "not_applicable", "not_required"}
        or extraction.get("configured_inspection_complete") is False
        or extraction.get("character_truncated") is True
        or extraction.get("limitation")
        or file.get("error")
        or value.get("technical_error")
        or model.get("analysis_status") != "complete"
        or (value.get("model_verification_status") or model.get("model_verification_status")) != "verified"
        or value.get("processing_errors")
        or value.get("analysis_limitations")
        or consistency.get("is_consistent") is False
        or consistency.get("warnings")
    ):
        return False
    if file.get("category") == "archive":
        security = file.get("security_analysis")
        if not isinstance(security, dict):
            return False
        counts = [security.get(field) for field in (
            "regular_file_members_count", "members_extracted_count", "members_inspected_count",
        )]
        # Equality alone accepts unknown counts (None == None), negative counts
        # and booleans (True == 1). Completed coverage requires actual measured
        # integer counts, with every discovered member extracted and inspected.
        if (any(type(count) is not int or count < 0 for count in counts)
                or len(set(counts)) != 1
                or extraction.get("configured_inspection_complete") is not True
                or security.get("member_count_known") is not True
                or security.get("container_password_required")
                or security.get("content_inspection") == "metadata_only"
                or any(security.get(field) not in (None, "analyzed", "complete", "completed")
                       for field in ("analysis_status", "status"))
                or any(type(security.get(field)) is not int or security[field] != 0 for field in (
                    "members_incomplete_count", "members_encrypted_count", "members_unsupported_count",
                    "members_skipped_count", "members_failed_count"))):
            return False
    notes = extraction.get("coverage_notes", [])
    warnings = value.get("processing_warnings", [])
    if not isinstance(notes, list) or not isinstance(warnings, list):
        return False
    return all(isinstance(note, str) for note in notes) and all(
        isinstance(warning, str) and warning in notes for warning in warnings
    )


def create_threat_assessment(
    threat_category: object,
    risk_level: object,
    analysis_status: object,
    *,
    log_analysis: object = None,
    normalized_evidence: object = None,
    file_analysis: object = None,
) -> dict:
    """Return one approved outcome; incomplete evidence cannot map to low risk."""
    category = str(threat_category or "").strip()
    risk = str(risk_level or "").strip()
    status = str(analysis_status or "").strip().lower()
    incomplete = status in ANALYSIS_STATUSES_REQUIRING_UNDETERMINED

    if category == "No Threat Detected" and risk == "Low" and not incomplete:
        outcome, final_risk = OUTCOME_NO_THREAT, "Low"
    elif category not in {"", "Unknown", "No Threat Detected"} and risk in {
        "Medium", "High", "Critical",
    }:
        # Retain a supported threat classification even if other work was partial.
        outcome, final_risk = OUTCOME_THREAT, risk
    else:
        outcome, final_risk = OUTCOME_UNDETERMINED, "Undetermined"

    assessment = {
        "outcome": outcome,
        "risk_level": final_risk,
        "recommended_action": RECOMMENDATIONS[(outcome, final_risk)],
        "method": "evidence_gated_outcome_mapping",
        "method_version": "1.0",
        "analysis_status": status or "unknown",
    }
    inspected_file = file_analysis if isinstance(file_analysis, dict) else {}
    if (
        outcome == OUTCOME_NO_THREAT
        and inspected_file.get("category") in {"document", "pdf", "archive"}
        and inspected_file.get("analysis_status") == "analyzed"
    ):
        extraction = inspected_file.get("content_extraction_details")
        extraction = extraction if isinstance(extraction, dict) else {}
        assessment.update({
            "scope": "inspected_archive_content" if inspected_file.get("category") == "archive" else "inspected_document_content",
            "inspection_scope": extraction.get("inspection_scope")
            or "document_text_and_configured_static_checks",
            "compromise_confirmed": False,
            "attachment_safety": "not_assessed",
            "reason_code": "no_threat_in_inspected_document_content",
            "recommended_action": "Review Inspected Scope",
            "explanation": (
                "No configured threat indicators were identified in the inspected "
                "document content, and the completed model assessment found no "
                "meaningful threat in that content. This is a scoped Low-risk "
                "assessment, not proof that every file feature or external "
                "destination is safe."
            ),
        })
    if isinstance(log_analysis, dict) and (
        outcome != OUTCOME_THREAT or category == "Suspicious Log Activity"
    ):
        return _assess_recorded_log(log_analysis, normalized_evidence, status)
    canonical = normalized_evidence if isinstance(normalized_evidence, list) else []
    if (outcome == OUTCOME_THREAT and canonical
            and inspected_file.get("category") in {"pdf", "archive"}):
        assessment.update({
            "scope": "observed_archive_content" if inspected_file.get("category") == "archive" else "observed_document_content",
            "compromise_confirmed": False, "attachment_safety": "not_assessed",
            "evidence_ids": list(dict.fromkeys(item["id"] for item in canonical
                if isinstance(item, dict) and item.get("id"))),
        })
    document_lures = [
        item for item in canonical
        if isinstance(item, dict) and item.get("id") and item.get("matched_evidence")
        and item.get("rule_id") == "document." + str(item.get("kind") or "")
        and item.get("kind") in {
            "delivery_payment_lure", "sensitive_information_lure", "urgent_account_restriction",
            "document_share_install_lure", "payment_diversion_lure",
        }
        and item.get("source") in {"message", "image", "pdf", "document", "spreadsheet", "presentation"}
    ]
    if outcome == OUTCOME_THREAT and document_lures:
        assessment.update({
            "scope": "observed_archive_content" if inspected_file.get("category") == "archive" else "observed_document_content",
            "compromise_confirmed": False,
            "attachment_safety": "not_assessed",
            "reason_code": "supported_document_lure",
            "evidence_ids": list(dict.fromkeys(item["id"] for item in document_lures)),
        })
    return assessment


def _assess_recorded_log(log: dict, normalized_evidence: object, status: str) -> dict:
    # Use only scanner findings that survived canonical normalization. Do not
    # promote model interpretations or invent evidence when that set is empty.
    findings = log.get("findings")
    findings = findings if isinstance(findings, list) else []
    scanner_ids = {item["id"] for item in findings if isinstance(item, dict) and item.get("id")}
    canonical = normalized_evidence if isinstance(normalized_evidence, list) else []
    records = {
        item["id"]: item for item in canonical
        if isinstance(item, dict) and item.get("id") in scanner_ids
        and item.get("source") == "file"
        and str(item.get("extraction_method") or "").startswith("security_log_rules_")
    }
    supported = [item for item in records.values() if log_finding_supports_threat(item)]
    observed = highest_log_severity(
        label for item in records.values() for label in item.get("recorded_severity", [])
    )
    risk = highest_log_severity(log_finding_rule_severity(item) for item in supported)
    events = log.get("parsed_event_count", 0)
    action = (
        "Verify the source export with the VPN gateway owner; review the referenced "
        "accounts, sessions, source/destination and actions against gateway audit "
        "records and authorized activity. Blocked or challenged alerts do not "
        "establish a successful attack."
    )
    if supported:
        rule_names = sorted({item["rule_id"].removeprefix("vpn.recorded_") for item in supported})
        explanation = (
            f"{len(supported)} source-linked finding(s) match configured attack-alert rules "
            f"across {events} parsed events: {', '.join(rule_names)}. "
            f"Highest rule-supported severity: {risk}; highest recorded severity: {observed or 'unspecified'}. "
            "This supports suspicious activity reported by the log, not independently "
            "confirmed compromise or a malicious attachment. " + action
        )
        outcome, category, reason = OUTCOME_THREAT, "Suspicious Log Activity", "supported_recorded_attack_activity"
    else:
        risk, outcome, category = "Undetermined", OUTCOME_UNDETERMINED, "Unknown"
        if records:
            reason = "insufficient_attack_context"
            issues = sorted({issue for item in records.values()
                             for issue in log_finding_support_issues(item)})
            explanation = (
                f"{len(records)} recorded finding(s) across {events} events do not meet the "
                f"configured attack-rule and context requirements: {'; '.join(issues)}. "
                "Geolocation, country, "
                "concurrent sessions and repeated routine events alone cannot establish "
                "unauthorized activity. Supply an export with the missing context "
                "and check the referenced events. "
            )
        else:
            reason = "no_matching_log_rules"
            explanation = (
                f"No configured security-log findings survived inspection and normalization "
                f"across {events} parsed events. Severity labels alone do not establish "
                "suspicious activity or attachment safety. Review gateway detection coverage "
                "and obtain relevant authentication, session and network audit records. "
            )
        explanation += action
    limitations = log.get("limitations")
    if isinstance(limitations, list) and limitations:
        explanation += " Inspection limitations: " + " ".join(str(item) for item in limitations)
    return {
        "outcome": outcome, "risk_level": risk,
        "threat_category": category, "scope": "reported_log_activity",
        "compromise_confirmed": False, "attachment_safety": "not_assessed",
        "recommended_action": RECOMMENDATIONS[(outcome, risk)],
        "investigation_action": action, "explanation": explanation,
        "reason_code": reason, "evidence_ids": [item["id"] for item in supported],
        "highest_observed_severity": observed,
        "method": "deterministic_log_rule_assessment", "method_version": "1.0",
        "analysis_status": status or "unknown",
    }


def align_model_result_with_assessment(
    model_result: dict,
    assessment: dict,
) -> tuple[str, str]:
    """Keep final verdict fields distinct from a model's provisional output."""
    raw_category = str(
        model_result.get("model_threat_category")
        or model_result.get("threat_category")
        or "Unknown"
    ).strip() or "Unknown"
    raw_risk = str(
        model_result.get("model_risk_level")
        or model_result.get("risk_level")
        or "Unknown"
    ).strip() or "Unknown"

    outcome = assessment.get("outcome")
    if outcome == OUTCOME_NO_THREAT:
        final_category = OUTCOME_NO_THREAT
    elif outcome == OUTCOME_THREAT:
        final_category = str(assessment.get("threat_category") or raw_category)
    else:
        final_category = "Unknown"
    final_risk = str(assessment.get("risk_level") or "Undetermined")

    if raw_category != final_category:
        model_result["model_threat_category"] = raw_category
    model_result["threat_category"] = final_category
    if raw_risk != final_risk:
        model_result["model_risk_level"] = raw_risk
    model_result["risk_level"] = final_risk
    if assessment.get("scope") in {
        "reported_log_activity", "inspected_document_content", "inspected_archive_content",
    } and assessment.get("explanation"):
        if model_result.get("explanation") and model_result["explanation"] != assessment["explanation"]:
            model_result.setdefault("model_explanation", model_result["explanation"])
        model_result["explanation"] = assessment["explanation"]
    return raw_category, raw_risk


def is_valid_threat_assessment(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    outcome = value.get("outcome")
    risk = value.get("risk_level")
    recommendation = value.get("recommended_action")
    if (
        outcome == OUTCOME_NO_THREAT and risk == "Low"
        and recommendation == "Review Inspected Scope"
        and value.get("scope") in {"inspected_document_content", "inspected_archive_content"}
        and value.get("attachment_safety") == "not_assessed"
        and str(value.get("analysis_status") or "").lower()
        not in ANALYSIS_STATUSES_REQUIRING_UNDETERMINED
    ):
        return True
    return RECOMMENDATIONS.get((outcome, risk)) == recommendation
