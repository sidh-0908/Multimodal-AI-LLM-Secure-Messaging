"""Mandatory, provisional classification confidence derived from inspected evidence.

Policy weights express engineering judgments, not learned probabilities. See
docs/confidence-scoring-methodology.md for the formula, caps and validation plan.
The model's self-reported confidence is never a scoring input.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import math
from typing import Any

from ai_engine.evidence_schema import merge_evidence_records
from ai_engine.security_log import highest_log_severity, log_finding_supports_threat


CONFIDENCE_METHOD = "evidence_weighted_classification_v3"
CONFIDENCE_CALIBRATION_STATUS = "provisional_methodology_based"
CONFIDENCE_INTERPRETATION = (
    "This score estimates support for the displayed classification, not proof that "
    "content is safe or malicious. It is a provisional methodology-based estimate, "
    "not a statistically calibrated probability; no representative labeled validation "
    "set has established its reliability or missed-threat rates."
)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _finite_ratio(numerator: Any, denominator: Any) -> float | None:
    if (isinstance(numerator, bool) or isinstance(denominator, bool)
            or not isinstance(numerator, (int, float))
            or not isinstance(denominator, (int, float))
            or not math.isfinite(numerator) or not math.isfinite(denominator)
            or numerator < 0 or denominator <= 0):
        return None
    return min(1.0, numerator / denominator)


def _source_text(value: Any) -> bool:
    # Extraction diagnostics are not inspected source content.
    return isinstance(value, str) and bool(value.strip()) and not value.lstrip().startswith(
        ("[OCR unavailable:", "[OCR skipped:", "[OCR incomplete:", "[Extraction failed:")
    )


def _record_quality(record: Mapping[str, Any]) -> float:
    """Traceable excerpts/rules are stronger than unlocated indicator labels."""
    excerpt = record.get("matched_evidence") or record.get("text")
    provenance = record.get("provenance")
    traceable = isinstance(provenance, list) and any(
        isinstance(item, Mapping) and (item.get("file_sha256") or item.get("source"))
        for item in provenance
    )
    method = str(record.get("extraction_method") or "")
    return min(1.0, sum((
        .25 if _source_text(excerpt) else 0,
        .20 if traceable else 0,
        .15 if method and not _is_model_interpretation(record) else 0,
        .20 if record.get("rule_id") else 0,
        .10 if record.get("source_location") or record.get("source_lines") else 0,
        .10 if record.get("indicators") or _is_recorded_log_observation(record) else 0,
    )))


def _source_roots(records: Sequence[Mapping[str, Any]], context: Mapping[str, Any]) -> set[str]:
    """Count original inputs, not the parsers or URLs derived from an input."""
    file = _mapping(context.get("file_analysis"))
    file_hash = str(_mapping(file.get("file_info")).get("sha256") or "").strip().casefold()
    attachment_sources = {"file", "attachment", "archive", "image", "pdf", "document",
                          "spreadsheet", "presentation", "extracted_document_text"}
    has_attachment = bool(file) or any(
        str(item.get("source") or "").casefold() in attachment_sources for item in records
    )
    message = _mapping(context.get("evidence")).get("message_text") or context.get("message_text")
    roots = set()
    for record in records:
        provenance = record.get("provenance")
        references = [item for item in provenance if isinstance(item, Mapping)] if isinstance(provenance, list) else []
        for reference in references or [record]:
            source = str(reference.get("source") or record.get("source") or "").strip().casefold()
            fingerprint = str(reference.get("container_sha256") or reference.get("file_sha256") or "").strip().casefold()
            if fingerprint:
                # Archive members are parts of the one submitted container.
                roots.add(f"artifact:{file_hash if file_hash and file.get('category') == 'archive' else fingerprint}")
            elif source in attachment_sources:
                roots.add(f"artifact:{file_hash}" if file_hash else "source:attachment")
            elif source == "message":
                roots.add("source:message")
            elif source == "url":
                # Static URL heuristics inspect a string extracted from an
                # input; they are not a separately retrieved observation.
                url = record.get("url") or record.get("matched_evidence") or record.get("text")
                if isinstance(url, str) and isinstance(message, str) and url.strip() in message:
                    roots.add("source:message")
                elif has_attachment:
                    roots.add(f"artifact:{file_hash}" if file_hash else "source:attachment")
                else:
                    roots.add("source:message")
            # Unknown modality labels cannot establish an independent input.
    return roots


def _inspection_features(context: Mapping[str, Any]) -> dict[str, Any]:
    evidence = _mapping(context.get("evidence"))
    file = _mapping(context.get("file_analysis"))
    extraction = {**_mapping(file.get("content_extraction")), **_mapping(file.get("content_extraction_details"))}
    security = _mapping(file.get("security_analysis"))
    model = _mapping(context.get("llm_analysis"))
    consistency = _mapping(context.get("consistency_check"))
    status = str(context.get("analysis_status") or "unknown").lower()
    file_status = str(file.get("analysis_status") or "unknown").lower()
    extraction_status = str(file.get("content_extraction_status") or extraction.get("status") or "unknown").lower()
    ocr_status = str(extraction.get("ocr_status") or "not_applicable").lower()
    completed = {"complete", "completed", "completed_with_warnings", "analyzed", "extracted"}
    partial = status in {"partial", "incomplete", "failed", "unsupported", "unsupported_or_corrupt"}
    partial = partial or file_status in {"partial", "incomplete", "failed", "unsupported", "unsupported_or_corrupt"}
    partial = partial or extraction.get("configured_inspection_complete") is False or extraction.get("character_truncated") is True
    unavailable = file_status in {"unsupported", "unsupported_or_corrupt", "failed"} or status == "unsupported"
    encrypted = any(value is True for value in (
        security.get("container_password_required"), security.get("encrypted"),
        file.get("encrypted"), extraction.get("encrypted"),
    )) or extraction_status == "encrypted"
    encrypted = encrypted or bool(security.get("encrypted_members") or extraction.get("encrypted_members"))
    encrypted = encrypted or any(isinstance(security.get(field), (int, float)) and security[field] > 0
                                for field in ("members_encrypted_count",))
    source_content = any(_source_text(value) for value in (
        *(evidence.get(key) for key in ("message_text", "image_text", "pdf_text", "document_text", "spreadsheet_text", "presentation_text")),
        context.get("message_text"), file.get("extracted_text"), extraction.get("extracted_text"), extraction.get("text"),
    ))
    inspected_characters = extraction.get("characters_inspected", extraction.get("inspected_characters"))
    source_content = source_content or (type(inspected_characters) is int and inspected_characters > 0)
    coverages: dict[str, float] = {}
    if _source_text(evidence.get("message_text") or context.get("message_text")):
        # A persisted pipeline result containing its source message and cross-rule
        # result is evidence of inspection; raw arbitrary text alone is not.
        checked = bool(context.get("cross_verification")) or status in completed or context.get("deterministic_analysis_status") in completed
        coverages["message"] = 1.0 if checked else 0.0
    if file:
        file_coverage = 1.0 if file_status in completed else .5 if file_status == "partial" else 0.0
        if extraction_status in {"partial", "incomplete", "failed", "unsupported", "skipped"}:
            file_coverage = min(file_coverage, .5 if extraction_status in {"partial", "incomplete"} else 0.0)
            partial = True
        ratios = [ratio for ratio in (
            _finite_ratio(extraction.get("characters_inspected"), extraction.get("source_character_count")),
            _finite_ratio(extraction.get("characters_inspected"), extraction.get("total_characters")),
            _finite_ratio(extraction.get("inspected_characters"), extraction.get("source_characters")),
            _finite_ratio(extraction.get("bytes_inspected"), extraction.get("source_size_bytes")),
        ) if ratio is not None]
        for inspected_key, omitted_key in (("bytes_inspected", "omitted_bytes"),
                                           ("characters_inspected", "uninspected_character_count")):
            inspected, omitted = extraction.get(inspected_key), extraction.get(omitted_key)
            if (type(inspected) is int and type(omitted) is int and inspected >= 0 and omitted >= 0):
                ratio = _finite_ratio(inspected, inspected + omitted)
                if ratio is not None:
                    ratios.append(ratio)
        if ratios:
            file_coverage = min(file_coverage, min(ratios))
            partial = partial or min(ratios) < 1
        if file.get("category") == "archive":
            count = security.get("regular_file_members_count")
            inspected = security.get("members_inspected_count")
            ratio = _finite_ratio(inspected, count)
            accounted = type(count) is int and count >= 0 and type(inspected) is int and inspected >= 0
            source_content = source_content or (accounted and inspected > 0)
            if ratio is not None:
                file_coverage = min(file_coverage, ratio)
            elif accounted and count == 0 and security.get("member_count_known") is True:
                file_coverage = min(file_coverage, .5)  # Empty metadata is not substantive file content.
            else:
                file_coverage = min(file_coverage, .25)
                partial = True
            if (security.get("member_count_known") is not True or security.get("content_inspection") == "metadata_only"
                    or any(isinstance(security.get(field), (int, float)) and security[field] > 0
                           for field in ("members_incomplete_count", "members_encrypted_count", "members_skipped_count", "members_failed_count", "members_unsupported_count"))):
                file_coverage = min(file_coverage, .5)
                partial = True
        if extraction.get("configured_inspection_complete") is False or extraction.get("character_truncated") is True:
            file_coverage = min(file_coverage, .5)
        if encrypted:
            file_coverage = 0.0
            partial = True
        coverages["attachment"] = file_coverage
    ocr_required = file.get("category") == "image" or ocr_status not in {"not_applicable", "not_required", "unknown"}
    if ocr_required:
        ocr_text = evidence.get("image_text") or file.get("extracted_text") or extraction.get("text")
        ocr_complete = ocr_status in {"completed", "complete", "text_extracted", "no_text"}
        # Some image analyzers expose successful OCR as extracted content rather
        # than a separate OCR state; require real text, not a diagnostic marker.
        if ocr_status == "not_applicable" and file.get("category") == "image":
            ocr_complete = file_status in completed and _source_text(ocr_text)
        coverages["ocr"] = 1.0 if ocr_complete else .5 if ocr_status == "partial" else 0.0
        partial = partial or not ocr_complete
    urls = context.get("url_analysis") or evidence.get("url_analysis")
    if isinstance(urls, list) and urls:
        inspected_urls = sum(isinstance(item, Mapping) and bool(item.get("domain")) for item in urls)
        coverages["url"] = inspected_urls / len(urls)
        partial = partial or inspected_urls < len(urls)
    coverage = sum(coverages.values()) / len(coverages) if coverages else 0.0
    model_status = context.get("model_verification_status") or model.get("model_verification_status")
    model_complete = model.get("analysis_status") == "complete" and model_status == "verified"
    model_coverage = _mapping(model.get("llm_content_coverage")) or _mapping(context.get("llm_content_coverage"))
    model_ratio = _finite_ratio(model_coverage.get("llm_inspected_chars"), model_coverage.get("source_extracted_chars"))
    model_fraction = model_ratio if model_ratio is not None else 1.0
    model_available = model_complete
    limitation_count = sum(len(_as_nonempty_strings(context.get(key))) for key in ("analysis_limitations", "processing_errors"))
    documented_limits = bool(limitation_count or partial or encrypted or unavailable)
    # The adapter retains the validated raw prediction before deterministic
    # rules or final-outcome alignment can replace the displayed model fields.
    # Compare that prediction only; an aligned category cannot corroborate itself.
    original_prediction = _mapping(model.get("provisional_model_assessment"))
    model_category = (original_prediction.get("threat_category") if "provisional_model_assessment" in model
                      else model.get("model_threat_category") or model.get("threat_category"))
    return {"coverage": coverage, "modality_coverage": coverages, "partial": partial, "unavailable": unavailable,
            "encrypted": encrypted, "ocr_incomplete": ocr_required and coverages.get("ocr", 0) < 1,
            "model_complete": model_complete, "model_available": model_available, "model_fraction": model_fraction,
            "model_category": model_category,
            "consistent": consistency.get("is_consistent") is not False,
            "consistency_measured": isinstance(consistency.get("is_consistent"), bool),
            "documented_limits": documented_limits, "analysis_status": status,
            "has_context": bool(context), "has_source_content": bool(source_content)}


def _as_nonempty_strings(value: Any) -> list[str]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        return []
    return [item.strip() for item in value if isinstance(item, str) and item.strip()]


def _is_model_interpretation(record: Mapping[str, Any]) -> bool:
    """Model claims are interpretations, even if imported with evidence IDs."""
    model_sources = {"llm", "local_llm", "model", "ai", "ai_model", "ollama",
                     "model_interpretation", "local_ai_interpretation"}
    source = str(record.get("source") or "").strip().casefold()
    method = str(record.get("extraction_method") or "").strip().casefold()
    kind = str(record.get("kind") or "").strip().casefold()
    return (source in model_sources or method in model_sources
            or method.startswith(("llm_", "local_llm_", "ollama_", "model_interpretation"))
            or kind in {"model_claim", "unverified_claim", "model_interpretation"})


def _is_recorded_log_observation(record: Mapping[str, Any]) -> bool:
    scopes = _as_nonempty_strings(record.get("observation_scopes"))
    scopes.append(str(record.get("observation_scope") or ""))
    return ("reported_security_log_signal" in scopes
            or str(record.get("extraction_method") or "").startswith("security_log_rules_")
            or record.get("kind") == "security_log_indicator")


def _scoring_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """Tolerate incomplete historical metadata without inventing observations."""
    value = dict(record)
    for field in ("provenance", "source_events"):
        items = value.get(field)
        value[field] = [dict(item) for item in items if isinstance(item, Mapping)] if isinstance(items, list) else []
    for field in ("recorded_severity", "observation_scopes"):
        value[field] = _as_nonempty_strings(value.get(field))
    if not isinstance(value.get("reported_context"), Mapping):
        value.pop("reported_context", None)
    return value


def calculate_confidence_assessment(
    threat_assessment: Mapping[str, Any] | None,
    deterministic_findings: Any,
    cross_verification: Mapping[str, Any] | None,
    analysis_context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Calculate a bounded provisional estimate without changing the verdict.

    Only source evidence, observed pipeline coverage and model agreement are
    inputs. Component weights and conservative caps are versioned policy; they
    are neither fitted probabilities nor values copied from model confidence.
    """
    assessment = threat_assessment if isinstance(threat_assessment, Mapping) else {}
    cross = cross_verification if isinstance(cross_verification, Mapping) else {}
    normalized_records = cross.get("normalized_evidence")
    records = []
    has_normalized_count = isinstance(normalized_records, Sequence) and not isinstance(
        normalized_records, (str, bytes)
    )
    if has_normalized_count:
        records = merge_evidence_records([
            _scoring_record(item)
            for item in normalized_records
            if isinstance(item, Mapping) and item.get("id")
            and not _is_model_interpretation(item)
        ])
        records_by_id = {str(item["id"]): item for item in records}
        finding_count = len(records_by_id)
        log_finding_count = sum(_is_recorded_log_observation(item) for item in records)
        severity_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        severities = [str(item.get("severity") or "").strip().casefold() for item in records]
        highest = max((value for value in severities if value in severity_order),
                      key=severity_order.get, default=None)
        highest_supported_severity = highest.title() if highest else None
        observed_severities = [
            label for item in records if _is_recorded_log_observation(item)
            for label in item.get("recorded_severity", [])
        ]
        # Document rules assign severity to observed source wording. Unlike log
        # severity labels, that information has no separate recorded_severity
        # field. Keep both visible without treating a log rule's configured risk
        # as severity actually reported by that log.
        observed_severities.extend(
            item.get("severity") for item in records
            if not _is_recorded_log_observation(item)
        )
        highest_observed_severity = highest_log_severity(observed_severities)
        log_threat_count = sum(
            _is_recorded_log_observation(item) and log_finding_supports_threat(item)
            for item in records
        )
        sources = _source_roots(records, _mapping(analysis_context))
    else:
        # Compatibility for older stored results without normalized evidence.
        finding_values = (
            cross.get("direct_evidence_findings")
            if "direct_evidence_findings" in cross
            else deterministic_findings
        )
        findings = list(dict.fromkeys(_as_nonempty_strings(finding_values)))
        finding_count = len(findings)
        log_finding_count = 0  # Legacy strings carry no reliable observation scope.
        highest_supported_severity = None
        highest_observed_severity = None
        log_threat_count = 0
        source_names = _as_nonempty_strings(cross.get("evidence_sources"))
        sources = _source_roots([{"source": source} for source in source_names], _mapping(analysis_context))

    matches = list(dict.fromkeys(_as_nonempty_strings(cross.get("cross_evidence_matches"))))

    direct_support = finding_count > 0
    threat_supporting_count = log_threat_count + (
        finding_count - log_finding_count
        if assessment.get("outcome") == "Threat Detected" else 0
    )
    threat_support = threat_supporting_count > 0
    support_scope = (
        "none" if not finding_count else
        "recorded_log_activity" if log_finding_count == finding_count else
        "mixed_deterministic_findings" if log_finding_count else
        "source_linked_findings"
    )
    independent_corroboration = len(sources) >= 2 and bool(matches)
    if threat_support:
        origin_note = (
            f" The {finding_count} records come from {len(sources)} underlying source artifact(s); "
            "multiple analyzers of the same artifact are not independent corroboration."
            if finding_count > 1 and len(sources) == 1
            else ""
        )
        detail = (
            f"{threat_supporting_count} distinct deterministic finding record(s), counted by "
            + (
                "unique normalized evidence ID"
                if has_normalized_count else "unique source-linked finding text"
            )
            + ", support the threat assessment."
            + origin_note
            + " "
            + (
                f"Cross-source corroboration was recorded across {len(sources)} evidence sources. "
                if independent_corroboration
                else "No independent cross-source corroboration was recorded. "
            )
            + "These recorded criteria contribute to a provisional confidence estimate."
        )
        if log_threat_count:
            detail += (
                f" {log_threat_count} finding(s) support reported attack activity through "
                "matching log rules and source-event context, not independently confirmed compromise."
            )
        if log_finding_count > log_threat_count:
            detail += (
                f" A further {log_finding_count - log_threat_count} recorded log finding(s) describe source-reported "
                "activity and do not independently support a confirmed threat verdict."
            )
    elif direct_support:
        detail = (
            f"{finding_count} distinct deterministic finding record(s), counted by "
            + ("unique normalized evidence ID" if has_normalized_count
               else "unique source-linked finding text")
            + (", support recorded log observations. These records do not independently establish "
               "compromise or malicious attachment behavior."
               if log_finding_count == finding_count else
               ", support source-linked observations; they do not establish a confirmed threat verdict.")
            + (f" The records come from {len(sources)} underlying source artifact(s).")
            + (" No independent cross-source corroboration was recorded."
               if not independent_corroboration else
               " Independent cross-source matches were recorded separately from the threat verdict.")
            + " The numerical estimate remains provisional."
        )
    elif assessment.get("outcome") == "No Threat Detected":
        detail = (
            "No threat was detected within the inspected scope. Absence of findings does not "
            "establish safety, and this project has no labeled validation set to quantify missed-threat rates."
        )
    elif assessment.get("outcome") == "Threat Detected":
        detail = (
            "The model's judgment alone does not establish a threat, and no deterministic "
            "finding supports this threat assessment; confidence is capped accordingly."
        )
    else:
        detail = "The classification is unresolved; limited evidence and inspection gaps reduce the numerical confidence estimate."

    context = _mapping(analysis_context)
    features = _inspection_features(context)
    quality = sum(_record_quality(item) for item in records) / len(records) if records else .35 if direct_support else 0.0
    # Repeated copies merge before scoring; four genuinely distinct findings
    # exhaust the count contribution. New names or duplicate excerpts do not.
    support = 1 - (1 - quality) ** min(threat_supporting_count, 4) if threat_support else 0.0
    outcome = assessment.get("outcome")
    model_category = features["model_category"]
    model_category = model_category.strip() if isinstance(model_category, str) else ""
    # Ordinary pipeline assessments carry their final category in the aligned
    # llm_analysis object; log assessments also put it in threat_assessment.
    final_category = next((value.strip() for value in (
        assessment.get("threat_category"), context.get("threat_category"),
        _mapping(context.get("llm_analysis")).get("threat_category"),
        _mapping(context.get("report_metadata")).get("threat_category"),
    ) if isinstance(value, str) and value.strip()), "")
    model_agrees = (
        model_category == "No Threat Detected" if outcome == "No Threat Detected" else
        bool(final_category and model_category == final_category
             and final_category not in {"Unknown", "No Threat Detected", "Unable to Determine"})
        if outcome == "Threat Detected" else False
    )
    model_agreement = float(features["model_complete"] and model_agrees
                            and features["consistency_measured"] and features["consistent"]) * features["model_fraction"]
    if outcome == "Threat Detected":
        contributions = {"deterministic_support": 40 * support,
                         "evidence_traceability": 15 * quality if threat_support else 0,
                         "independent_corroboration": 10 if independent_corroboration and threat_support else 0,
                         "inspection_coverage": 25 * features["coverage"], "model_agreement": 10 * model_agreement}
    elif outcome == "No Threat Detected":
        # Clean detection earns credit for measured coverage, not the mere lack
        # of malicious indicators. The missing false-negative calibration caps
        # even complete clean inspections below high classification confidence.
        contributions = {"deterministic_support": 0, "evidence_traceability": 0,
                         "independent_corroboration": 0, "inspection_coverage": 60 * features["coverage"],
                         "model_agreement": 10 * model_agreement}
    else:
        contributions = {"deterministic_support": 0, "evidence_traceability": 10 * quality,
                         "independent_corroboration": 0, "inspection_coverage": 20 * features["coverage"],
                         "documented_limitations": 15 if features["documented_limits"] else 0, "model_agreement": 0}
    raw_score = sum(contributions.values())
    caps = [(95, "provisional_method_ceiling")]
    if outcome == "No Threat Detected":
        caps.append((70, "missed_threat_rate_not_calibrated"))
        if direct_support:
            caps.append((25, "findings_contradict_no_threat_classification"))
    elif outcome != "Threat Detected":
        caps.append((45, "classification_unresolved"))
    if outcome == "Threat Detected" and not threat_support:
        caps.append((25, "no_deterministic_threat_support"))
    if features["partial"]:
        caps.append((55, "inspection_incomplete"))
    if features["ocr_incomplete"]:
        caps.append((45, "ocr_incomplete"))
    if features["unavailable"] or features["encrypted"]:
        caps.append((15, "attachment_unavailable_or_encrypted"))
    if not features["model_available"]:
        caps.append((40 if outcome == "No Threat Detected" else 60, "model_verification_unavailable"))
    if not features["consistent"]:
        caps.append((40, "analysis_inconsistent"))
    if not has_normalized_count and direct_support:
        caps.append((60, "legacy_unstructured_evidence"))
    if not direct_support and not features["has_source_content"] and not features["documented_limits"]:
        caps.append((0, "no_evaluable_evidence"))
    score = int(round(max(0.0, min(raw_score, *(limit for limit, _reason in caps)))))
    band = "High" if score >= 80 else "Moderate" if score >= 50 else "Low"
    detail += (
        f" Confidence is {score}% ({band.lower()} classification confidence), based on "
        f"{finding_count} distinct finding(s), {len(sources)} source artifact(s), and "
        f"{round(features['coverage'] * 100)}% measured modality inspection coverage. "
        "This is a provisional methodology-based estimate, not a statistically calibrated probability "
        "or proof that content is safe or malicious."
    )
    if not features["has_source_content"] and not direct_support:
        detail += " Current support unavailable: no evaluable inspected source content or deterministic finding was retained."
    if features["partial"] or features["unavailable"] or features["encrypted"]:
        detail += " Uninspected, encrypted, unsupported, or partial content limits this classification."
    completion = features["analysis_status"]
    if completion == "unknown":
        completion = "not_recorded"

    return {
        "score": score,
        "display": f"{score}%",
        "status": "scored",
        "method": CONFIDENCE_METHOD,
        "calibration_status": CONFIDENCE_CALIBRATION_STATUS,
        "evidence_count": finding_count,
        "evidence_quality": "Strong" if quality >= .8 else "Moderate" if quality >= .5 else "Limited" if direct_support else "Insufficient",
        "analysis_completion_status": completion,
        "band": band.lower(),
        "components": {
            "policy_version": 3,
            "weighted_points": {key: round(value, 4) for key, value in contributions.items()},
            "raw_score": round(raw_score, 4),
            "applied_ceiling": min(limit for limit, _reason in caps),
            "caps": [{"maximum": limit, "reason": reason} for limit, reason in caps],
            "evidence_strength": round(support, 4),
            "evidence_quality": round(quality, 4),
            "modality_coverage": features["modality_coverage"],
            "inspection_coverage": round(features["coverage"], 4),
            "model_interpretation_complete": features["model_complete"],
            "model_interpretation_agrees": bool(model_agrees),
            "model_coverage": round(features["model_fraction"], 4),
            "consistency_measured": features["consistency_measured"],
            "consistent": features["consistent"],
            "llm_self_confidence_used": False,
        },
        "criteria_version": "deterministic_observation_support_v2",
        "explanation": detail,
        "criteria": {
            "direct_deterministic_support": bool(direct_support),
            "deterministic_support_scope": support_scope,
            "threat_assessment_supported": bool(threat_support),
            "threat_supporting_finding_count": threat_supporting_count,
            "independent_cross_source_corroboration": bool(independent_corroboration),
            "direct_finding_count": finding_count,
            "recorded_log_finding_count": log_finding_count,
            "highest_supported_severity": highest_supported_severity,
            "highest_observed_severity": highest_observed_severity,
            "independent_source_count": len(sources),
            "cross_source_match_count": len(matches) if len(sources) >= 2 else 0,
            "cross_evidence_match_count": len(matches),
        },
        "interpretation": CONFIDENCE_INTERPRETATION,
    }


def validate_confidence_assessment(value: Any) -> None:
    """Reject missing, nonfinite, boolean, out-of-range or unauditable scores."""
    if not isinstance(value, Mapping):
        raise ValueError("A numerical confidence assessment is required.")
    score = value.get("score")
    if (isinstance(score, bool) or not isinstance(score, (int, float))
            or not math.isfinite(score) or not 0 <= score <= 100):
        raise ValueError("Confidence score must be a finite number from 0 to 100.")
    for field in ("method", "explanation", "calibration_status", "interpretation"):
        if not isinstance(value.get(field), str) or not value[field].strip():
            raise ValueError(f"Confidence {field} is required.")
    if not isinstance(value.get("components"), Mapping) or not value["components"]:
        raise ValueError("Confidence components are required.")
    if type(value.get("evidence_count")) is not int or value["evidence_count"] < 0:
        raise ValueError("Confidence evidence_count must be a nonnegative integer.")


def ensure_result_confidence(result: dict[str, Any], *, historical: bool = False) -> dict[str, Any]:
    """Attach one canonical estimate and storage aliases to a final security result.

    Historical estimates are retrospective calculations from retained evidence,
    never represented as scores measured when the old analysis originally ran.
    The caller is responsible for preserving its original historical snapshot.
    """
    if not isinstance(result, dict):
        raise ValueError("Security analysis result must be an object.")
    assessment = calculate_confidence_assessment(
        result.get("threat_assessment"), result.get("deterministic_findings"),
        result.get("cross_verification"), result,
    )
    if historical:
        assessment["origin"] = "retrospective_saved_evidence"
        assessment["explanation"] = (
            "Retrospective estimate computed now from retained evidence; this is not an original historical score. "
            + assessment["explanation"]
        )
        assessment["components"]["historical_recalculation"] = True
    else:
        assessment["origin"] = "current_analysis"
    validate_confidence_assessment(assessment)
    fields = {"confidence_score": assessment["score"], "confidence": assessment["score"],
              "confidence_method": assessment["method"], "confidence_explanation": assessment["explanation"],
              "confidence_calibration_status": assessment["calibration_status"], "confidence_components": assessment["components"],
              "confidence_status": "scored", "confidence_display": assessment["display"], "confidence_assessment": assessment}
    result.update(fields)
    if isinstance(result.get("report_metadata"), dict):
        result["report_metadata"].update(fields)
    return result
