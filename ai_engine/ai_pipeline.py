
import os
import re
from functools import wraps
from typing import Callable

from ai_engine.pdf_processor import extract_pdf_text
from ai_engine.ocr_processor import extract_image_text
from ai_engine.file_analyzer import analyze_file
from ai_engine.analysis_text import (
    is_unsupported_clearance_claim,
    remove_archive_inspection_narrative,
)
from ai_engine.evidence_extractor import extract_evidence
from ai_engine.cross_verifier import (
    has_supported_credential_request,
    has_supported_financial_request,
    verify_evidence,
)
from ai_engine.llm_processor import MODEL_NAME, analyze_with_llm
from ai_engine.consistency_checker import validate_consistency
from ai_engine.analysis_policy import use_analysis_budget
from ai_engine.assessment import (
    align_model_result_with_assessment,
    create_threat_assessment,
)
from ai_engine.confidence import ensure_result_confidence


def _shared_analysis_budget(function):
    """Keep the complete pipeline and its recursive file work on one budget."""
    @wraps(function)
    def wrapped(*args, **kwargs):
        filename = (
            kwargs.get("display_filename")
            or kwargs.get("file_path")
            or kwargs.get("image_path")
            or kwargs.get("pdf_path")
            or (args[1] if len(args) > 1 else "")
        )
        with use_analysis_budget(filename) as budget:
            result = function(*args, **kwargs)
            if isinstance(result, dict):
                result["analysis_budget"] = budget.snapshot()
                result["analysis_budget"]["scope"] = "complete_analysis_pipeline"
                # Score the final classification only after all extraction,
                # coverage, consistency and model outcomes are available.
                ensure_result_confidence(result)
            return result
    return wrapped


# ---------------------------------------------------------
# URL extraction
# ---------------------------------------------------------

def extract_url_from_text(text: str) -> str:
    """
    Extract the first HTTP/HTTPS URL from text.
    """

    if not text:
        return ""

    match = re.search(
        r"https?://[^\s]+",
        text
    )

    if match:

        return match.group(
            0
        ).rstrip(
            ".,!?;:)"
        )

    return ""


def _set_undetermined_model_result(
    result: dict,
    reason: str,
    claimed_category: str | None = None,
) -> None:
    """Represent unsupported model labels as an incomplete, non-clear result."""
    result.update({
        "threat_category": "Unknown",
        "risk_level": "Unknown",
        "confidence": None,
        "confidence_status": "not_calibrated",
        "analysis_status": "incomplete",
        "retryable": False,
        "evidence": [],
        "explanation": reason,
        "recommended_action": "Cannot Determine Safely",
    })
    if claimed_category:
        result["model_claimed_category"] = claimed_category


def _apply_deterministic_safety_rules(
    llm_result: dict,
    cross_verification: dict,
    file_analysis: dict | None,
) -> tuple[dict, list[str]]:
    """Preserve strong deterministic evidence when model output disagrees."""
    result = dict(llm_result) if isinstance(llm_result, dict) else {}
    findings = []

    credential = (cross_verification or {}).get("credential_request_evidence", {})
    credential = credential if isinstance(credential, dict) else {}
    credential_supported = has_supported_credential_request(credential)
    financial_request_supported = has_supported_financial_request(credential)
    meaningful_urls = (cross_verification or {}).get("meaningful_suspicious_urls", [])
    meaningful_urls = meaningful_urls if isinstance(meaningful_urls, list) else []
    document_threat_evidence = (cross_verification or {}).get(
        "document_threat_evidence", []
    )
    document_threat_evidence = (
        [
            item for item in document_threat_evidence
            if isinstance(item, dict) and item.get("text")
        ]
        if isinstance(document_threat_evidence, list)
        else []
    )
    document_security_evidence = (cross_verification or {}).get(
        "document_security_evidence", []
    )
    document_security_evidence = (
        [
            item for item in document_security_evidence
            if isinstance(item, dict) and item.get("text")
        ]
        if isinstance(document_security_evidence, list)
        else []
    )
    security = (file_analysis or {}).get("security_analysis", {})
    security = security if isinstance(security, dict) else {}
    indicators = security.get("suspicious_indicators", [])
    indicators = indicators if isinstance(indicators, list) else []
    raw_static_indicators = list(indicators)

    # Re-check model classifications at the pipeline boundary. The local model
    # can repeat a credential claim even if its own adapter rejected it.
    if (
        result.get("threat_category") == "Credential Theft"
        and not credential_supported
    ):
        if financial_request_supported:
            category, risk = "Scam/Fraud", "Medium"
        elif document_threat_evidence:
            category, risk = "Phishing", "Medium"
        elif (cross_verification or {}).get("url_impersonation_evidence"):
            category, risk = "Phishing", "Medium"
        elif security.get("suspicious") and indicators:
            category, risk = "Suspicious File", "Medium"
        else:
            _set_undetermined_model_result(
                result,
                "No source-linked text supports the model's Credential Theft classification. "
                "The result remains undetermined; this content has not been cleared as safe.",
                "Credential Theft",
            )
            category, risk = None, None
        if category is not None:
            result.update({
                "threat_category": category,
                "risk_level": risk,
                "confidence": None,
                "confidence_status": "not_calibrated",
                "evidence": [],
                "explanation": (
                    "The extracted text contains no explicit credential disclosure request. "
                    "Credential Theft is not established by the available evidence."
                ),
                "recommended_action": (
                    "Verify unexpected requests through a trusted channel."
                ),
            })
        findings.append(
            "The model's Credential Theft classification had no matching credential-disclosure evidence."
        )

    if (
        result.get("threat_category") == "Suspicious Link"
        and not meaningful_urls
    ):
        if credential_supported:
            result.update({
                "threat_category": "Credential Theft",
                "risk_level": "High" if credential.get(
                    "credential_request_urgency_indicators",
                    credential.get("urgency_indicators", False),
                ) else "Medium",
                "explanation": (
                    "The extracted text contains an explicit credential disclosure request, "
                    "but available URL evidence does not establish a suspicious link."
                ),
                "recommended_action": (
                    "Do not disclose credentials or authentication codes. Verify the request through a trusted channel."
                ),
            })
        elif financial_request_supported:
            result.update({
                "threat_category": "Scam/Fraud",
                "risk_level": "Medium",
                "explanation": (
                    "The extracted text contains a financial information request, "
                    "but available URL evidence does not establish a suspicious link."
                ),
                "recommended_action": (
                    "Do not share financial information until the request has been verified."
                ),
            })
        elif security.get("suspicious") and indicators:
            result.update({
                "threat_category": "Suspicious File",
                "risk_level": "Medium",
                "explanation": (
                    "Static file indicators were found, but the URL evidence does not support a Suspicious Link classification."
                ),
                "recommended_action": (
                    "Review the static file indicators before opening or executing the attachment."
                ),
            })
        else:
            _set_undetermined_model_result(
                result,
                "The URL did not contain meaningful static risk indicators. "
                "That does not establish that the content is safe, so the assessment remains undetermined.",
                "Suspicious Link",
            )
        findings.append(
            "The model's Suspicious Link classification had no meaningful URL risk evidence."
        )

    if credential_supported:
        kinds = credential.get("credential_request_types") or ["authentication secrets"]
        credential_urgency = credential.get(
            "credential_request_urgency_indicators",
            credential.get("urgency_indicators", False),
        )
        source_evidence = [
            f"{item['source']}: {item['text']}"
            for item in credential.get("supporting_evidence", [])
            if isinstance(item, dict)
            and item.get("kind") == "credential_request"
            and item.get("source")
            and item.get("text")
        ][:5]
        findings.extend(
            f"Explicit credential disclosure request in {item['source']}: \"{item['text']}\""
            for item in credential.get("supporting_evidence", [])
            if isinstance(item, dict)
            and item.get("kind") == "credential_request"
            and item.get("source")
            and item.get("text")
        )
        if not source_evidence:
            # This should not occur after has_supported_credential_request,
            # but keep the report fail-closed if a future source is added.
            result.update({
                "threat_category": "Unknown",
                "risk_level": "Unknown",
                "evidence": [],
                "explanation": "Credential Theft could not be tied to a source excerpt.",
                "recommended_action": "Review the extracted text before acting on the analysis.",
            })
            return result, list(dict.fromkeys(findings))
        result.update({
            "threat_category": "Credential Theft",
            "risk_level": "High" if credential_urgency else "Medium",
            "confidence": None,
            "confidence_status": "not_calibrated",
            "evidence": source_evidence,
            "explanation": (
                "Deterministic cross-evidence checks found an explicit request for "
                + ", ".join(str(kind) for kind in kinds[:4])
                + ". Supporting extracted text: "
                + "; ".join(source_evidence)
                + ". This is a credential-theft risk classification; it does not "
                "establish that credentials were actually stolen."
            ).strip(),
            "recommended_action": (
                "Do not provide passwords or authentication codes. Verify the request through a trusted channel."
            ),
        })

    if document_threat_evidence:
        findings.extend(
            "Deterministic "
            + str(item.get("kind") or "document threat")
            + " evidence in "
            + str(item.get("source") or "extracted text")
            + f': "{str(item.get("text") or "")[:500]}"'
            for item in document_threat_evidence[:10]
        )
        first = document_threat_evidence[0]
        current_document_category = str(result.get("threat_category") or "").strip()
        payment_category_needs_alignment = (
            first.get("kind") == "payment_diversion_lure"
            and current_document_category in {
                "Phishing", "Scam/Fraud", "Social Engineering", "Impersonation",
                "Other Suspicious Communication",
            }
        )
        source_lure_needs_alignment = (
            first.get("kind") in {
                "delivery_payment_lure", "sensitive_information_lure",
                "urgent_account_restriction",
            }
            and not credential_supported
            and not financial_request_supported
        )
        if current_document_category in {
            "", "Unknown", "No Threat Detected", "Benign Indicators Observed",
            "Suspicious Link", "Suspicious File",
        } or payment_category_needs_alignment or source_lure_needs_alignment:
            # Preserve the model opinion separately from evidence-based public
            # fields. Model prose never becomes a canonical finding.
            result.setdefault("model_interpretation", {
                key: llm_result.get(key)
                for key in ("threat_category", "risk_level", "explanation", "analysis_status")
            })
            result["model_interpretation"]["claims_status"] = "unverified_model_interpretation"
            kind = first.get("kind")
            evidence = [
                f'{item.get("source") or "extracted text"}: "{item.get("text")}"'
                for item in document_threat_evidence[:5]
                if isinstance(item, dict) and item.get("text")
            ]
            if kind == "document_share_install_lure":
                explanation = (
                    "The extracted content combines a shared-document notice with a "
                    "viewer or software installation/update demand presented as "
                    "necessary to access its contents. This supports a phishing "
                    "classification; it does not establish that software was installed "
                    "or executed."
                )
                action = (
                    "Do not install the viewer or follow the document link. Verify the "
                    "share through a known official channel."
                )
                category = "Phishing"
            elif kind == "payment_diversion_lure":
                context = first.get("reported_context")
                simulation_disclosed = (
                    isinstance(context, dict)
                    and context.get("simulation_disclosed") is True
                )
                explanation = (
                    "The extracted content combines a request to transfer money to a "
                    "changed payment destination with language discouraging independent "
                    "verification or bypassing normal payment controls. This supports a "
                    "payment-diversion scam risk classification, but does not establish "
                    "that the request is authentic or that a payment occurred."
                )
                if simulation_disclosed:
                    explanation += " The presentation labels the scenario as simulated or fictional."
                action = (
                    "Do not act on changed payment instructions until they are verified "
                    "through the established procurement process and a trusted contact method."
                )
                category = "Scam/Fraud"
            elif kind == "delivery_payment_lure":
                explanation = (
                    "The extracted content combines a delivery or parcel pretext, a handling or "
                    "redelivery fee request and an urgent deadline. These source-linked "
                    "social-engineering indicators support a phishing assessment; they "
                    "do not establish that a payment occurred or a system was compromised."
                )
                action = "Verify the delivery through the carrier's known official service before paying."
                category = "Phishing"
            elif kind == "sensitive_information_lure":
                explanation = (
                    "The extracted content combines a request for sensitive personal "
                    "or student identification details with a short deadline "
                    "or threatened application removal. This supports a phishing "
                    "assessment; it does not establish that information was disclosed "
                    "or an account was compromised."
                )
                action = "Verify the award with the institution through a known contact before sharing personal details."
                category = "Phishing"
            else:
                explanation = (
                    "The extracted content combines an account restriction or lock "
                    "threat with an urgent verification or recovery demand. This "
                    "supports a phishing classification; it does not establish that "
                    "the account was accessed or changed."
                )
                action = (
                    "Do not use links in the notice. Check the account through its "
                    "known official app or website."
                )
                category = "Phishing"
            context = first.get("reported_context")
            if isinstance(context, dict) and context.get("simulation_disclosed") and kind != "payment_diversion_lure":
                explanation += " The source describes fictional or training content; this is an assessment of its wording."
            if (cross_verification or {}).get("reserved_test_domains"):
                explanation += " Reserved example URLs are test references and do not provide evidence of malicious infrastructure."
            result.update({
                "threat_category": category,
                "risk_level": "Medium",
                "confidence": None,
                "confidence_status": "not_calibrated",
                "evidence": evidence,
                "explanation": explanation,
                "recommended_action": action,
            })

    if document_security_evidence:
        for item in document_security_evidence[:5]:
            children = item.get("structured_findings")
            children = children if isinstance(children, list) else []
            if children:
                findings.extend(
                    "Document-described indicator "
                    + str(child.get("indicator_type") or "suspicious activity")
                    + f': "{str(child.get("matched_evidence") or "")[:320]}"'
                    for child in children
                    if isinstance(child, dict) and child.get("matched_evidence")
                )
            elif item.get("text"):
                findings.append(
                    "Document-described suspicious activity: "
                    + str(item.get("text"))[:700]
                )

        # A document can report suspicious script behavior even when the
        # attachment itself contains no executable code. Keep that evidence
        # distinct from phishing lures, URL indicators, and executable scans.
        if (
            not document_threat_evidence
            and not credential_supported
            and not financial_request_supported
            and not meaningful_urls
            and not (cross_verification or {}).get("url_impersonation_evidence")
        ):
            item = document_security_evidence[0]
            source = str(item.get("source") or "document")
            indicators = item.get("indicators")
            indicators = indicators if isinstance(indicators, list) else []
            children = item.get("structured_findings")
            children = [
                child for child in children
                if isinstance(child, dict) and child.get("matched_evidence")
            ] if isinstance(children, list) else []
            indicator_names = list(dict.fromkeys(
                str(child.get("indicator_type") or "") for child in children
                if child.get("indicator_type")
            )) or [str(value) for value in indicators]
            indicator_summary = "; ".join(indicator_names[:5])
            model_evidence = []
            seen_excerpts = set()
            for child in children[:5]:
                excerpt = " ".join(str(child.get("matched_evidence") or "").split())
                excerpt_key = excerpt.casefold()
                if not excerpt or excerpt_key in seen_excerpts:
                    continue
                seen_excerpts.add(excerpt_key)
                model_evidence.append(
                    f"{source} [{child.get('indicator_type') or 'reported indicator'}]: {excerpt}"
                )
            context = item.get("reported_context")
            context = context if isinstance(context, dict) else {}
            context_note = ""
            if context.get("simulation_disclosed") and context.get(
                "referenced_payload_not_provided"
            ):
                context_note = (
                    " The document describes a simulated or fictionalized scenario and "
                    "states that the referenced script or payload was not provided."
                )
            elif context.get("simulation_disclosed"):
                context_note = " The document describes a simulated or fictionalized scenario."
            elif context.get("referenced_payload_not_provided"):
                context_note = " The document states that the referenced script or payload was not provided."
            result.update({
                "threat_category": "Suspicious File",
                "risk_level": "Medium",
                "confidence": None,
                "confidence_status": "not_calibrated",
                "evidence": model_evidence,
                "explanation": (
                    f"The extracted document describes {len(indicator_names)} distinct "
                    f"suspicious script-related indicators ({indicator_summary}). This "
                    "supports a Suspicious File review classification at Medium risk: "
                    "the signals warrant review, but the report text does not independently "
                    "verify the described activity. High risk requires strong deterministic "
                    "support such as an urgent credential or financial disclosure demand, "
                    "or direct evidence of credential harvesting, persistence/autorun, a "
                    "suspicious import, launch action, dangerous script execution, or "
                    "encoded/obfuscated execution. Critical risk requires direct, strong "
                    "evidence of an immediately severe threat. This document alone meets "
                    "neither higher-risk threshold."
                    + context_note
                    + " The document does not establish that a command ran, persistence "
                    "was created, a system was infected, or a real incident occurred."
                ),
                "recommended_action": (
                    "Do not execute any script referenced by the report. Verify its "
                    "observations against trusted endpoint records and inspect the "
                    "original artifact in an isolated environment."
                ),
            })

    financial_request = financial_request_supported
    url_impersonation = (cross_verification or {}).get(
        "url_impersonation_evidence", []
    )
    url_impersonation = url_impersonation if isinstance(url_impersonation, list) else []
    if financial_request:
        findings.append(
            "Deterministic checks found an explicit request for banking or payment information."
        )
    for item in url_impersonation[:5]:
        if not isinstance(item, dict):
            continue
        brands = item.get("brands") if isinstance(item.get("brands"), list) else []
        findings.append(
            "Static URL checks found a hostname resembling "
            + (", ".join(str(brand) for brand in brands) or "a known brand")
            + " outside its recognized domains. This resemblance is a review signal, not proof of malicious activity."
        )

    current_category = str(result.get("threat_category") or "Unknown").strip()
    if (
        not credential_supported
        and (financial_request or url_impersonation)
        and current_category in {
            "", "Unknown", "No Threat Detected", "Benign Indicators Observed"
        }
    ):
        reasons = []
        if financial_request:
            reasons.append("an explicit request for banking or payment information")
        if url_impersonation:
            reasons.append("a hostname resembling a known brand outside its recognized domain")
        reserved_domains = (cross_verification or {}).get("reserved_test_domains", [])
        reserved_note = (
            " A reserved test domain was present; it was not treated as a live malicious website."
            if reserved_domains else ""
        )
        result.update({
            "threat_category": "Phishing",
            "risk_level": "High" if credential.get("urgency_indicators") else "Medium",
            "confidence": None,
            "confidence_status": "not_calibrated",
            "explanation": (
                "Static checks found " + " and ".join(reasons) + ". "
                "These are phishing risk signals, not proof of malicious activity."
                + reserved_note + " "
                + str(result.get("explanation", "")).strip()
            ).strip(),
            "recommended_action": (
                "Do not share financial information. Verify the request and its destination through a trusted channel."
            ),
        })

    indicators = [
        str(item.get("indicator") or item) if isinstance(item, dict) else str(item)
        for item in indicators
    ]
    if security.get("suspicious") and indicators:
        findings.extend(indicators[:10])
        critical_terms = (
            "path traversal", "symbolic-link", "download followed by execution",
            "credential harvesting", "persistence or autorun", "suspicious import",
            "launch action", "extreme compression", "does not match detected content",
            "dangerous script", "encoded or obfuscated",
        )
        if result.get("threat_category") in {None, "No Threat Detected", "Unknown"}:
            risk = "Medium" if any(
                term in indicator.lower()
                for indicator in indicators
                for term in critical_terms
            ) else "Low"
            result.update({
                "threat_category": "Suspicious File",
                "risk_level": risk,
                "confidence": None,
                "confidence_status": "not_calibrated",
                "explanation": (
                    "Static file checks found potentially suspicious indicators. These are risk signals, "
                    "not proof that the file is malicious. "
                    + str(result.get("explanation", "")).strip()
                ).strip(),
                "recommended_action": (
                    "Do not open or execute the file until its static findings have been reviewed."
                ),
            })

    if (
        result.get("threat_category") == "Suspicious File"
        and not (security.get("suspicious") and indicators)
        and not document_threat_evidence
        and not document_security_evidence
    ):
        _set_undetermined_model_result(
            result,
            "Static file checks did not substantiate the model's Suspicious File classification. "
            "The result remains undetermined; this content has not been cleared as safe.",
            "Suspicious File",
        )
        findings.append(
            "The model's Suspicious File classification had no supporting static file indicators."
        )

    meaningful_threat_support = bool(
        credential_supported
        or financial_request_supported
        or document_threat_evidence
        or document_security_evidence
        or url_impersonation
        or meaningful_urls
        or (security.get("suspicious") and indicators)
    )
    threat_categories = {
        "Phishing", "Scam/Fraud", "Impersonation", "Suspicious Link",
        "Suspicious File", "Social Engineering", "Other Suspicious Communication",
    }
    if (
        result.get("threat_category") in threat_categories
        and not meaningful_threat_support
    ):
        claimed_category = result.get("threat_category")
        _set_undetermined_model_result(
            result,
            f"The model suggested {claimed_category}, but the extracted evidence did not substantiate that classification. "
            "The result remains undetermined; this content has not been cleared as safe.",
            claimed_category,
        )
        findings.append(
            f"The model's {claimed_category} classification had no meaningful extracted or static evidence."
        )

    credential_request_urgent = credential.get(
        "credential_request_urgency_indicators",
        credential.get("urgency_indicators", False),
    )
    financial_request_urgent = credential.get(
        "financial_request_urgency_indicators", False
    )
    if (
        financial_request_supported
        and financial_request_urgent
        and result.get("threat_category") not in {"No Threat Detected", "Unknown"}
    ):
        result["risk_level"] = "High"
    independently_observed_indicators = [
        indicator for indicator in raw_static_indicators
        if not (
            isinstance(indicator, dict)
            and indicator.get("observation_scope") == "reported_in_document_text"
        )
    ]
    strong_high_support = bool(
        (credential_supported and credential_request_urgent)
        or (financial_request_supported and financial_request_urgent)
    ) or any(
        term in (
            str(indicator.get("indicator") or indicator).lower()
            if isinstance(indicator, dict) else str(indicator).lower()
        )
        for indicator in (
            item for item in independently_observed_indicators
        )
        for term in (
            "download followed by execution",
            "credential harvesting",
            "persistence or autorun",
            "suspicious import",
            "launch action",
            "dangerous script",
            "encoded or obfuscated",
        )
    )
    if result.get("risk_level") in {"High", "Critical"} and not strong_high_support:
        if meaningful_threat_support:
            result["risk_level"] = "Medium"
            result["explanation"] = (
                f"Deterministic evidence supports {result.get('threat_category') or 'this threat'} "
                "at Medium risk. No direct evidence met the configured High or Critical risk threshold."
            )
        else:
            _set_undetermined_model_result(
                result,
                "High severity was not supported by extracted evidence. "
                "The result remains undetermined; this content has not been cleared as safe.",
                str(result.get("threat_category") or "Unknown"),
            )
        result["confidence"] = None
        result["confidence_status"] = "not_calibrated"
        findings.append(
            "High or Critical model severity was capped because no strong deterministic evidence supported it."
        )

    return result, list(dict.fromkeys(findings))


# ---------------------------------------------------------
# Universal security analysis
# ---------------------------------------------------------

def analysis_stage_definitions(
    file_path: str = "",
    image_path: str = "",
    pdf_path: str = "",
) -> list[dict[str, str]]:
    """Return the real, ordered milestones for this input."""
    stages = [{"id": "url_detection", "label": "Checking message URLs"}]
    if file_path:
        stages.append({
            "id": "file_inspection",
            "label": "Identifying file type and extracting text safely",
        })
    if (image_path and os.path.exists(image_path)) or (pdf_path and os.path.exists(pdf_path)):
        stages.append({"id": "legacy_text_extraction", "label": "Extracting image or PDF text"})
    stages.extend([
        {"id": "evidence_extraction", "label": "Extracting security evidence"},
        {"id": "cross_verification", "label": "Cross-checking evidence"},
        {"id": "local_llm_analysis", "label": f"Running local AI analysis ({MODEL_NAME})"},
        {"id": "consistency_validation", "label": "Validating the analysis"},
    ])
    return stages


@_shared_analysis_budget
def run_security_analysis(
    message_text: str = "",
    file_path: str = "",
    image_path: str = "",
    pdf_path: str = "",
    url: str = "",
    progress_callback: Callable[[str, str, str], None] | None = None,
    display_filename: str | None = None,
) -> dict:
    """
    Run the complete security-analysis pipeline.
    """

    stages = analysis_stage_definitions(file_path, image_path, pdf_path)
    stage_statuses = {stage["id"]: "pending" for stage in stages}

    def report(stage_id: str, status: str, label_override: str | None = None) -> None:
        if stage_id in stage_statuses:
            stage_statuses[stage_id] = status
        if progress_callback is None:
            return
        stage = next((item for item in stages if item["id"] == stage_id), None)
        if stage is None:
            return
        try:
            progress_callback(stage_id, label_override or stage["label"], status)
        except Exception:
            # Progress reporting must never alter security-analysis behavior.
            pass

    if progress_callback is not None:
        for stage in stages:
            report(stage["id"], "pending")

    def begin(stage_id: str) -> None:
        report(stage_id, "running")

    def finish(stage_id: str) -> None:
        report(stage_id, "completed")

    # -----------------------------------------------------
    # 1. Detect URL inside message
    # -----------------------------------------------------

    begin("url_detection")
    if not url:
        url = extract_url_from_text(message_text)
    finish("url_detection")

    # -----------------------------------------------------
    # 2. Universal file analysis
    # -----------------------------------------------------

    file_analysis = None

    if file_path:
        begin("file_inspection")

        def report_file_progress(detail: str) -> None:
            report("file_inspection", "running", detail)

        file_analysis = analyze_file(
            file_path,
            display_filename=display_filename,
            progress_callback=(
                report_file_progress if progress_callback is not None else None
            ),
        )
        file_status = (file_analysis or {}).get("analysis_status")
        if file_status == "partial":
            security_details = (file_analysis or {}).get("security_analysis") or {}
            warning_detail = (
                (file_analysis or {}).get("error")
                or (security_details.get("message") if isinstance(security_details, dict) else None)
                or "Attachment inspection was incomplete."
            )
            report(
                "file_inspection",
                "warning",
                f"Partial inspection: {str(warning_detail).strip()}",
            )
        elif file_status == "failed":
            security_details = (file_analysis or {}).get("security_analysis") or {}
            failure_detail = (
                (file_analysis or {}).get("error")
                or (security_details.get("message") if isinstance(security_details, dict) else None)
                or "Supported file processing failed."
            )
            report("file_inspection", "failed", str(failure_detail).strip())
        elif file_status in {"unsupported", "unsupported_or_corrupt"}:
            failure_detail = (file_analysis or {}).get("error") or "File type could not be inspected."
            report(
                "file_inspection",
                "failed",
                str(failure_detail).strip(),
            )
        else:
            finish("file_inspection")

    # -----------------------------------------------------
    # 3. Backward compatibility with old parameters
    # -----------------------------------------------------

    image_text = ""

    has_legacy_extraction = (
        image_path
        and os.path.exists(image_path)
    ) or (
        pdf_path
        and os.path.exists(pdf_path)
    )
    if has_legacy_extraction:
        begin("legacy_text_extraction")
    if image_path and os.path.exists(image_path):
        image_text = extract_image_text(
            image_path
        )

    pdf_text = ""

    if pdf_path and os.path.exists(pdf_path):
        pdf_text = extract_pdf_text(
            pdf_path
        )
    if has_legacy_extraction:
        finish("legacy_text_extraction")

    # -----------------------------------------------------
    # 4. Separate attachment evidence
    # -----------------------------------------------------

    document_text = ""
    spreadsheet_text = ""
    presentation_text = ""

    if file_analysis:

        category = file_analysis.get(
            "category",
            "unknown"
        )

        extracted_text = file_analysis.get(
            "extracted_text",
            ""
        )

        if isinstance(file_analysis.get("log_analysis"), dict):
            # A log records historical activity. Its event messages are not
            # direct requests from the sender or proof the attachment is malware.
            # The streaming log rules supply their own complete, source-linked
            # evidence; keep raw text in file_analysis for reporting only.
            pass

        elif category == "image":

            image_text = extracted_text

        elif category == "pdf":

            pdf_text = extracted_text

        elif category == "document":

            document_text = extracted_text

        elif category == "spreadsheet":

            spreadsheet_text = extracted_text

        elif category == "presentation":

            presentation_text = extracted_text

        elif extracted_text:
            # Feed safely extracted archive, source, executable-string and
            # unknown-format text into the existing evidence/URL pipeline.
            document_text = extracted_text

    # -----------------------------------------------------
    # 5. Extract multimodal evidence
    # -----------------------------------------------------

    begin("evidence_extraction")
    evidence = extract_evidence(

        message_text=message_text,

        image_text=image_text,

        pdf_text=pdf_text,

        document_text=document_text,

        spreadsheet_text=spreadsheet_text,

        presentation_text=presentation_text,

        url=url,

        file_analysis=file_analysis
    )

    # -----------------------------------------------------
    # 6. Add universal file information
    # -----------------------------------------------------

    evidence["file_analysis"] = (
        file_analysis
    )
    log_analysis = (file_analysis or {}).get("log_analysis")
    if isinstance(log_analysis, dict):
        evidence["security_log_analysis"] = log_analysis
    finish("evidence_extraction")

    # -----------------------------------------------------
    # 7. Cross-evidence verification
    # -----------------------------------------------------

    begin("cross_verification")
    cross_verification = verify_evidence(
        evidence
    )

    evidence["cross_verification"] = (
        cross_verification
    )
    finish("cross_verification")

    # -----------------------------------------------------
    # 8. Local LLM analysis
    # -----------------------------------------------------

    begin("local_llm_analysis")

    def report_llm_request_state(status: str, detail: str | None = None) -> None:
        label = detail or (
            f"Waiting for local model capacity ({MODEL_NAME})"
            if status == "waiting"
            else f"Running local AI analysis ({MODEL_NAME})"
        )
        label = label.replace("Running local LLM analysis", "Running local AI analysis")
        report("local_llm_analysis", status, label)

    llm_result = analyze_with_llm(
        evidence,
        progress_callback=report_llm_request_state,
    )
    archive_security = ((file_analysis or {}).get("security_analysis") or {})
    if (file_analysis or {}).get("category") == "archive":
        concise_explanation = remove_archive_inspection_narrative(
            llm_result.get("explanation"),
            archive_security.get("message"),
        )
        archive_status = str((file_analysis or {}).get("analysis_status") or "").lower()
        archive_incomplete = archive_status not in {"analyzed", "complete"}
        for key in (
            "members_incomplete_count",
            "members_encrypted_count",
            "members_skipped_count",
            "members_failed_count",
        ):
            value = archive_security.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                archive_incomplete = True
        file_members = archive_security.get("regular_file_members_count")
        inspected_members = archive_security.get("members_inspected_count")
        if (
            isinstance(file_members, int)
            and not isinstance(file_members, bool)
            and isinstance(inspected_members, int)
            and not isinstance(inspected_members, bool)
            and inspected_members < file_members
        ):
            archive_incomplete = True
        llm_result["explanation"] = (
            "The inspected evidence does not support a settled threat assessment."
            if archive_incomplete
            else concise_explanation or "The available evidence does not establish a threat."
        )
        model_evidence = llm_result.get("evidence")
        if isinstance(model_evidence, list):
            cleaned_evidence = []
            seen_evidence = set()
            for item in model_evidence:
                cleaned = remove_archive_inspection_narrative(
                    item,
                    archive_security.get("message"),
                )
                if not cleaned or (
                    archive_incomplete and is_unsupported_clearance_claim(cleaned)
                ):
                    continue
                key = cleaned.casefold()
                if key not in seen_evidence:
                    seen_evidence.add(key)
                    cleaned_evidence.append(cleaned)
            llm_result["evidence"] = cleaned_evidence
    if llm_result.get("analysis_status") == "incomplete":
        report("local_llm_analysis", "failed")
    else:
        finish("local_llm_analysis")

    llm_result, deterministic_findings = _apply_deterministic_safety_rules(
        llm_result,
        cross_verification,
        file_analysis,
    )
    log_findings = cross_verification.get("security_log_findings", [])
    if isinstance(log_findings, list):
        deterministic_findings = list(dict.fromkeys([
            *deterministic_findings,
            *[
                f"Log rule {item['rule_id']}: {item.get('explanation') or item.get('matched_evidence')}"
                for item in log_findings
                if isinstance(item, dict) and item.get("rule_id")
            ],
        ]))

    # -----------------------------------------------------
    # 9. Consistency validation
    # -----------------------------------------------------

    begin("consistency_validation")
    consistency_check = validate_consistency(
        llm_result
    )
    validation_passed = (
        isinstance(consistency_check, dict)
        and consistency_check.get("is_consistent") is True
    )
    if validation_passed:
        finish("consistency_validation")
    else:
        report("consistency_validation", "failed")
        if not isinstance(llm_result, dict):
            llm_result = {}
        was_already_incomplete = llm_result.get("analysis_status") == "incomplete"
        retryable_after_validation = (
            bool(llm_result.get("retryable", False))
            if was_already_incomplete
            else True
        )
        warnings = consistency_check.get("warnings", []) if isinstance(consistency_check, dict) else []
        warning_summary = "; ".join(
            str(warning).strip()
            for warning in warnings[:3]
            if str(warning).strip()
        ) if isinstance(warnings, list) else ""
        validation_reason = warning_summary or "One or more required consistency checks did not pass."
        existing_explanation = str(llm_result.get("explanation", "")).strip()
        llm_result["analysis_status"] = "incomplete"
        llm_result["retryable"] = retryable_after_validation
        llm_result["explanation"] = (
            f"{existing_explanation} Analysis validation failed: {validation_reason} "
            "Do not treat this result as a completed security assessment."
        ).strip()
        llm_result["recommended_action"] = (
            "Retry the security analysis. Do not treat the message or attachment as cleared or safe."
        )

    # -----------------------------------------------------
    # 10. Return complete analysis
    # -----------------------------------------------------

    file_status = (file_analysis or {}).get("analysis_status")
    extraction_details = (file_analysis or {}).get("content_extraction_details")
    extraction_details = extraction_details if isinstance(extraction_details, dict) else {}
    coverage_notes = extraction_details.get("coverage_notes")
    coverage_notes = [
        note.strip() for note in coverage_notes
        if isinstance(note, str) and note.strip()
    ] if isinstance(coverage_notes, list) else []
    if file_status == "unsupported":
        analysis_status = "unsupported"
    elif file_status == "failed":
        analysis_status = "failed"
    elif file_status in {"partial", "unsupported_or_corrupt"}:
        analysis_status = "partial"
    elif llm_result.get("analysis_status") == "incomplete":
        analysis_status = "partial"
    elif not validation_passed:
        analysis_status = "failed"
    elif deterministic_findings or coverage_notes:
        analysis_status = "completed_with_warnings"
    else:
        analysis_status = "completed"

    threat_assessment = create_threat_assessment(
        llm_result.get("threat_category"),
        llm_result.get("risk_level"),
        analysis_status,
        log_analysis=log_analysis,
        normalized_evidence=cross_verification.get("normalized_evidence"),
        file_analysis=file_analysis,
    )
    archive_log_analysis = cross_verification.get("archive_log_analysis")
    if isinstance(archive_log_analysis, dict):
        recorded_assessment = create_threat_assessment(
            "Unknown", "Unknown", analysis_status,
            log_analysis=archive_log_analysis,
            normalized_evidence=cross_verification.get("normalized_evidence"),
        )
        risk_order = {"Undetermined": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
        if (
            threat_assessment.get("outcome") != "Threat Detected"
            or (recorded_assessment.get("outcome") == "Threat Detected"
                and risk_order.get(recorded_assessment.get("risk_level"), 0)
                > risk_order.get(threat_assessment.get("risk_level"), 0))
        ):
            threat_assessment = recorded_assessment
    align_model_result_with_assessment(llm_result, threat_assessment)
    model_error_text = " ".join((
        str(llm_result.get("technical_error") or ""),
        str(llm_result.get("explanation") or ""),
    )).lower()
    reported_model_status = llm_result.get("model_verification_status")
    if llm_result.get("analysis_status") == "complete":
        model_verification_status = "verified"
    elif reported_model_status in {"unavailable", "timed_out", "incomplete"}:
        model_verification_status = reported_model_status
    elif "deadline" in model_error_text or "timed out" in model_error_text or "timeout" in model_error_text:
        model_verification_status = "timed_out"
    elif "unavailable" in model_error_text or "not installed" in model_error_text or "could not be reached" in model_error_text:
        model_verification_status = "unavailable"
    else:
        model_verification_status = "incomplete"
    llm_result["model_verification_status"] = model_verification_status
    llm_result["threat_assessment"] = threat_assessment
    llm_result["recommended_action"] = threat_assessment["recommended_action"]

    # Scope notes describe successful configured inspection. They remain visible
    # without turning completed text/OCR work into failed or partial extraction.
    processing_warnings = list(coverage_notes)
    processing_errors = []
    limitations = []
    if file_analysis:
        file_security = file_analysis.get("security_analysis") or {}
        file_error = file_analysis.get("error") or file_security.get("error")
        if file_error:
            processing_errors.append(str(file_error))
        if file_status in {"partial", "failed", "unsupported", "unsupported_or_corrupt"}:
            if file_analysis.get("category") != "archive":
                limitations.append(str(
                    file_security.get("message")
                    or file_error
                    or "File content was not fully inspected."
                ))
    coverage = llm_result.get("llm_content_coverage")
    summary_review = isinstance(coverage, dict) and coverage.get("analysis_mode") == "deterministic_log_summary"
    if summary_review:
        limitations.append(
            "The local model reviews a bounded summary of deterministic log findings, "
            "not the full raw log. Deterministic scan coverage is reported separately."
        )
    if llm_result.get("analysis_status") == "incomplete":
        if summary_review:
            limitations.append(str(
                llm_result.get("technical_error")
                or "Some deterministic-summary chunks were not successfully reviewed by the local model."
            ))
            processing_errors.append("local_llm_analysis: " + str(
                llm_result.get("technical_error") or "Model summary verification did not complete."
            ))
        elif isinstance(coverage, dict):
            limitations.append(
                "The local model inspected "
                f"{coverage.get('llm_inspected_chars', 0):,} of "
                f"{coverage.get('source_extracted_chars', 0):,} extracted characters; "
                f"{coverage.get('llm_omitted_chars', 0):,} were omitted from model reasoning."
            )
        else:
            limitations.append(str(
                llm_result.get("technical_error")
                or "The local model assessment did not complete."
            ))
    if not validation_passed and isinstance(consistency_check, dict):
        processing_warnings.extend(
            str(warning) for warning in consistency_check.get("warnings", [])
        )
    processing_stages = [
        {**stage, "status": stage_statuses.get(stage["id"], "skipped")}
        for stage in stages
    ]

    result = {
        "analysis_status": analysis_status,
        "threat_assessment": threat_assessment,
        "model_verification_status": model_verification_status,
        "processing_stages": processing_stages,
        "stages_completed": [
            stage["id"] for stage in processing_stages if stage["status"] == "completed"
        ],
        "stages_skipped": [
            stage["id"] for stage in processing_stages if stage["status"] == "skipped"
        ],
        "processing_errors": list(dict.fromkeys(processing_errors)),
        "processing_warnings": list(dict.fromkeys(processing_warnings)),
        "analysis_limitations": list(dict.fromkeys(limitations)),
        "deterministic_findings": deterministic_findings,
        "file_analysis": file_analysis,

        "evidence": evidence,

        "cross_verification": (
            cross_verification
        ),

        "llm_analysis": llm_result,

        "consistency_check": consistency_check
    }
    if isinstance(log_analysis, dict) or isinstance(archive_log_analysis, dict):
        assessed_log = log_analysis if isinstance(log_analysis, dict) else archive_log_analysis
        result["deterministic_analysis_status"] = assessed_log.get("status", "partial")
        finding_count = len(log_findings) if isinstance(log_findings, list) else 0
        result["preliminary_assessment"] = {
            "scope": "reported_log_activity",
            "status": "review_required" if finding_count else "no_rule_matches",
            "finding_count": finding_count,
            "explanation": (
                "Deterministic rules identified recorded security signals requiring review. "
                "Recorded alerts and event severity do not establish verified compromise or a malicious attachment."
                if finding_count else
                "No configured security-log rules matched the inspected events. This does not establish safety."
            ),
        }
    elif (file_analysis or {}).get("category") == "document":
        result["deterministic_analysis_status"] = (
            "completed" if file_status == "analyzed" else file_status or "unavailable"
        )
    return result
