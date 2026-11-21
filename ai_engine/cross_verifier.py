import re

from ai_engine.url_processor import has_meaningful_url_risk
from ai_engine.document_evidence import (
    extract_document_lure_evidence,
    extract_payment_diversion_evidence,
    extract_suspicious_script_activity_evidence,
    strip_document_classification_annotations,
)
from ai_engine.evidence_schema import merge_evidence_records, normalize_evidence_records
from ai_engine.archive_evidence import (
    archive_container_indicators,
    collect_archive_log_analysis,
    collect_archive_member_analysis,
)


_SOURCE_LOCATION = re.compile(
    r"\[(?:SHEET:\s*[^\]\r\n]*?CELL\s+[A-Z]{1,3}\d+|SLIDE\s+\d+(?:[^\]\r\n]*)?"
    r"|DOCUMENT\s+PARAGRAPH\s+\d+(?:[^\]\r\n]*)?)\]",
    re.IGNORECASE,
)


def _source_location_for_excerpt(
    source_text: str, excerpt: str, *, include_text_line: bool = False,
) -> str | None:
    """Locate a source excerpt using extraction markers or extracted-text lines."""
    if not source_text or not excerpt:
        return None
    direct_location = _SOURCE_LOCATION.match(str(excerpt).strip())
    if direct_location:
        return direct_location.group(0)
    excerpt_start = source_text.casefold().find(str(excerpt).casefold())
    if excerpt_start < 0:
        for line in str(excerpt).splitlines():
            candidate = re.sub(r"^\s*\[SLIDE\s+\d+:[^\]]+\]\s*", "", line, flags=re.IGNORECASE).strip()
            if candidate:
                excerpt_start = source_text.casefold().find(candidate.casefold())
                if excerpt_start < 0:
                    for limit in (160, 100, 60, 32):
                        excerpt_start = source_text.casefold().find(
                            candidate[:limit].casefold()
                        )
                        if excerpt_start >= 0:
                            break
                if excerpt_start >= 0:
                    break
    if excerpt_start < 0:
        return None
    prefix = source_text[max(0, excerpt_start - 512):excerpt_start]
    matches = list(_SOURCE_LOCATION.finditer(prefix))
    if matches:
        return matches[-1].group(0)
    if not include_text_line:
        return None
    line = source_text.count("\n", 0, excerpt_start) + 1
    return f"Extracted text line {line}"


def _merge_credential_supporting_evidence(items: list[dict]) -> list[dict]:
    """Merge identical credential excerpts while keeping all source locations."""
    merged = {}
    for item in items:
        text = str(item.get("text") or "").strip()
        canonical = _SOURCE_LOCATION.sub(" ", text)
        canonical = re.sub(r"[^a-z0-9]+", " ", canonical.casefold()).strip()
        if not canonical:
            canonical = text.casefold()
        current = merged.get(canonical)
        location = item.get("source_location")
        if current is None:
            value = dict(item)
            value["source_locations"] = [location] if location else []
            value["sources"] = [item["source"]] if item.get("source") else []
            merged[canonical] = value
            continue
        if location and location not in current["source_locations"]:
            current["source_locations"].append(location)
        source_name = item.get("source")
        if source_name and source_name not in current["sources"]:
            current["sources"].append(source_name)
        if location and not current.get("source_location"):
            current["source_location"] = location
            current["text"] = text
    return list(merged.values())


def _normalize_text(text):
    """Normalize text for case-insensitive evidence comparison."""
    if not text:
        return ""

    return re.sub(r"\s+", " ", str(text).lower()).strip()


def _remove_urls(text):
    """Remove URLs so URL path terms are not mistaken for message text."""
    if not text:
        return ""

    return re.sub(
        r"https?://[^\s<>\"']+",
        " ",
        text,
        flags=re.IGNORECASE
    )


def _contains_any(text, terms):
    """Check whether a standalone word or phrase occurs in text."""
    for term in terms:
        pattern = (
            r"(?<![a-z0-9])"
            + re.escape(term.lower())
            + r"(?![a-z0-9])"
        )

        if re.search(pattern, text):
            return True

    return False


def _sentence_excerpt(text, start, end, limit=320):
    """Return a bounded, source-verbatim sentence around a matched span."""
    left = max(text.rfind(mark, 0, start) for mark in ".!?\n") + 1
    right_candidates = [
        position for mark in ".!?\n"
        if (position := text.find(mark, end)) >= 0
    ]
    right = min(right_candidates) + 1 if right_candidates else len(text)
    excerpt = text[left:right].strip()
    if len(excerpt) <= limit:
        return excerpt
    span_start = max(0, start - left)
    excerpt_start = max(0, min(span_start - 100, len(excerpt) - limit))
    return excerpt[excerpt_start:excerpt_start + limit].strip()


def has_supported_credential_request(credential_evidence):
    """Require a source-linked disclosure excerpt for a credential claim."""
    if not isinstance(credential_evidence, dict):
        return False
    if not credential_evidence.get("credential_request_detected"):
        return False
    return any(
        isinstance(item, dict)
        and item.get("kind") == "credential_request"
        and item.get("source") in {
            "message", "image", "pdf", "document", "spreadsheet", "presentation"
        }
        and isinstance(item.get("text"), str)
        and bool(item["text"].strip())
        for item in credential_evidence.get("supporting_evidence", [])
    )


def has_supported_financial_request(credential_evidence):
    """Require source-linked extracted text for a financial request claim."""
    if not isinstance(credential_evidence, dict):
        return False
    if not credential_evidence.get("financial_information_request_detected"):
        return False
    return any(
        isinstance(item, dict)
        and item.get("kind") == "financial_information_request"
        and item.get("source") in {
            "message", "image", "pdf", "document", "spreadsheet", "presentation"
        }
        and isinstance(item.get("text"), str)
        and bool(item["text"].strip())
        for item in credential_evidence.get("supporting_evidence", [])
    )


def _detect_credential_request_behavior(text):
    """
    Detect explicit credential-request behavior in supplied text.

    This is deterministic evidence extraction, not a threat verdict.

    IMPORTANT:
    A credential-related word appearing inside a warning such as
    "do not submit credentials" must NOT be classified as a request.

    Examples that should NOT trigger:
        - do not submit credentials
        - do not enter your password
        - never share your password
        - never provide your OTP
        - don't reveal your credentials
        - avoid entering your password
        - verify user credentials after workstation maintenance
        - review password and account security policies

    Examples that SHOULD trigger:
        - enter your password
        - provide your OTP
        - submit your password through this link
        - share your credentials
    """

    source_text = re.sub(r"[ \t\f\v]+", " ", _remove_urls(text)).strip()
    normalized = source_text.lower()

    result = {
        "credential_request_detected": False,
        "credential_request_types": [],
        "financial_information_request_detected": False,
        "financial_information_request_types": [],
        "urgency_indicators": False,
        "credential_request_urgency_indicators": False,
        "financial_request_urgency_indicators": False,
        "supporting_evidence": [],
    }

    if not normalized:
        return result

    # ---------------------------------------------------------
    # NEGATION / SAFETY-WARNING PROTECTION
    # ---------------------------------------------------------

    # These patterns indicate that the credential action is being
    # prohibited or warned against rather than requested.
    negation_patterns = [
        r"\bdo not\b[^.!?]{0,80}\b(password|passcode|credential|credentials)\b",
        r"\bdon't\b[^.!?]{0,80}\b(password|passcode|credential|credentials)\b",
        r"\bnever\b[^.!?]{0,80}\b(password|passcode|credential|credentials)\b",
        r"\bavoid\b[^.!?]{0,80}\b(password|passcode|credential|credentials)\b",
        r"\bdo not\b[^.!?]{0,80}\b(?:one[- ]time password|one[- ]time code|otp|mfa code|security code|recovery code)\b",
        r"\bdon't\b[^.!?]{0,80}\b(?:one[- ]time password|one[- ]time code|otp|mfa code|security code|recovery code)\b",
        r"\bnever\b[^.!?]{0,80}\b(?:one[- ]time password|one[- ]time code|otp|mfa code|security code|recovery code)\b",
        r"\bavoid\b[^.!?]{0,80}\b(?:one[- ]time password|one[- ]time code|otp|mfa code|security code|recovery code)\b",
        r"\b(?:do not|don't|never|avoid)\b[^.!?]{0,100}\b(?:2fa|two[- ]factor(?: authentication)?|two[- ]step(?: verification)?|authentication|authenticator)\s+(?:code|password)\b",
        r"\b(?:do not|don't|never|avoid)\b[^.!?]{0,100}\b(?:bank(?:ing)? details|bank account (?:details|number)|card details|payment details|routing number|account number)\b",
        r"\bno\b[^.!?\n]{0,100}\b(?:password|passcode|credentials?|one[- ]time password|one[- ]time code|otp|mfa code|security code|recovery code)\b[^.!?\n]{0,100}\b(?:request(?:s|ed|ing)?|collect(?:ed|ing)?|submit(?:ted|ting)?|provid(?:ed|ing)|shar(?:ed|ing)|sent|disclos(?:ed|ing)|reveal(?:ed|ing))\b",
        r"\bno\b[^.!?\n]{0,80}\b(?:request(?:s|ed|ing)?|collection|disclosure)\b[^.!?\n]{0,80}\b(?:password|passcode|credentials?|one[- ]time password|one[- ]time code|otp|mfa code|security code|recovery code)\b",
        r"\b(?:not|never|without)\b[^.!?\n]{0,80}\b(?:request(?:ed|ing)?|collect(?:ed|ing)?|submit(?:ted|ting)?|provid(?:ed|ing)|shar(?:ed|ing)|sent|disclos(?:ed|ing)|reveal(?:ed|ing))\b[^.!?\n]{0,80}\b(?:password|passcode|credentials?|one[- ]time password|one[- ]time code|otp|mfa code|security code|recovery code)\b",
    ]

    # Remove protected warning statements before searching for
    # positive credential-request behaviour.
    protected_text = normalized

    for pattern in negation_patterns:
        protected_text = re.sub(
            pattern,
            lambda match: " " * len(match.group(0)),
            protected_text,
            flags=re.IGNORECASE
        )

    # ---------------------------------------------------------
    # REQUEST VERBS
    # ---------------------------------------------------------

    request_verbs = [
        "verify",
        "enter",
        "provide",
        "submit",
        "share",
        "send",
        "give",
        "confirm",
        "type",
        "reply with",
        "update",
        "request",
        "need",
        "require",
    ]

    # ---------------------------------------------------------
    # POSITIVE CREDENTIAL REQUEST PATTERNS
    # ---------------------------------------------------------

    credential_terms = (
        r"\b(password|passcode|credential|credentials)\b"
    )

    authentication_code_terms = (
        r"\b(?:one[- ]time password|one[- ]time code|"
        r"(?:otp|mfa|2fa)(?:\s+authentication)?\s+code|"
        r"two[- ]factor(?:\s+authentication)?\s+code|"
        r"two[- ]step(?:\s+verification)?\s+code|"
        r"authentication code|authenticator code|security code|recovery code)\b"
    )

    request_verb_pattern = (
        "(?:"
        + "|".join(re.escape(v) for v in request_verbs)
        + ")"
    )

    password_patterns = [
        (
            request_verb_pattern
            + r"[^.!?]{0,100}"
            + credential_terms
        ),
        (
            credential_terms
            + r"[^.!?]{0,100}"
            + request_verb_pattern
        ),
    ]

    code_patterns = [
        (
            request_verb_pattern
            + r"[^.!?]{0,100}"
            + authentication_code_terms
        ),
        (
            authentication_code_terms
            + r"[^.!?]{0,100}"
            + request_verb_pattern
        ),
    ]

    password_requested = any(
        re.search(
            pattern,
            protected_text,
            flags=re.IGNORECASE
        )
        for pattern in password_patterns
    )

    code_requested = any(
        re.search(
            pattern,
            protected_text,
            flags=re.IGNORECASE
        )
        for pattern in code_patterns
    )

    if password_requested:
        result["credential_request_types"].append(
            "password/credential"
        )

    if code_requested:
        result["credential_request_types"].append(
            "authentication code"
        )

    result["credential_request_detected"] = bool(
        result["credential_request_types"]
    )

    financial_information_patterns = [
        (
            "banking details",
            r"\b(?:bank(?:ing)? details|bank account (?:details|number)|routing number)\b",
        ),
        (
            "card/payment details",
            r"\b(?:(?:credit|debit) card (?:details|information|number)|card details|payment (?:details|information))\b",
        ),
        (
            "financial account information",
            r"\b(?:banking information|account number)\b",
        ),
    ]
    financial_request_types = []
    for label, information_pattern in financial_information_patterns:
        request_patterns = [
            request_verb_pattern + r"[^.!?]{0,100}" + information_pattern,
            information_pattern + r"[^.!?]{0,100}" + request_verb_pattern,
        ]
        if any(
            re.search(pattern, protected_text, flags=re.IGNORECASE)
            for pattern in request_patterns
        ):
            financial_request_types.append(label)

    result["financial_information_request_detected"] = bool(
        financial_request_types
    )
    result["financial_information_request_types"] = financial_request_types

    # Re-evaluate positive claims with disclosure or collection verbs only.
    # The legacy broad verbs above are retained for compatibility with the
    # existing parsing flow, but "verify/update/confirm credentials" does not
    # establish a request to disclose a secret.
    disclosure_action_before_target = (
        r"(?:enter|provide|submit|share|send|sent|give|gave|type|typed|"
        r"reply\s+with|email|text|tell|disclose|reveal|hand\s+over|"
        r"collect|request(?:ed|ing)?)"
    )
    disclosure_action_after_target = (
        r"(?:requested|collected|submitted|shared|sent|disclosed|"
        r"revealed|entered|provided|typed|given)"
    )
    credential_target = (
        r"(?:your\s+|current\s+|login\s+)?"
        r"(?:password|passcode|credentials?|login\s+credentials?)"
    )
    code_target = (
        r"(?:your\s+|current\s+)?(?:one[- ]time password|one[- ]time code|"
        r"(?:otp|mfa|2fa)(?:\s+authentication)?\s+code|"
        r"two[- ]factor(?:\s+authentication)?\s+code|"
        r"two[- ]step(?:\s+verification)?\s+code|"
        r"authentication code|authenticator code|security code|recovery code)"
    )
    explicit_credential_matches = []
    for evidence_type, target in (
        ("password/credential", credential_target),
        ("authentication code", code_target),
    ):
        patterns = [
            rf"\b{disclosure_action_before_target}\b[^.!?\n]{{0,80}}\b{target}\b",
            rf"\b{target}\b[^.!?\n]{{0,80}}\b{disclosure_action_after_target}\b",
            rf"\b(?:we|i|our\s+(?:team|staff|support|administrator))\s+"
            rf"(?:need|require|request|ask\s+for)\s+{target}\b",
        ]
        for pattern in patterns:
            explicit_credential_matches.extend(
                (evidence_type, match.start(), match.end())
                for match in re.finditer(pattern, protected_text, flags=re.IGNORECASE)
            )

    explicit_credential_matches = sorted(
        set(explicit_credential_matches), key=lambda item: (item[1], item[2], item[0])
    )
    result["credential_request_types"] = list(dict.fromkeys(
        item[0] for item in explicit_credential_matches
    ))
    result["credential_request_detected"] = bool(explicit_credential_matches)

    for evidence_type, start, end in explicit_credential_matches:
        excerpt = _sentence_excerpt(source_text, start, end)
        if excerpt and not any(
            item.get("text", "").casefold() == excerpt.casefold()
            for item in result["supporting_evidence"]
        ):
            result["supporting_evidence"].append({
                "kind": "credential_request",
                "type": evidence_type,
                "text": excerpt,
            })

    explicit_financial_matches = []
    for label, information_pattern in financial_information_patterns:
        patterns = [
            rf"\b{disclosure_action_before_target}\b[^.!?\n]{{0,80}}{information_pattern}",
            rf"{information_pattern}[^.!?\n]{{0,80}}\b{disclosure_action_after_target}\b",
            rf"\b(?:we|i|our\s+(?:team|staff|support|administrator))\s+"
            rf"(?:need|require|request|ask\s+for)\s+{information_pattern}",
        ]
        for pattern in patterns:
            explicit_financial_matches.extend(
                (label, match.start(), match.end())
                for match in re.finditer(pattern, protected_text, flags=re.IGNORECASE)
            )
    explicit_financial_matches = sorted(
        set(explicit_financial_matches), key=lambda item: (item[1], item[2], item[0])
    )
    result["financial_information_request_types"] = list(dict.fromkeys(
        item[0] for item in explicit_financial_matches
    ))
    result["financial_information_request_detected"] = bool(explicit_financial_matches)
    for evidence_type, start, end in explicit_financial_matches:
        excerpt = _sentence_excerpt(source_text, start, end)
        if excerpt and not any(
            item.get("text", "").casefold() == excerpt.casefold()
            for item in result["supporting_evidence"]
        ):
            result["supporting_evidence"].append({
                "kind": "financial_information_request",
                "type": evidence_type,
                "text": excerpt,
            })

    # ---------------------------------------------------------
    # URGENCY / ACCOUNT ACCESS INDICATORS
    # ---------------------------------------------------------

    urgency_terms = [
        "immediately",
        "urgent",
        "locked",
        "suspended",
        "disabled",
        "expires",
        "expiring",
        "temporary suspension",
        "restore access",
        "deadline",
        "no later than",
    ]

    deadline_pattern = (
        r"\b(?:by|before|within|in|no later than)\s+"
        r"(?:\d+\s+(?:minutes?|hours?|days?)|"
        r"(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)"
        r"(?:\s+\d{1,2}(?::\d{2})?\s*(?:am|pm)?)?|"
        r"\d{1,2}(?::\d{2})?\s*(?:am|pm))\b"
    )
    result["urgency_indicators"] = (
        _contains_any(normalized, urgency_terms)
        or bool(re.search(deadline_pattern, normalized, flags=re.IGNORECASE))
    )
    result["credential_request_urgency_indicators"] = any(
        _contains_any(item["text"].lower(), urgency_terms)
        or bool(re.search(deadline_pattern, item["text"], flags=re.IGNORECASE))
        for item in result["supporting_evidence"]
        if item.get("kind") == "credential_request"
    )
    result["financial_request_urgency_indicators"] = any(
        _contains_any(item["text"].lower(), urgency_terms)
        or bool(re.search(deadline_pattern, item["text"], flags=re.IGNORECASE))
        for item in result["supporting_evidence"]
        if item.get("kind") == "financial_information_request"
    )

    return result


def verify_cross_evidence(evidence):
    """
    Correlate evidence across messages, images, PDFs, documents,
    spreadsheets, presentations, URLs, and static file analysis.

    This is static evidence correlation only.
    It does not visit URLs or execute files.
    """

    # ---------------------------------------------------------
    # COLLECT TEXT SOURCES
    # ---------------------------------------------------------

    source_fields = {
        "message": "message_text",
        "image": "image_text",
        "pdf": "pdf_text",
        "document": "document_text",
        "spreadsheet": "spreadsheet_text",
        "presentation": "presentation_text",
    }

    file_analysis = evidence.get("file_analysis") or {}
    archive_log_analysis = collect_archive_log_analysis(file_analysis)
    archive_members = collect_archive_member_analysis(file_analysis)
    log_analysis = evidence.get("security_log_analysis") or file_analysis.get("log_analysis") or {}
    log_analysis = log_analysis if isinstance(log_analysis, dict) else {}
    log_findings = log_analysis.get("findings", [])
    log_findings = [
        item for item in log_findings
        if isinstance(item, dict) and item.get("id") and item.get("rule_id")
        and item.get("matched_evidence") and isinstance(item.get("provenance"), list)
    ] if isinstance(log_findings, list) else []
    if archive_log_analysis:
        log_findings = merge_evidence_records(log_findings, archive_log_analysis["findings"])
    file_security = file_analysis.get("security_analysis") or {}
    file_document_security_evidence = file_security.get(
        "document_security_evidence", []
    )
    if not isinstance(file_document_security_evidence, list):
        file_document_security_evidence = []
    file_document_threat_evidence = file_security.get(
        "document_threat_evidence", []
    )
    if not isinstance(file_document_threat_evidence, list):
        file_document_threat_evidence = []
    category = str(file_analysis.get("category") or "").lower()
    file_text_source = (
        "spreadsheet" if category == "spreadsheet"
        else "presentation" if category == "presentation"
        else "document" if category in {"document", "script"}
        else None
    )
    has_streamed_text_evidence = file_security.get("text_stream_scan_performed") is True

    text_sources = {}
    raw_text_sources = {}

    for source_name, field_name in source_fields.items():
        if archive_members and source_name != "message":
            # The archive's aggregate excerpt is for model context only. Rules
            # consume individual members so unrelated files cannot combine into
            # a request and each finding keeps its actual member provenance.
            continue
        raw_text = evidence.get(field_name, "") or ""
        if source_name == file_text_source and not log_analysis:
            # Model excerpts are deliberately bounded. Deterministic rules must
            # still inspect all retained attachment text, including later lures.
            raw_text = strip_document_classification_annotations(
                file_analysis.get("extracted_text") or raw_text
            )

        normalized = _normalize_text(
            _remove_urls(raw_text)
        )

        if normalized:
            text_sources[source_name] = normalized
            raw_text_sources[source_name] = str(raw_text)

    # ---------------------------------------------------------
    # EXPLICIT CREDENTIAL-REQUEST BEHAVIOUR
    # ---------------------------------------------------------

    credential_request_evidence = {
        "credential_request_detected": False,
        "credential_request_types": [],
        "financial_information_request_detected": False,
        "financial_information_request_types": [],
        "urgency_indicators": False,
        "credential_request_urgency_indicators": False,
        "financial_request_urgency_indicators": False,
        "supporting_evidence": [],
    }
    for source_name, source_text in raw_text_sources.items():
        source_result = _detect_credential_request_behavior(source_text)
        credential_request_evidence["credential_request_types"].extend(
            source_result["credential_request_types"]
        )
        credential_request_evidence["financial_information_request_types"].extend(
            source_result["financial_information_request_types"]
        )
        credential_request_evidence["urgency_indicators"] = (
            credential_request_evidence["urgency_indicators"]
            or source_result["urgency_indicators"]
        )
        credential_request_evidence["credential_request_urgency_indicators"] = (
            credential_request_evidence["credential_request_urgency_indicators"]
            or source_result["credential_request_urgency_indicators"]
        )
        credential_request_evidence["financial_request_urgency_indicators"] = (
            credential_request_evidence["financial_request_urgency_indicators"]
            or source_result["financial_request_urgency_indicators"]
        )
        credential_request_evidence["supporting_evidence"].extend(
            {
                **item,
                "source": source_name,
                "source_location": _source_location_for_excerpt(
                    raw_text_sources.get(source_name, ""), item.get("text", "")
                ),
            }
            for item in source_result["supporting_evidence"]
        )
    if archive_members:
        for member in archive_members["members"]:
            credential = member.get("credential_request_evidence") or {}
            for key in ("credential_request_types", "financial_information_request_types", "supporting_evidence"):
                credential_request_evidence[key].extend(credential.get(key) or [])
            for key in ("urgency_indicators", "credential_request_urgency_indicators",
                        "financial_request_urgency_indicators"):
                credential_request_evidence[key] = credential_request_evidence[key] or bool(credential.get(key))
    credential_request_evidence["credential_request_types"] = list(dict.fromkeys(
        credential_request_evidence["credential_request_types"]
    ))
    credential_request_evidence["financial_information_request_types"] = list(dict.fromkeys(
        credential_request_evidence["financial_information_request_types"]
    ))
    credential_request_evidence["credential_request_detected"] = bool(
        credential_request_evidence["credential_request_types"]
    )
    credential_request_evidence["financial_information_request_detected"] = bool(
        credential_request_evidence["financial_information_request_types"]
    )
    document_threat_evidence = []
    document_security_evidence = []
    for source_name, source_text in raw_text_sources.items():
        is_streamed_file_source = (
            has_streamed_text_evidence and source_name == file_text_source
        )
        document_threat_items = (
            file_document_threat_evidence
            if is_streamed_file_source
            else [
                *extract_document_lure_evidence(source_text),
                *extract_payment_diversion_evidence(source_text),
            ]
        )
        document_threat_evidence.extend(
            {
                **item,
                "source": source_name,
                "source_modality": (
                    "image_ocr" if source_name == "image"
                    else item.get("source_modality") or "extracted_text"
                ),
                "rule_id": item.get("rule_id") or "document." + str(item.get("kind") or "lure"),
                "severity": item.get("severity") or item.get("risk_level") or "Medium",
                "compromise_confirmed": False,
                "source_location": item.get("source_location") or _source_location_for_excerpt(
                    raw_text_sources.get(source_name, ""), item.get("text", ""),
                    include_text_line=True,
                ),
            }
            for item in document_threat_items
            if isinstance(item, dict)
        )
        document_security_items = (
            file_document_security_evidence
            if is_streamed_file_source
            else file_document_security_evidence
            if source_name == "document" and file_document_security_evidence
            else extract_suspicious_script_activity_evidence(source_text)
        )
        document_security_evidence.extend(
            {
                **item,
                "source": source_name,
                "source_location": item.get("source_location") or _source_location_for_excerpt(
                    raw_text_sources.get(source_name, ""), item.get("text", "")
                ),
            }
            for item in document_security_items
            if isinstance(item, dict)
        )
    if archive_members:
        for member in archive_members["members"]:
            document_threat_evidence.extend(member.get("document_threat_evidence") or [])
            document_security_evidence.extend(member.get("document_security_evidence") or [])
    credential_request_evidence["supporting_evidence"] = _merge_credential_supporting_evidence(
        credential_request_evidence["supporting_evidence"]
    )

    url_analysis = evidence.get("url_analysis") or []
    if archive_members:
        child_urls = set(archive_members["detected_urls"])
        message = str(evidence.get("message_text") or "")
        url_analysis = [item for item in url_analysis if item.get("url") not in child_urls
                        or str(item.get("url") or "") in message]
    static_file_indicators = (
        file_security.get("suspicious_indicators", [])
        if file_security.get("suspicious") else []
    )
    if not isinstance(static_file_indicators, list):
        static_file_indicators = []
    if archive_members:
        static_file_indicators = archive_container_indicators(file_security)
    file_observation_scope = (
        file_security.get("observation_scope")
        or file_security.get("suspicious_indicator_scope")
    )
    file_independent_observation = file_security.get("independent_observation")
    static_file_indicators = [
        {
            **item,
            **(
                {"observation_scope": file_observation_scope}
                if "observation_scope" not in item
                and file_observation_scope else {}
            ),
            **(
                {"independent_observation": file_independent_observation}
                if "independent_observation" not in item
                and isinstance(file_independent_observation, bool) else {}
            ),
        }
        if isinstance(item, dict) else item
        for item in static_file_indicators
    ]

    evidence_sources = list(text_sources.keys())

    if url_analysis:
        evidence_sources.append("url")

    if file_analysis:
        evidence_sources.append("file")
    if archive_members:
        evidence_sources = list(dict.fromkeys([
            *evidence_sources,
            *(source for member in archive_members["members"] for source in member.get("evidence_sources") or []),
        ]))

    matches = []
    findings = []
    url_impersonation_evidence = []
    meaningful_suspicious_urls = []
    reserved_test_domains = []

    for item in document_threat_evidence:
        label = {
            "document_share_install_lure": "shared-document installation lure",
            "delivery_payment_lure": "urgent delivery-fee request",
            "sensitive_information_lure": "urgent sensitive-information request",
            "payment_diversion_lure": "payment-diversion lure",
            "urgent_account_restriction": "urgent account-restriction lure",
        }.get(item["kind"], str(item["kind"]).replace("_", " "))
        findings.append(
            f"Deterministic {label} evidence in {item['source']}: "
            f"\"{item['text']}\""
        )

    for url_item in url_analysis:
        if url_item.get("is_reserved_test_domain"):
            reserved_test_domains.append(url_item.get("url", ""))
        if has_meaningful_url_risk(url_item):
            meaningful_suspicious_urls.append({
                "url": url_item.get("url", ""),
                "domain": url_item.get("domain", ""),
                "risk_indicators": url_item.get("risk_indicators", []),
            })
        if not url_item.get("brand_impersonation_suspected"):
            continue
        brands = url_item.get("brand_impersonation_suspected", [])
        url = url_item.get("url", "")
        url_impersonation_evidence.append({
            "url": url,
            "domain": url_item.get("domain", ""),
            "brands": brands,
        })
        findings.append(
            "URL hostname resembles a known brand ("
            + (", ".join(str(brand) for brand in brands[:3]) or "unknown")
            + "); this static resemblance is not proof of malicious activity."
        )

    if archive_members:
        for member in archive_members["members"]:
            meaningful_suspicious_urls.extend(member.get("meaningful_suspicious_urls") or [])
            url_impersonation_evidence.extend(member.get("url_impersonation_evidence") or [])
            reserved_test_domains.extend(member.get("reserved_test_domains") or [])
            findings.extend(member.get("findings") or [])

    # ---------------------------------------------------------
    # URL CORRELATION WITH EVERY AVAILABLE TEXT SOURCE
    # ---------------------------------------------------------

    credential_terms = [
        "password",
        "passcode",
        "credential",
        "credentials",
        "bank login",
        "banking password",
        "username",
        "one-time code",
        "otp",
        "mfa code",
        "security code",
    ]

    verification_terms = [
        "verify",
        "verification",
        "confirm",
        "confirmation",
        "validate",
    ]

    account_terms = [
        "account",
        "mailbox",
        "profile",
        "bank",
        "membership",
    ]

    payment_terms = [
        "payment",
        "processing fee",
        "processing charge",
        "refund",
        "prize",
        "billing",
        "invoice",
        "bank",
        "wallet",
    ]

    urgency_terms = [
        "immediately",
        "urgent",
        "expires",
        "expiring",
        "locked",
        "disabled",
        "suspended",
        "closure",
        "minutes",
        "today",
    ]

    for source_name, source_text in text_sources.items():

        for url_item in url_analysis:

            url = url_item.get("url", "")

            # Common path names (for example /login or /verify) are not
            # suspicious-link evidence by themselves.
            if not has_meaningful_url_risk(url_item):
                continue

            suspicious_terms = {
                str(term).lower()
                for term in url_item.get(
                    "suspicious_path_terms",
                    []
                )
            }

            # Credential-related text + login/reset URL.
            text_has_credentials = _contains_any(
                source_text,
                credential_terms
            )

            url_has_login_path = bool(
                suspicious_terms.intersection({
                    "login",
                    "signin",
                    "sign-in",
                    "password",
                    "reset",
                    "secure",
                })
            )

            if text_has_credentials and url_has_login_path:
                matches.append(
                    f"{source_name.capitalize()} content contains "
                    "credential-related language and the URL contains "
                    "login, password, reset, or security-related path terms"
                )

            # Verification language + verification URL.
            text_has_verification = _contains_any(
                source_text,
                verification_terms
            )

            url_has_verification = bool(
                suspicious_terms.intersection({
                    "verify",
                    "verification",
                    "confirm",
                    "confirmation",
                })
            )

            if text_has_verification and url_has_verification:
                matches.append(
                    f"{source_name.capitalize()} content contains "
                    "verification language and the URL contains "
                    "verification-related path terms"
                )

            # Account-related content + account-related URL.
            text_has_account = _contains_any(
                source_text,
                account_terms
            )

            url_has_account = bool(
                suspicious_terms.intersection({
                    "account",
                    "profile",
                    "user",
                })
            )

            if text_has_account and url_has_account:
                matches.append(
                    f"{source_name.capitalize()} content contains "
                    "account-related language and the URL contains "
                    "account-related path terms"
                )

            # Financial content + financial URL.
            text_has_payment = _contains_any(
                source_text,
                payment_terms
            )

            url_has_payment = bool(
                suspicious_terms.intersection({
                    "payment",
                    "billing",
                    "wallet",
                    "refund",
                    "claim",
                    "bank",
                })
            )

            if text_has_payment and url_has_payment:
                matches.append(
                    f"{source_name.capitalize()} content contains "
                    "financial or payment-related language and the "
                    "URL contains financial-related path terms"
                )

            # Independent URL findings.
            if url_item.get("domain_is_ip"):
                findings.append(
                    f"URL uses an IP address as its domain: {url}"
                )

            if not url_item.get("uses_https", True):
                findings.append(
                    f"URL does not use HTTPS: {url}"
                )

            if "@" in url:
                findings.append(
                    f"URL contains an '@' character: {url}"
                )

    # ---------------------------------------------------------
    # EXPLICIT CREDENTIAL-REQUEST FINDING
    # ---------------------------------------------------------

    if credential_request_evidence["credential_request_detected"]:

        for supporting_item in credential_request_evidence["supporting_evidence"]:
            if supporting_item.get("kind") != "credential_request":
                continue
            findings.append(
                "Explicit credential disclosure request in "
                f"{supporting_item.get('source', 'extracted text')}: "
                f"\"{supporting_item['text']}\""
            )

        if credential_request_evidence["credential_request_urgency_indicators"]:

            findings.append(
                "Credential-request evidence is accompanied by "
                "urgency or account-access restriction language"
            )

    if credential_request_evidence["financial_information_request_detected"]:
        for supporting_item in credential_request_evidence["supporting_evidence"]:
            if supporting_item.get("kind") != "financial_information_request":
                continue
            findings.append(
                "Explicit financial information request in "
                f"{supporting_item.get('source', 'extracted text')}: "
                f"\"{supporting_item['text']}\""
            )

    # ---------------------------------------------------------
    # STATIC FILE CORRELATION
    # ---------------------------------------------------------

    if file_analysis:

        static_analysis = file_analysis.get(
            "security_analysis",
            file_analysis
        )

        suspicious = static_analysis.get("suspicious", False)

        indicators = static_analysis.get(
            "suspicious_indicators",
            []
        )
        document_indicator_labels = {
            str(value)
            for item in file_document_security_evidence
            if isinstance(item, dict)
            for value in item.get("indicators", [])
        }

        if suspicious and indicators:

            findings.append(
                "File analysis identified security-related "
                "static indicators"
            )

            for indicator in indicators[:5]:
                indicator_type = (
                    str(indicator.get("indicator_type") or indicator.get("indicator") or "")
                    if isinstance(indicator, dict)
                    else str(indicator)
                )
                if indicator_type in document_indicator_labels:
                    continue
                matched_evidence = (
                    str(indicator.get("matched_evidence") or "").strip()
                    if isinstance(indicator, dict)
                    else ""
                )
                findings.append("File indicator: " + indicator_type + (
                    f" — {matched_evidence}" if matched_evidence else ""
                ))

    # ---------------------------------------------------------
    # REMOVE DUPLICATES
    # ---------------------------------------------------------

    matches = list(dict.fromkeys(matches))
    findings = list(dict.fromkeys(findings))

    cross_evidence_detected = bool(matches or findings or document_security_evidence or log_findings)

    # Confidence uses source-linked evidence only. Pipeline validation and risk
    # capping notes remain visible findings, but do not count as threat support.
    direct_evidence_findings = []
    for item in credential_request_evidence["supporting_evidence"]:
        if isinstance(item, dict) and item.get("text"):
            direct_evidence_findings.append(
                f"{item.get('source') or 'text'}: {item['text']}"
            )
    for item in document_threat_evidence + document_security_evidence:
        if isinstance(item, dict) and item.get("text"):
            direct_evidence_findings.append(
                f"{item.get('source') or 'document'}: {item['text']}"
            )
    for item in meaningful_suspicious_urls:
        if isinstance(item, dict) and item.get("url"):
            direct_evidence_findings.append(
                f"url: {item['url']} ({', '.join(str(value) for value in item.get('risk_indicators', []))})"
            )
    for item in url_impersonation_evidence:
        if isinstance(item, dict) and item.get("url"):
            direct_evidence_findings.append(
                f"url: {item['url']} resembles {', '.join(str(value) for value in item.get('brands', []))}"
            )
    document_indicator_labels = {
        str(value)
        for item in file_document_security_evidence
        if isinstance(item, dict)
        for value in item.get("indicators", [])
    }
    direct_evidence_findings.extend(
        f"file: {str(item.get('indicator_type') or item.get('indicator') or item)}"
        if isinstance(item, dict) else f"file: {item}"
        for item in static_file_indicators
        if not (
            file_document_security_evidence
            and (
                (isinstance(item, str) and item in document_indicator_labels)
                or (
                    isinstance(item, dict)
                    and str(item.get("indicator_type") or item.get("indicator") or "")
                    in document_indicator_labels
                )
            )
        )
    )
    direct_evidence_findings = list(dict.fromkeys(
        item for item in direct_evidence_findings if item.strip()
    ))

    file_info = file_analysis.get("file_info") if isinstance(file_analysis, dict) else {}
    file_info = file_info if isinstance(file_info, dict) else {}
    normalized_evidence = []
    normalized_evidence.extend(normalize_evidence_records(
        [item for item in credential_request_evidence.get("supporting_evidence", [])
         if not item.get("archive_member")],
    ))
    normalized_evidence.extend(normalize_evidence_records(
        [item for item in document_threat_evidence if not item.get("archive_member")],
        file_info=file_info,
    ))
    document_security_records = []
    for item in document_security_evidence:
        if item.get("archive_member"):
            continue
        children = item.get("structured_findings")
        if isinstance(children, list) and children:
            document_security_records.extend(
                {
                    **child,
                    "source": item.get("source") or child.get("source") or "document",
                    "extraction_method": "document_text_extractor",
                    **(
                        {"observation_scope": item.get("observation_scope")}
                        if "observation_scope" not in child
                        and item.get("observation_scope") else {}
                    ),
                    **(
                        {"independent_observation": item.get("independent_observation")}
                        if "independent_observation" not in child
                        and isinstance(item.get("independent_observation"), bool) else {}
                    ),
                }
                for child in children
                if isinstance(child, dict)
            )
        else:
            document_security_records.append(item)
    normalized_evidence.extend(normalize_evidence_records(
        document_security_records,
        file_info=file_info,
    ))
    normalized_evidence.extend(normalize_evidence_records(
        [
            {
                "kind": "suspicious_url",
                "url": item.get("url"),
                "matched_evidence": item.get("url"),
                "explanation": ", ".join(str(value) for value in item.get("risk_indicators", [])),
            }
            for item in meaningful_suspicious_urls
            if isinstance(item, dict) and item.get("url") and not item.get("archive_member")
        ],
        source="url",
    ))
    normalized_evidence.extend(normalize_evidence_records(
        [
            {
                "kind": "brand_impersonation_url",
                "url": item.get("url"),
                "matched_evidence": item.get("url"),
                "explanation": "Static hostname resemblance: " + ", ".join(
                    str(value) for value in item.get("brands", [])
                ),
            }
            for item in url_impersonation_evidence
            if isinstance(item, dict) and item.get("url") and not item.get("archive_member")
        ],
        source="url",
    ))
    normalized_evidence.extend(normalize_evidence_records(
        static_file_indicators,
        source="file",
        extraction_method=str(file_security.get("analysis_type") or "static_file_analysis"),
        file_info=file_info,
    ))
    # Log records already carry stable rule/line identities and enriched
    # provenance. Re-normalizing them as generic text would discard those fields.
    normalized_evidence = merge_evidence_records(normalized_evidence, log_findings)
    if archive_members:
        normalized_evidence = merge_evidence_records(normalized_evidence, archive_members["normalized_evidence"])
    # A distinct finding is one stable normalized evidence ID. Keep every
    # analyst's extraction provenance on that record, but never count repeated
    # readings of the same excerpt as extra findings.
    normalized_by_id = {
        str(item["id"]): item
        for item in normalized_evidence
        if isinstance(item, dict) and item.get("id")
    }
    normalized_evidence = list(normalized_by_id.values())
    direct_evidence_findings = [
        f"{item.get('source') or 'evidence'}: {item.get('kind') or 'finding'}: "
        f"{item.get('matched_evidence') or ''}"
        for item in normalized_evidence
    ]

    # ---------------------------------------------------------
    # FINAL RESULT
    # ---------------------------------------------------------

    return {
        "evidence_sources": evidence_sources,
        "cross_evidence_matches": matches,
        "findings": findings,
        "direct_evidence_findings": direct_evidence_findings,
        "normalized_evidence": normalized_evidence,
        "finding_count": len(normalized_evidence),
        "finding_count_definition": "unique_normalized_evidence_id",
        "security_log_findings": log_findings,
        "archive_log_analysis": archive_log_analysis,
        "credential_request_evidence": credential_request_evidence,
        "document_threat_evidence": document_threat_evidence,
        "document_security_evidence": document_security_evidence,
        "url_impersonation_evidence": url_impersonation_evidence,
        "meaningful_suspicious_urls": meaningful_suspicious_urls,
        "reserved_test_domains": list(dict.fromkeys(reserved_test_domains)),
        "cross_evidence_detected": cross_evidence_detected,
    }


# Compatibility wrapper used by ai_pipeline.py.
def verify_evidence(evidence):
    return verify_cross_evidence(evidence)
