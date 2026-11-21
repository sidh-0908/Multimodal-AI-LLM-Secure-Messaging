"""Source-linked deterministic checks for common document phishing lures."""

from __future__ import annotations

import re


_SHARE_CONTEXT = re.compile(
    r"\b(?:shared|share|sharing|sent|invitation|invite)\b.{0,220}"
    r"\b(?:document|file|spreadsheet|presentation|report)\b"
    r"|\b(?:document|file|spreadsheet|presentation|report)\b.{0,100}"
    r"\b(?:shared with you|has been shared|share invitation|sharing notification)\b",
    re.IGNORECASE,
)
_INSTALL_REQUEST = re.compile(
    r"\b(?:install|download|update|upgrade|enable)\b[^.!?\n]{0,120}"
    r"\b(?:viewer|reader|plugin|add[- ]in|extension|software|application|app)\b"
    r"|\b(?:viewer|reader|plugin|add[- ]in|extension|software|application|app)\b"
    r"[^.!?\n]{0,80}\b(?:must be installed|requires installation|install|update|upgrade)\b",
    re.IGNORECASE,
)
_DOCUMENT_ACCESS = re.compile(
    r"\b(?:to|in order to|before you can)\s+(?:view|open|access|read)\b"
    r"|\b(?:view|open|access)\s+(?:the|this|your)?\s*"
    r"(?:document|file|spreadsheet|presentation|report)\b",
    re.IGNORECASE,
)
_COERCION = re.compile(
    r"\b(?:urgent|immediately|expires?|expiring|within\s+\d+\s+"
    r"(?:minutes?|hours?|days?)|by\s+(?:today|tomorrow|"
    r"\d{1,2}(?::\d{2})?\s*(?:am|pm)?))\b"
    r"|\b(?:must|required|only way|cannot|can't|will not)\b",
    re.IGNORECASE,
)
_INSTALL_NEGATION = re.compile(
    r"\b(?:do not|don't|never|avoid|not to|warn(?:ed|ing)? against)\s+"
    r"(?:install|download|update|upgrade|enable)\b",
    re.IGNORECASE,
)

_ACCOUNT_CONTEXT = re.compile(
    r"\b(?:your\s+)?(?:account|mailbox|profile|workspace)\b", re.IGNORECASE
)
_ACCOUNT_RESTRICTION = re.compile(
    r"\b(?:restrict(?:ed|ion)?|suspend(?:ed|sion)?|lock(?:ed)?|"
    r"disable(?:d)?|block(?:ed)?|deactivat(?:e|ed|ion)|close(?:d|ure))\b",
    re.IGNORECASE,
)
_ACCOUNT_ACTION = re.compile(
    r"\b(?:verify|confirm|validate|restore|reactivate|unlock|update|secure|complete)\b"
    r"|\breview(?:s|ed)?\s+(?:(?:your|the|their)\s+)?account\s+details\b",
    re.IGNORECASE,
)
_URGENCY = re.compile(
    r"\b(?:urgent|immediately|now|today|expires?|expiring|"
    r"within\s+\d+\s+(?:minutes?|hours?|days?)|"
    r"before\s+(?:the\s+end\s+of\s+(?:the\s+)?day|"
    r"\d{1,2}(?::\d{2})?\s*(?:a\.?m\.?|p\.?m\.?))|"
    r"by\s+(?:today|tomorrow|\d{1,2}(?::\d{2})?\s*(?:am|pm)?))\b",
    re.IGNORECASE,
)
_ACCOUNT_NEGATION = re.compile(
    r"\b(?:account|mailbox|profile|workspace)\b[^.!?\n]{0,60}"
    r"\b(?:will not|won't|cannot|can't|is not|isn't|never)\s+(?:be\s+)?"
    r"(?:restrict|suspend|lock|disable|block|deactivate|close)\w*\b"
    r"|\b(?:will not|won't|cannot|can't|is not|isn't|never)\s+(?:be\s+)?"
    r"(?:restrict|suspend|lock|disable|block|deactivate|close)\w*\b"
    r"[^.!?\n]{0,60}\b(?:account|mailbox|profile|workspace)\b",
    re.IGNORECASE,
)

_DELIVERY_CONTEXT = re.compile(
    r"\b(?:parcel|package|shipment|delivery|redelivery)\b", re.IGNORECASE
)
_DELIVERY_PAYMENT = re.compile(
    r"\b(?:pay|settle|submit)\b[^.!?\n]{0,90}"
    r"\b(?:(?:handling|delivery|redelivery|listed|small)\s+)?(?:fee|charge|payment)\b",
    re.IGNORECASE,
)
_SENSITIVE_REQUEST = re.compile(
    r"\b(?:provide|submit|send|enter|supply|share|confirm)\b[^.!?\n]{0,140}"
    r"\b(?:student\s+(?:identification|id|details)|"
    r"(?:personal|sensitive)\s+(?:identification|information|details)|"
    r"date\s+of\s+birth|national\s+(?:identification|id)|social\s+security\s+number)\b",
    re.IGNORECASE,
)
_APPLICATION_PRESSURE = re.compile(
    r"\b(?:application|student\s+award|scholarship)\b[^.!?\n]{0,100}"
    r"\b(?:removed|cancelled|canceled|rejected|active|expires?)\b"
    r"|\b(?:keep|retain)\b[^.!?\n]{0,60}\bapplication\s+active\b",
    re.IGNORECASE,
)
_REQUEST_NEGATION = re.compile(
    r"\b(?:do\s+not|don['\u2019]t|never|avoid|not\s+to|should\s+not|must\s+not)\s+"
    r"(?:pay|paying|settle|submit|provide|send|enter|supply|share|confirm|review)\b",
    re.IGNORECASE,
)
_DOCUMENT_MARKER = re.compile(r"\[[^\]\r\n]+\]")

_PAYMENT_TRANSFER = re.compile(
    r"\b(?:transfer|wire|remit|send|pay)\b[^.!?\n]{0,180}"
    r"(?:\b(?:funds?|money|payment|account|bank|supplier|vendor)\b|[₹$£€]\s?\d)",
    re.IGNORECASE,
)
_PAYMENT_DESTINATION_CHANGE = re.compile(
    r"\b(?:revised|new|updated|changed|alternate|replacement)\b"
    r"[^.!?\n]{0,60}\b(?:account|bank|payment|supplier|vendor)\b"
    r"|\b(?:account|bank|payment|supplier|vendor)\b"
    r"[^.!?\n]{0,60}\b(?:revised|new|updated|changed|alternate|replacement)\b",
    re.IGNORECASE,
)
_PAYMENT_VERIFICATION_AVOIDANCE = re.compile(
    r"\b(?:do not|don't|cannot|can't|unable to)\s+(?:call|verify|confirm|contact)\b"
    r"|\b(?:keep|do not share|don't share|do not tell|don't tell)\b"
    r"[^.!?\n]{0,80}\b(?:secret|confidential|review|finance|approval)\b"
    r"|\bconfidential meeting\b",
    re.IGNORECASE,
)
_PAYMENT_CONTROL_BYPASS = re.compile(
    r"\b(?:bypass|outside|away from|without|skip)\b[^.!?\n]{0,100}"
    r"\b(?:normal workflow|procurement|finance review|approval|purchase order|invoice|two[- ]person)\b"
    r"|\b(?:no purchase order|no approved invoice|two[- ]person approval)\b",
    re.IGNORECASE,
)
_SLIDE_MARKER = re.compile(r"^\s*\[(SLIDE\s+\d+:[^\]]+)\]\s*", re.IGNORECASE)

_CLASSIFICATION_ANNOTATION = re.compile(
    r"^\s*(?:expected\s+(?:threat\s+)?classification|"
    r"ground[- ]truth(?:\s+classification)?|classification\s+rationale|"
    r"pattern\s*/\s*corpus\s+note|defensive\s+indicators)\s*:",
    re.IGNORECASE,
)
_TRAINING_SEVERITY_LABEL = re.compile(
    r"^\s*severity\s*:.*\b(?:training|corpus)\s+label\b",
    re.IGNORECASE,
)
_ENCODED_COMMAND = re.compile(
    r"\b(?:encoded[- ](?:argument|command|parameter)|base64(?:[- ]looking)?|"
    r"obfuscat\w*|high[- ]entropy)\b",
    re.IGNORECASE,
)
_COMMAND_INTERPRETER = re.compile(
    r"\b(?:command\s+interpreter|powershell(?:\.exe)?|cmd(?:\.exe)?|"
    r"wscript(?:\.exe)?|cscript(?:\.exe)?|script\s+interpreter)\b",
    re.IGNORECASE,
)
_USER_WRITABLE_SCRIPT = re.compile(
    r"\buser[- ]writable\b[^.!?\n]{0,160}\b(?:script|file|directory|location)\b"
    r"|\b(?:script|file)\b[^.!?\n]{0,120}\b(?:launched|executed|loaded|ran)\b"
    r"[^.!?\n]{0,100}\buser[- ]writable\b",
    re.IGNORECASE,
)
_TEMP_CHILD_PROCESS = re.compile(
    r"\b(?:temporary|temp)[- ](?:path|directory|folder)\b[^.!?\n]{0,180}"
    r"\b(?:child[- ]process|process\s+relationship|spawned|launched)\b"
    r"|\b(?:child[- ]process|process\s+relationship)\b[^.!?\n]{0,180}"
    r"\b(?:temporary|temp)[- ](?:path|directory|folder)\b",
    re.IGNORECASE,
)
_PERSISTENCE_REGISTRY = re.compile(
    r"\bpersistence\b[^.!?\n]{0,120}\b(?:registry|run\s+key|autorun)\b"
    r"|\b(?:HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\\"
    r"(?:software\\)?(?:microsoft\\)?(?:windows\\)?(?:currentversion\\)?(?:run|runonce)\b"
    r"|\bregistry\b[^.!?\n]{0,120}\b(?:persistence|autorun|run\s+key)\b",
    re.IGNORECASE,
)
_OBSERVED_SCRIPT_BEHAVIOR = re.compile(
    r"\b(?:contained|recorded|detected|observed|reported|found|launched)\b"
    r"[^.!?\n]{0,220}\b(?:script|command|process|encoded|base64|persistence)\b",
    re.IGNORECASE,
)


def strip_document_classification_annotations(text: str) -> str:
    """Remove explicit corpus labels while preserving the document's source text."""
    return "\n".join(
        line for line in str(text or "").splitlines()
        if not _CLASSIFICATION_ANNOTATION.match(line)
        and not _TRAINING_SEVERITY_LABEL.match(line)
    )


def _candidate_windows(text: str) -> list[str]:
    candidates = []
    adjacent_windows = []
    for block in re.split(r"[\r\n]+", str(text or "")):
        sentences = [
            part.strip()
            for part in re.split(r"(?<=[.!?])\s+", block)
            if part.strip()
        ]
        # Prefer a single source sentence when it contains enough context.
        # The previous interleaving put a two-sentence window ahead of the
        # second sentence and caused the same excerpt to be counted twice.
        candidates.extend(sentences)
        for index, sentence in enumerate(sentences):
            if index + 1 < len(sentences):
                combined = sentence + " " + sentences[index + 1]
                if len(combined) <= 700:
                    adjacent_windows.append(combined)
    return candidates + adjacent_windows


def _lure_candidate_windows(text: str):
    """Yield bounded source spans, preferring the smallest sufficient context.

    Paragraph boundaries remain boundaries. Up to three adjacent sentences
    allow a request and its deadline to be quoted together without joining
    unrelated document sections; dotted time abbreviations do not split them.
    """
    windows = {1: [], 2: [], 3: []}
    for block_match in re.finditer(r"[^\r\n]+", text):
        block = block_match.group(0)
        substantive = re.sub(r"^\s*\[[^\]]+\]\s*", "", block)
        if _CLASSIFICATION_ANNOTATION.match(substantive) or _TRAINING_SEVERITY_LABEL.match(substantive):
            continue
        boundaries = [0]
        boundaries.extend(
            match.end() for match in re.finditer(
                r"(?<=[.!?])\s+(?=(?:\[[^\]\r\n]+\]\s*)?[A-Z\u201c\u2018\"'])", block
            )
        )
        boundaries.append(len(block))
        sentences = []
        for start, end in zip(boundaries, boundaries[1:]):
            while start < end and block[start].isspace():
                start += 1
            while end > start and block[end - 1].isspace():
                end -= 1
            if start < end:
                candidate = re.sub(r"^\s*\[[^\]]+\]\s*", "", block[start:end])
                if _CLASSIFICATION_ANNOTATION.match(candidate) or _TRAINING_SEVERITY_LABEL.match(candidate):
                    # Annotation sections can describe the expected signal
                    # vocabulary, but cannot supply it to a preceding sentence.
                    break
                sentences.append((start, end))
        for size in windows:
            for index in range(len(sentences) - size + 1):
                start, end = sentences[index][0], sentences[index + size - 1][1]
                if end - start <= 700 or size == 1:
                    windows[size].append((
                        block[start:end], block_match.start() + start, block_match.start() + end
                    ))
    for size in windows:
        yield from windows[size]


def extract_document_lure_evidence(text: str) -> list[dict]:
    """Return exact excerpts where multiple phishing-lure signals coincide.

    A generic mention of account verification, document sharing, or installing
    software is not enough by itself. Each finding requires a combination of
    contextual signals in a bounded paragraph span. This interface is shared
    by document parsers and the cross-evidence verifier, independent of format.
    """
    findings = []
    seen = set()
    retained_spans = []
    source = str(text or "")
    simulation_disclosed = bool(re.search(
        r"\b(?:simulat\w*|fictionali[sz]\w*|fictional|hypothetical|training\s+scenario)\b",
        source, re.IGNORECASE,
    ))
    for excerpt, source_start, _source_end in _lure_candidate_windows(source):
        substantive = re.sub(r"^\s*\[[^\]]+\]\s*", "", excerpt)
        if _CLASSIFICATION_ANNOTATION.match(substantive) or _TRAINING_SEVERITY_LABEL.match(substantive):
            continue
        # URL paths and explicit corpus labels cannot supply request signals.
        # Replace URLs rather than deleting them to retain source offsets.
        evaluated = re.sub(r"https?://[^\s<>\"']+", lambda match: " " * len(match.group()), excerpt)
        evaluated = _DOCUMENT_MARKER.sub(lambda match: " " * len(match.group()), evaluated)
        kind = None
        indicators = []
        signal_patterns = ()
        if (
            _SHARE_CONTEXT.search(evaluated)
            and _INSTALL_REQUEST.search(evaluated)
            and _DOCUMENT_ACCESS.search(evaluated)
            and not _INSTALL_NEGATION.search(evaluated)
        ):
            kind = "document_share_install_lure"
            indicators = [
                "document-sharing notification",
                "viewer or software installation/update request",
                "coercive deadline or access condition",
            ]
            signal_patterns = (_SHARE_CONTEXT, _INSTALL_REQUEST, _DOCUMENT_ACCESS, _COERCION)
        elif (
            _ACCOUNT_CONTEXT.search(evaluated)
            and _ACCOUNT_RESTRICTION.search(evaluated)
            and _ACCOUNT_ACTION.search(evaluated)
            and _URGENCY.search(evaluated)
            and not _ACCOUNT_NEGATION.search(evaluated)
            and not _REQUEST_NEGATION.search(evaluated)
        ):
            kind = "urgent_account_restriction"
            indicators = [
                "account restriction or lock threat",
                "verification or recovery demand",
                "coercive deadline or urgency",
            ]
            signal_patterns = (_ACCOUNT_CONTEXT, _ACCOUNT_RESTRICTION, _ACCOUNT_ACTION, _URGENCY)
        elif (
            _DELIVERY_CONTEXT.search(evaluated)
            and _DELIVERY_PAYMENT.search(evaluated)
            and _URGENCY.search(evaluated)
            and not _REQUEST_NEGATION.search(evaluated)
        ):
            kind = "delivery_payment_lure"
            indicators = [
                "delivery or parcel pretext", "request to pay a handling or delivery fee",
                "coercive deadline or urgency",
            ]
            signal_patterns = (_DELIVERY_CONTEXT, _DELIVERY_PAYMENT, _URGENCY)
        elif (
            _SENSITIVE_REQUEST.search(evaluated)
            and (_URGENCY.search(evaluated) or _APPLICATION_PRESSURE.search(evaluated))
            and not _REQUEST_NEGATION.search(evaluated)
        ):
            kind = "sensitive_information_lure"
            indicators = [
                "request for sensitive personal or student identification details",
                "coercive deadline or threatened application loss",
            ]
            signal_patterns = (
                _SENSITIVE_REQUEST, _URGENCY if _URGENCY.search(evaluated) else _APPLICATION_PRESSURE
            )
        if not kind:
            continue
        signal_spans = [
            match.span()
            for pattern in signal_patterns
            for match in [pattern.search(evaluated)]
            if match is not None
        ]
        if not signal_spans:
            continue
        signal_start = min(start for start, _end in signal_spans)
        signal_end = max(end for _start, end in signal_spans)
        # Do not correlate unrelated wording in a single extremely long line.
        if signal_end - signal_start > 700:
            continue
        absolute_start, absolute_end = source_start + signal_start, source_start + signal_end
        # A larger window containing an already-sufficient request is the same
        # observation, rather than a second supporting finding.
        if any(
            existing_kind == kind and absolute_start < end and start < absolute_end
            for existing_kind, start, end in retained_spans
        ):
            continue
        if len(excerpt) <= 700:
            excerpt_start, excerpt_end = 0, len(excerpt)
        else:
            excerpt_start, excerpt_end = signal_start, signal_end
        quoted = excerpt[excerpt_start:excerpt_end].strip()
        normalized = re.sub(r"\s+", " ", quoted)
        key = (kind, normalized.casefold())
        if key in seen:
            continue
        seen.add(key)
        retained_spans.append((kind, absolute_start, absolute_end))
        line_start = source.rfind("\n", 0, source_start) + 1
        line_end = source.find("\n", source_start)
        line_end = len(source) if line_end < 0 else line_end
        line_markers = [
            match for match in _DOCUMENT_MARKER.finditer(source[line_start:line_end])
            if line_start + match.start() <= absolute_start
        ]
        marker = line_markers[-1].group(0) if line_markers else None
        text_location = (
            f"extracted text line {source.count(chr(10), 0, absolute_start) + 1}, "
            f"characters {absolute_start}-{absolute_end}"
        )
        location = f"{marker}; {text_location}" if marker else text_location
        findings.append({
            "kind": kind,
            "text": quoted,
            "indicators": indicators,
            "risk_level": "Medium",
            "severity": "Medium",
            "rule_id": "document." + kind,
            "source_location": location,
            "source_modality": "image_ocr" if marker and "OCR" in marker.upper() else "extracted_text",
            "compromise_confirmed": False,
            "reported_context": {"simulation_disclosed": simulation_disclosed},
        })
        if len(findings) >= 10:
            break
    return findings


def extract_payment_diversion_evidence(text: str) -> list[dict]:
    """Find a payment-change request paired with independent verification controls.

    The result describes wording present in the document. It does not claim that
    the sender is authentic, a payment was made, or fraud occurred. For ODP text,
    signals are evaluated within one slide so unrelated slides are not combined.
    """
    source = strip_document_classification_annotations(text)
    if not source.strip():
        return []

    slide_sections: dict[str, list[str]] = {}
    current_slide = None
    untagged_lines = []
    for raw_line in source.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        marker = _SLIDE_MARKER.match(line)
        if marker:
            current_slide = marker.group(1).casefold()
            line = line[marker.end():].strip()
            slide_sections.setdefault(current_slide, [])
        if line:
            if current_slide is None:
                untagged_lines.append(line)
            else:
                slide_sections[current_slide].append(line)

    contexts = list(slide_sections.values())
    if untagged_lines:
        # For non-slide documents keep the rule local to short adjacent text
        # blocks instead of combining unrelated content from the whole file.
        if len(untagged_lines) <= 4:
            contexts.append(untagged_lines)
        else:
            contexts.extend(
                untagged_lines[index:index + 4]
                for index in range(len(untagged_lines) - 3)
            )

    findings = []
    seen = set()
    for lines in contexts:
        block = "\n".join(lines)
        transfer = _PAYMENT_TRANSFER.search(block)
        destination_change = _PAYMENT_DESTINATION_CHANGE.search(block)
        verification_avoidance = _PAYMENT_VERIFICATION_AVOIDANCE.search(block)
        control_bypass = _PAYMENT_CONTROL_BYPASS.search(block)
        if not (
            transfer
            and destination_change
            and (verification_avoidance or control_bypass)
        ):
            continue

        evidence_lines = []
        for line in lines:
            if any(pattern.search(line) for pattern in (
                _PAYMENT_TRANSFER,
                _PAYMENT_DESTINATION_CHANGE,
                _PAYMENT_VERIFICATION_AVOIDANCE,
                _PAYMENT_CONTROL_BYPASS,
            )):
                normalized = re.sub(r"\s+", " ", line).strip()
                if normalized and normalized.casefold() not in {
                    existing.casefold() for existing in evidence_lines
                }:
                    evidence_lines.append(normalized)
        excerpt = " ".join(evidence_lines)[:1000]
        key = re.sub(r"\s+", " ", excerpt).casefold()
        if not excerpt or key in seen:
            continue
        seen.add(key)
        simulation_disclosed = bool(re.search(
            r"\b(?:simulat\w*|fictionali[sz]\w*|fictional|hypothetical|training scenario)\b",
            source,
            re.IGNORECASE,
        ))
        findings.append({
            "kind": "payment_diversion_lure",
            "text": excerpt,
            "indicators": [
                "request to transfer money",
                "changed payment destination",
                *([
                    "discourages independent verification"
                ] if verification_avoidance else []),
                *([
                    "bypasses normal payment controls"
                ] if control_bypass else []),
            ],
            "risk_level": "Medium",
            "observation_scope": "reported_in_document_text",
            "independent_observation": False,
            "reported_context": {
                "simulation_disclosed": simulation_disclosed,
            },
        })
        if len(findings) >= 10:
            break
    return findings


def extract_suspicious_script_activity_evidence(text: str) -> list[dict]:
    """Find reports containing multiple source-linked suspicious script signals.

    This is evidence about activity described in a document, not a malware
    verdict on an executable payload. Corpus labels and rationale lines are
    removed before evaluating the source text.
    """
    source = strip_document_classification_annotations(text)
    if not source.strip():
        return []

    windows = _candidate_windows(source)

    def matching_window(*patterns: re.Pattern) -> str:
        return next(
            (
                window for window in windows
                if all(pattern.search(window) for pattern in patterns)
            ),
            "",
        )

    encoded_evidence = matching_window(
        _ENCODED_COMMAND,
        _COMMAND_INTERPRETER,
        _OBSERVED_SCRIPT_BEHAVIOR,
    )
    writable_evidence = matching_window(_USER_WRITABLE_SCRIPT)
    process_evidence = matching_window(_TEMP_CHILD_PROCESS)
    persistence_evidence = matching_window(_PERSISTENCE_REGISTRY)
    encoded_execution = bool(encoded_evidence)
    user_writable_script = bool(writable_evidence)
    process_chain = bool(process_evidence)
    persistence = bool(persistence_evidence)

    # Require a described observation plus separate execution, location and
    # follow-on indicators; a topic or handling recommendation alone is weak.
    if not (
        encoded_execution
        and user_writable_script
        and (process_chain or persistence)
    ):
        return []

    supporting_lines = []
    for line in source.splitlines():
        candidate = re.sub(r"^\s*[•▪◦*\-]+\s*", "", line).strip()
        if not candidate:
            continue
        if (
            _OBSERVED_SCRIPT_BEHAVIOR.search(candidate)
            or _ENCODED_COMMAND.search(candidate)
            or _USER_WRITABLE_SCRIPT.search(candidate)
            or _TEMP_CHILD_PROCESS.search(candidate)
            or _PERSISTENCE_REGISTRY.search(candidate)
        ):
            if candidate.casefold() not in {item.casefold() for item in supporting_lines}:
                supporting_lines.append(candidate)

    structured_findings = [{
        "indicator_type": "encoded_command_with_interpreter",
        "matched_evidence": encoded_evidence[:320],
        "source": "extracted_document_text",
        "observation_scope": "reported_in_document_text",
        "explanation": (
            "The document describes an encoded command argument used with a command "
            "interpreter; this analyzer did not execute the command."
        ),
    }, {
        "indicator_type": "script_in_user_writable_location",
        "matched_evidence": writable_evidence[:320],
        "source": "extracted_document_text",
        "observation_scope": "reported_in_document_text",
        "explanation": (
            "The document describes script-like activity in a user-writable location."
        ),
    }]
    if process_chain:
        structured_findings.append({
            "indicator_type": "temporary_path_child_process_relationship",
            "matched_evidence": process_evidence[:320],
            "source": "extracted_document_text",
            "observation_scope": "reported_in_document_text",
            "explanation": (
                "The document describes a temporary-path reference and an unexpected "
                "child-process relationship."
            ),
        })
    if persistence:
        structured_findings.append({
            "indicator_type": "persistence_related_registry_reference",
            "matched_evidence": persistence_evidence[:320],
            "source": "extracted_document_text",
            "observation_scope": "reported_in_document_text",
            "explanation": (
                "The document places a registry-path reference in a persistence context; "
                "the reference alone does not establish persistence execution."
            ),
        })

    indicators = [item["indicator_type"] for item in structured_findings]
    excerpt_parts = []
    for item in structured_findings:
        candidate = re.sub(r"\s+", " ", item["matched_evidence"]).strip()
        candidate_key = candidate.casefold()
        if not candidate or any(
            candidate_key in existing.casefold()
            or existing.casefold() in candidate_key
            for existing in excerpt_parts
        ):
            continue
        excerpt_parts.append(candidate)
    excerpt = " ".join(excerpt_parts)[:1000]

    source_lower = source.casefold()
    simulation_disclosed = bool(re.search(
        r"\b(?:simulat\w*|fictionali[sz]\w*|fictional|hypothetical|training scenario)\b",
        source_lower,
    ))
    referenced_payload_not_provided = bool(re.search(
        r"\b(?:referenced\s+)?(?:script|payload|executable|artifact)\b"
        r"[^.!?\n]{0,100}\b(?:not provided|not attached|not included|not supplied|unavailable)\b",
        source_lower,
    ))
    reported_context = {
        "simulation_disclosed": simulation_disclosed,
        "referenced_payload_not_provided": referenced_payload_not_provided,
    }

    return [{
        "kind": "reported_suspicious_script_activity",
        "text": excerpt,
        "indicators": indicators,
        "structured_findings": structured_findings,
        "evidence_scope": "reported_activity_no_executable_payload_confirmed",
        "observation_scope": "reported_in_document_text",
        "independent_observation": False,
        "reported_context": reported_context,
    }]
