"""Shared helpers for concise attachment-analysis explanations."""

from __future__ import annotations

import re


_ARCHIVE_LIMITATION_SENTENCE = re.compile(
    r"(?:\b(?:archive|zip|rar|7z|attachment|file|member|members)\b"
    r".{0,180}\b(?:inspection|inspected|incomplete|encrypted|skipped|"
    r"uninspected|not safe|not fully safe|not cleared|not fully analyzed|not fully inspected)\b)"
    r"|(?:\b(?:inspection|inspected|analysis)\b"
    r".{0,180}\b(?:archive|attachment|member|incomplete|encrypted|skipped|"
    r"not safe|not fully safe|not cleared|not fully|limited evidence)\b)"
    r"|\b(?:do not treat|not cleared|does not establish)\b.{0,60}\bsafe\b",
    re.IGNORECASE,
)
_UNSUPPORTED_CLEARANCE_CLAIM = re.compile(
    r"\b(?:safe|benign|harmless|clean|low risk|no threats?|no malicious activity|no malware)\b",
    re.IGNORECASE,
)
_EXPLICIT_UNSAFE_CLAIM = re.compile(
    r"\b(?:not safe|unsafe|not cleared as safe|cannot (?:establish|confirm|determine) .*safe|"
    r"does not establish .*safe|do not treat .*safe)\b",
    re.IGNORECASE,
)


def remove_archive_inspection_narrative(
    explanation: object,
    inspection_message: object,
) -> str:
    """Keep the model's distinct findings while leaving archive coverage to its structured field."""
    text = str(explanation or "").strip()
    detail = str(inspection_message or "").strip()
    if not text:
        return ""

    if detail:
        detail_pattern = re.compile(
            r"\s*" + r"\s+".join(re.escape(part) for part in detail.split()) + r"\s*",
            re.IGNORECASE,
        )
        text = detail_pattern.sub(" ", text)

    sentences = re.split(r"(?<=[.!?])\s+", text)
    retained = [
        sentence.strip()
        for sentence in sentences
        if sentence.strip() and not _ARCHIVE_LIMITATION_SENTENCE.search(sentence)
    ]
    return re.sub(r"\s+", " ", " ".join(retained)).strip()


def is_unsupported_clearance_claim(value: object) -> bool:
    """Identify model prose that would imply a partial archive was cleared."""
    text = str(value or "")
    return bool(
        _UNSUPPORTED_CLEARANCE_CLAIM.search(text)
        and not _EXPLICIT_UNSAFE_CLAIM.search(text)
    )


def append_attachment_limitation_once(explanation: object, limitation: object) -> str:
    """Include exact inspection detail at most once and retain a safety note."""
    existing = str(explanation or "").strip()
    detail = str(limitation or "Some attachment content could not be inspected.").strip()
    normalized_existing = " ".join(existing.casefold().split())
    normalized_detail = " ".join(detail.casefold().split())
    safety_note = "This does not establish that the attachment is safe."
    normalized_safety_note = " ".join(safety_note.casefold().split())

    if normalized_detail and normalized_detail in normalized_existing:
        if normalized_safety_note in normalized_existing:
            return existing
        return f"{existing} {safety_note}".strip()

    return (
        f"{existing} Attachment inspection was incomplete: {detail} {safety_note}"
    ).strip()
