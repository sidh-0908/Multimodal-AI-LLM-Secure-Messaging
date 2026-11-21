"""Stable source-linked evidence records shared by analysis and reports."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from typing import Any


_EXTRACTION_METHODS = {
    "message": "message_text_rules",
    "image": "image_ocr",
    "pdf": "pdf_text_extractor",
    "document": "document_text_extractor",
    "spreadsheet": "spreadsheet_text_extractor",
    "presentation": "presentation_text_extractor",
    "url": "static_url_heuristics",
    "file": "static_file_analyzer",
    "archive": "bounded_archive_member_analysis",
    "cross_verification": "cross_evidence_rules",
}


def _text(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


def _source_method(source: str, item: Mapping[str, Any]) -> str:
    explicit = _text(item.get("extraction_method"))
    if explicit:
        return explicit
    lowered = source.casefold()
    if lowered == "extracted_document_text":
        return "document_text_extractor"
    return _EXTRACTION_METHODS.get(lowered, "deterministic_analysis_rule")


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        return []
    return list(dict.fromkeys(_text(item) for item in value if isinstance(item, str) and _text(item)))


def _source_coordinates(finding: Mapping[str, Any]) -> dict[str, Any]:
    """Keep bounded parser coordinates on their individual source provenance.

    Different extractors can locate the same excerpt at different positions.
    Coordinates therefore belong to each provenance entry, not to a merged
    finding's shared identity. Character offsets refer to decoded source text.
    """
    coordinates: dict[str, Any] = {}
    for key, minimum in (("source_line_start", 1), ("source_line_end", 1),
                         ("source_char_start", 0), ("source_char_end", 0)):
        value = finding.get(key)
        if type(value) is int and value >= minimum:
            coordinates[key] = value
    for start, end in (("source_line_start", "source_line_end"),
                       ("source_char_start", "source_char_end")):
        if start in coordinates and end in coordinates and coordinates[end] < coordinates[start]:
            coordinates.pop(end)
    for key, alias, minimum in (("source_lines", "line_numbers", 1),
                                 ("source_char_offsets", "source_char_offsets", 0)):
        values = finding.get(key, finding.get(alias))
        if isinstance(values, (list, tuple)):
            # Bound both work and retained output even for malformed metadata.
            valid = {value for value in values[:100] if type(value) is int and value >= minimum}
            if valid:
                coordinates[key] = sorted(valid)[:25]
    return coordinates


def _merge_record_metadata(existing: dict[str, Any], record: Mapping[str, Any]) -> None:
    """Retain source references when two analyzers identify the same finding."""
    for singular, plural in (("source_location", "source_locations"),
                             ("source_modality", "source_modalities")):
        values = _strings(existing.get(plural)) + _strings(existing.get(singular))
        values += _strings(record.get(plural)) + _strings(record.get(singular))
        values = list(dict.fromkeys(values))
        if values:
            existing[singular] = values[0]
            existing[plural] = values
    for key in ("rule_id", "severity", "explanation"):
        if not existing.get(key) and record.get(key):
            existing[key] = record[key]
    indicators = _strings(existing.get("indicators")) + _strings(record.get("indicators"))
    if indicators:
        existing["indicators"] = list(dict.fromkeys(indicators))
    if record.get("compromise_confirmed") is False:
        existing["compromise_confirmed"] = False
    context = record.get("reported_context")
    if isinstance(context, Mapping):
        # Context describes the source's disclosure, never independent proof.
        current = dict(existing.get("reported_context") or {})
        for key, value in context.items():
            if isinstance(key, str) and isinstance(value, bool):
                current[key] = current.get(key, False) or value
        if current:
            existing["reported_context"] = current


def make_evidence_record(
    item: Any,
    *,
    source: str | None = None,
    extraction_method: str | None = None,
    file_info: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Create an ID-stable evidence object without exposing local file paths."""
    finding = item if isinstance(item, Mapping) else {"matched_evidence": item}
    evidence_text = _text(
        finding.get("matched_evidence")
        or finding.get("text")
        or finding.get("evidence")
        or finding.get("url")
        or finding.get("indicator")
        or finding.get("indicator_type")
    )
    if not evidence_text:
        return None

    finding_type = _text(
        finding.get("indicator_type")
        or finding.get("kind")
        or finding.get("type")
        or finding.get("indicator")
        or "deterministic_finding"
    ).casefold().replace(" ", "_")
    source_name = _text(finding.get("source") or source or "unknown").casefold()
    method = _text(extraction_method) or _source_method(source_name, finding)
    info = file_info if isinstance(file_info, Mapping) else {}
    file_hash = _text(info.get("sha256")) or None
    file_name = _text(info.get("filename")) or None

    # Use normalized source text and its file fingerprint. Repeated analyzer
    # reports of the same evidence merge provenance instead of increasing counts.
    identity = "\0".join((finding_type, evidence_text.casefold(), file_hash or ""))
    record_id = "ev_" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    provenance = {
        "source": source_name,
        "extraction_method": method,
    }
    if file_name:
        provenance["file_name"] = file_name
    if file_hash:
        provenance["file_sha256"] = file_hash
    provenance.update(_source_coordinates(finding))
    for singular, plural in (("source_location", "source_locations"),
                             ("source_modality", "source_modalities")):
        values = list(dict.fromkeys(_strings(finding.get(plural)) + _strings(finding.get(singular))))
        if values:
            provenance[singular] = values[0]
            provenance[plural] = values

    record = {
        "id": record_id,
        "kind": finding_type,
        "source": source_name,
        "extraction_method": method,
        "matched_evidence": evidence_text[:1000],
        "provenance": [provenance],
    }
    observation_scope = _text(
        finding.get("observation_scope") or finding.get("evidence_scope")
    )
    if observation_scope:
        record["observation_scope"] = observation_scope
        record["observation_scopes"] = [observation_scope]
    if finding.get("independent_observation") is False:
        record["independent_observation"] = False
    explanation = _text(finding.get("explanation"))
    if explanation:
        record["explanation"] = explanation[:1000]
    metadata = dict(finding)
    severity = _text(finding.get("severity") or finding.get("risk_level")).title()
    if severity in {"Low", "Medium", "High", "Critical"}:
        metadata["severity"] = severity
    else:
        metadata.pop("severity", None)
    _merge_record_metadata(record, metadata)
    return record


def normalize_evidence_records(
    items: Sequence[Any] | None,
    *,
    source: str | None = None,
    extraction_method: str | None = None,
    file_info: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Normalize and deduplicate evidence, retaining every distinct provenance."""
    if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
        return []
    records: dict[str, dict[str, Any]] = {}
    for item in items:
        record = make_evidence_record(
            item,
            source=source,
            extraction_method=extraction_method,
            file_info=file_info,
        )
        if not record:
            continue
        existing = records.get(record["id"])
        if existing is None:
            records[record["id"]] = record
            continue
        provenances = existing["provenance"]
        for provenance in record["provenance"]:
            if provenance not in provenances:
                provenances.append(provenance)
        scopes = existing.setdefault("observation_scopes", [])
        for scope in record.get("observation_scopes", []):
            if scope not in scopes:
                scopes.append(scope)
        if len(scopes) == 1:
            existing["observation_scope"] = scopes[0]
        elif scopes:
            existing["observation_scope"] = "multiple_scopes_same_finding"
        if record.get("independent_observation") is False:
            existing["independent_observation"] = False
        if not existing.get("explanation") and record.get("explanation"):
            existing["explanation"] = record["explanation"]
        _merge_record_metadata(existing, record)
    return list(records.values())


def merge_evidence_records(*groups: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Merge already-normalized records while preserving provenance."""
    records: dict[str, dict[str, Any]] = {}
    for group in groups:
        for item in group:
            if not isinstance(item, Mapping) or not item.get("id"):
                continue
            record = dict(item)
            provenance = list(record.get("provenance") or [])
            record["provenance"] = provenance
            record["observation_scopes"] = list(record.get("observation_scopes") or [])
            existing = records.get(str(record["id"]))
            if existing is None:
                records[str(record["id"])] = record
                continue
            for source_record in provenance:
                if source_record not in existing["provenance"]:
                    existing["provenance"].append(source_record)
            scopes = existing.setdefault("observation_scopes", [])
            for scope in record.get("observation_scopes", []):
                if scope not in scopes:
                    scopes.append(scope)
            if len(scopes) == 1:
                existing["observation_scope"] = scopes[0]
            elif scopes:
                existing["observation_scope"] = "multiple_scopes_same_finding"
            if record.get("independent_observation") is False:
                existing["independent_observation"] = False
            _merge_record_metadata(existing, record)
    return list(records.values())
