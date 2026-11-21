"""Retain source-linked observations inside statically inspected archives."""

from collections import Counter
from copy import deepcopy

from ai_engine.evidence_schema import make_evidence_record, merge_evidence_records


def _member_location(item: dict, member_path: str) -> dict:
    """Copy an existing observation and retain its original member location."""
    value = deepcopy(item)
    location = str(value.get("source_location") or "").strip()
    prefix = f"Archive member {member_path}"
    value["archive_member"] = member_path
    value["source_location"] = f"{prefix}, {location}" if location else prefix
    value["source_locations"] = [value["source_location"]]
    return value


def archive_container_indicators(security: dict) -> list:
    """Exclude the display strings copied from children already correlated."""
    members = security.get("members_analyzed") or []
    names = [str(member.get("filename") or "") for member in members
             if isinstance(member, dict) and member.get("filename")]
    return [item for item in security.get("suspicious_indicators") or []
            if not isinstance(item, str) or not (
                any(item.startswith(name + ": ") for name in names)
                or item.startswith("Archive member has suspicious static findings: ")
            )]


def collect_archive_member_analysis(file_analysis: dict) -> dict | None:
    """Apply the existing cross-evidence rules to retained member content.

    Each leaf uses its own extracted text and file hash. Correlating one flattened
    archive text would lose locations and could join a request in one document
    with unrelated words in another. No file is opened again and no model is run.
    Legacy saved trees without retained content keep their existing fallback.
    """
    if not isinstance(file_analysis, dict) or file_analysis.get("category") != "archive":
        return None
    # Runtime imports avoid a module cycle: the cross verifier calls this helper.
    from ai_engine.cross_verifier import verify_cross_evidence
    from ai_engine.evidence_extractor import extract_evidence

    container_hash = (file_analysis.get("file_info") or {}).get("sha256")
    collected = {"normalized_evidence": [], "members": [], "detected_urls": [],
                 "retained_content": False}

    def attach(records: list, info: dict, member_path: str) -> list:
        output = []
        for finding in records:
            if not isinstance(finding, dict) or not finding.get("matched_evidence"):
                continue
            # Rebind generic text/URL records to the real child hash; already
            # hashed static findings retain the same identity under normalization.
            record = make_evidence_record(finding, file_info=info)
            if record is None:
                continue
            record = _member_location(record, member_path)
            for source in record["provenance"]:
                source["archive_member"] = member_path
                source["source_location"] = record["source_location"]
                if container_hash:
                    source["container_sha256"] = container_hash
            output.append(record)
        return merge_evidence_records(output)

    def visit(security: dict, ancestry: tuple[str, ...] = ()) -> None:
        for member in security.get("members_analyzed") or []:
            if not isinstance(member, dict):
                continue
            path = (*ancestry, str(member.get("filename") or "unknown"))
            member_path = "!/".join(path)
            category = member.get("category")
            info = dict(member.get("file_info") or {})
            info["filename"] = str(member.get("filename") or "unknown")
            child_security = member.get("security_analysis") or {}
            if category == "archive" or isinstance(child_security.get("members_analyzed"), list):
                # Container-level traversal/link/bomb observations are separate
                # from its children, and need their own archive location too.
                from ai_engine.evidence_schema import normalize_evidence_records
                structural = normalize_evidence_records(
                    archive_container_indicators(child_security), source="file",
                    extraction_method=str(child_security.get("analysis_type") or "static_file_analysis"),
                    file_info=info,
                )
                collected["normalized_evidence"].extend(attach(structural, info, member_path))
                visit(child_security, path)
                continue
            if "extracted_text" not in member:
                continue
            collected["retained_content"] = True
            if isinstance(member.get("log_analysis"), dict):
                # The dedicated log collector preserves recorded activity and
                # never treats historical event messages as sender instructions.
                continue
            source = {
                "pdf": "pdf_text", "image": "image_text", "spreadsheet": "spreadsheet_text",
                "presentation": "presentation_text",
            }.get(category, "document_text")
            child = {**member, "file_info": info}
            evidence = extract_evidence(**{source: str(member.get("extracted_text") or "")},
                                        file_analysis=child)
            result = verify_cross_evidence(evidence)
            canonical = attach(result["normalized_evidence"], info, member_path)
            collected["normalized_evidence"].extend(canonical)
            collected["detected_urls"].extend(evidence.get("detected_urls") or [])
            for name in ("document_threat_evidence", "document_security_evidence",
                         "meaningful_suspicious_urls", "url_impersonation_evidence"):
                result[name] = [_member_location(item, member_path)
                                for item in result.get(name) or [] if isinstance(item, dict)]
            credential = result.get("credential_request_evidence") or {}
            credential["supporting_evidence"] = [_member_location(item, member_path)
                                                for item in credential.get("supporting_evidence") or []]
            result["credential_request_evidence"] = credential
            result["normalized_evidence"] = canonical
            # Persist each child's deterministic result as part of the existing
            # recursive JSON tree; no new table or analysis/report ID is created.
            member["cross_verification"] = deepcopy(result)
            member["normalized_findings"] = deepcopy(canonical)
            collected["members"].append(result)

    visit(file_analysis.get("security_analysis") or {})
    if not collected["retained_content"]:
        return None
    collected["normalized_evidence"] = merge_evidence_records(collected["normalized_evidence"])
    collected["detected_urls"] = list(dict.fromkeys(collected["detected_urls"]))
    return collected


def collect_archive_member_evidence(file_analysis: dict) -> list:
    """Public projection for consumers that only need canonical member records."""
    analysis = collect_archive_member_analysis(file_analysis)
    return analysis["normalized_evidence"] if analysis else []


def collect_archive_log_analysis(file_analysis: dict) -> dict | None:
    """Collect existing child findings without re-parsing historical log text.

    Child hashes and finding identities stay unchanged. Container provenance
    ties each extraction to one uploaded artifact rather than fabricating
    independent corroboration from the archive and its individual parsers.
    """
    if not isinstance(file_analysis, dict) or file_analysis.get("category") != "archive":
        return None
    container_hash = (file_analysis.get("file_info") or {}).get("sha256")
    records = []
    logs = []
    seen_sources = set()

    def visit(security: dict, ancestry: tuple[str, ...] = ()) -> None:
        members = security.get("members_analyzed") or []
        for member in members:
            if not isinstance(member, dict):
                continue
            path = (*ancestry, str(member.get("filename") or "unknown"))
            log = member.get("log_analysis")
            if isinstance(log, dict):
                child_hash = (member.get("file_info") or {}).get("sha256")
                identity = child_hash or path
                if identity not in seen_sources:
                    logs.append(log)
                    seen_sources.add(identity)
                for finding in log.get("findings") or []:
                    if not isinstance(finding, dict) or not finding.get("id"):
                        continue
                    item = deepcopy(finding)
                    member_path = "!/".join(path)
                    location = f"Archive member {member_path}, lines {item.get('source_line_start', '?')}-{item.get('source_line_end', '?')}"
                    item["source_location"] = location
                    item["source_locations"] = [location]
                    for provenance in item.get("provenance") or []:
                        if not isinstance(provenance, dict):
                            continue
                        provenance["archive_member"] = member_path
                        provenance["source_location"] = location
                        if container_hash:
                            provenance["container_sha256"] = container_hash
                    records.append(item)
            nested = member.get("security_analysis")
            if isinstance(nested, dict):
                visit(nested, path)

    visit(file_analysis.get("security_analysis") or {})
    if not logs:
        return None
    findings = merge_evidence_records(records)
    event_counts = Counter()
    severity_counts = Counter()
    limitations = []
    for log in logs:
        event_counts.update(log.get("event_counts") or {})
        severity_counts.update(log.get("severity_counts") or {})
        limitations.extend(str(item) for item in log.get("limitations") or [])
    complete = (file_analysis.get("analysis_status") == "analyzed"
                and all(log.get("status") == "completed" for log in logs))
    limitations.append(
        "These recorded log observations cover inspected archive log members only; "
        "they do not establish the safety of other members or confirm compromise."
    )
    counts = {key: sum(int(log.get(key) or 0) for log in logs)
              for key in ("lines_total", "parsed_event_count", "unparsed_line_count", "ignored_line_count")}
    return {
        "scope": "archive_member_logs", "status": "completed" if complete else "partial",
        "findings": findings, "finding_count": len(findings), **counts,
        "event_counts": dict(event_counts), "severity_counts": dict(severity_counts),
        "limitations": list(dict.fromkeys(limitations)),
        "inspected_log_sources": len(logs),
    }
