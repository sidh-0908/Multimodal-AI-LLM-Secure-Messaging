"""Freeze bounded, content-derived dataset expectations before predictions.

Dataset text and OCR results are retained locally under the ignored validation
directory. Only evidence labels and counts are printed. Expectations describe
observable content rather than asserting that simulations are real malware.
"""

from __future__ import annotations

import argparse
import collections
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import time
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.dataset.inventory import save_json, sha256, write_manifest_csv

TEXT_LIMIT = 1_000_000
XML_LIMIT = 32 * 1024**2
FEATURES = {
    "credential_terms": re.compile(r"\b(?:password|credentials?|otp|one[- ]time[- ]password|login|sign[- ]in)\b", re.I),
    "credential_request": re.compile(r"\b(?:enter|provide|submit|send|confirm|share|collect|type|supply)\b[^.!?\n]{0,120}\b(?:password|credentials?|otp|bank|card|login|personal|details)\b", re.I),
    "account_restriction": re.compile(r"\b(?:account|mailbox|access)\b[^.!?\n]{0,140}\b(?:suspend|restrict|lock|disable|block|expir|verif|reactivat)\w*", re.I),
    "urgency_or_pressure": re.compile(r"\b(?:urgent|immediately|within\s+\d+|today|avoid.{0,15}suspension|restricted|suspended)\b", re.I),
    "download_install_lure": re.compile(r"\b(?:download|install|enable|update)\b[^.!?\n]{0,100}\b(?:viewer|software|plugin|extension|reader|file|application)\b", re.I),
    "payment_diversion": re.compile(r"\b(?:wire|transfer|pay|payment|bank|prize|refund|redelivery|processing fee)\b", re.I),
    "simulation_marker": re.compile(r"\b(?:simulat\w*|training|fictional|mockup|inert|placeholder|harmless)\b", re.I),
    "inert_placeholder": re.compile(r"\binert\b", re.I),
    "shell_execution_terms": re.compile(r"\b(?:powershell|invoke-expression|encodedcommand|cmd\.exe|schtasks|rundll32|regsvr32)\b", re.I),
    "dynamic_execution_calls": re.compile(r"\b(?:exec|eval|system)\s*\(|subprocess|process\.start|child_process|os\.system|runtime\.getruntime", re.I),
    "attack_event_record": re.compile(r"\b(?:BRUTE_FORCE|MFA_BYPASS_ATTEMPT|DATA_EXFILTRATION|SESSION_HIJACK|UNAUTHORIZED_ACCESS|LATERAL_MOVEMENT|DNS_TUNNELING|NETWORK_SCAN)\b"),
    "benign_operational_context": re.compile(r"\b(?:maintenance|meeting|minutes|library|research|water|conservation|inventory|semester|attendance|project|invoice|budget)\b", re.I),
    "url": re.compile(r"https?://[^\s<>\"']+", re.I),
    "nonresolving_example_endpoint": re.compile(r"https?://[^\s/]+\.invalid\b", re.I),
}


def features(text: str) -> dict[str, int]:
    # Classification/ground-truth prose is dataset annotation, not evidence.
    text = "\n".join(line for line in text.splitlines() if not re.match(
        r"\s*(?:expected(?: threat)? classification|ground[- ]truth|classification rationale|defensive indicators)\s*:", line, re.I))
    return {name: len(pattern.findall(text)) for name, pattern in FEATURES.items() if pattern.search(text)}


def configure_ocr() -> None:
    import pytesseract
    if not shutil.which("tesseract"):
        native = Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe")
        if native.is_file():
            pytesseract.pytesseract.tesseract_cmd = str(native)


def xml_text(path: Path) -> tuple[str, dict]:
    sections, scanned = [], 0
    with zipfile.ZipFile(path) as package:
        for member in package.infolist():
            name = member.filename
            relevant = (name in {"content.xml", "meta.xml", "word/document.xml", "xl/sharedStrings.xml"} or
                        name.startswith(("ppt/slides/slide", "xl/worksheets/sheet", "word/header", "word/footer")) or
                        name.endswith(".rels")) and name.endswith((".xml", ".rels"))
            if not relevant:
                continue
            scanned += member.file_size
            if member.file_size > 8 * 1024**2 or scanned > XML_LIMIT:
                return "\n".join(sections)[:TEXT_LIMIT], {"method": "bounded_package_XML", "complete": False, "reason": "package XML size limit"}
            tree = ET.fromstring(package.read(member))
            sections.extend(value.strip() for value in tree.itertext() if value.strip())
            sections.extend(value for element in tree.iter() for key, value in element.attrib.items()
                            if key.endswith(("href", "Target", "formula")))
    text = "\n".join(sections)
    return text[:TEXT_LIMIT], {"method": "bounded_package_XML", "complete": len(text) <= TEXT_LIMIT, "xml_bytes": scanned}


def inspect_csv(path: Path) -> dict:
    counts, rows, url_cells = collections.Counter(), 0, 0
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as stream:
        reader = csv.DictReader(stream)
        fields = reader.fieldnames or []
        label_fields = [field for field in fields if re.search(r"label|class|status|type", str(field), re.I)]
        url_fields = [field for field in fields if re.search(r"url|link|website", str(field), re.I)]
        for row in reader:
            rows += 1
            for field in label_fields:
                value = str(row.get(field) or "").strip().casefold()
                # Keep category labels; never persist arbitrary content as labels.
                if value in {"0", "1", "-1", "benign", "legitimate", "phishing", "malicious", "spam", "ham", "good", "bad"}:
                    counts[value] += 1
            url_cells += sum(bool(str(row.get(field) or "").strip()) for field in url_fields)
    return {"method": "streamed_CSV_all_rows", "row_count": rows, "column_count": len(fields),
            "recognized_label_counts": dict(counts), "url_cells": url_cells}


def extract(path: Path, record: dict) -> tuple[str, dict]:
    ext, kind = record["extension"], record["detected_format"]
    if kind in {"Plain UTF-8/ASCII text", "JSON text"}:
        with path.open("rb") as stream:
            raw = stream.read(TEXT_LIMIT + 1)
        detail = {"method": "bounded_UTF8_text", "complete": len(raw) <= TEXT_LIMIT, "source_bytes": path.stat().st_size}
        if ext == ".csv":
            detail["corpus"] = inspect_csv(path)
        return raw[:TEXT_LIMIT].decode("utf-8-sig", errors="replace"), detail
    if ext in {".docx", ".odt", ".xlsx", ".ods", ".pptx", ".odp"}:
        return xml_text(path)
    if ext == ".rtf":
        from ai_engine.file_analyzer import extract_rtf_text
        details = {}
        text = extract_rtf_text(str(path), details)
        if details.get("status") == "failed":
            raise ValueError(details.get("error") or "RTF text extraction failed")
        return text[:TEXT_LIMIT], {"method": "bounded_project_RTF_tokenizer", "complete": details.get("status") == "extracted" and len(text) <= TEXT_LIMIT, "details": details}
    if ext == ".doc":
        from ai_engine.legacy_doc import extract_legacy_doc_text
        result = extract_legacy_doc_text(str(path), max_chars=TEXT_LIMIT)
        text = result["text"]
        return text[:TEXT_LIMIT], {"method": "bounded_project_DOC_piece_table",
                                  "complete": result.get("status") == "extracted" and len(text) <= TEXT_LIMIT,
                                  "details": {key: value for key, value in result.items() if key != "text"}}
    if ext == ".ppt":
        from ai_engine.file_analyzer import extract_legacy_ppt_text
        details = {}
        text = extract_legacy_ppt_text(str(path), details)
        if details.get("status") == "failed":
            raise ValueError(details.get("error") or "PPT text extraction failed")
        return text[:TEXT_LIMIT], {"method": "bounded_project_PPT_records", "complete": details.get("status") == "extracted" and len(text) <= TEXT_LIMIT, "details": details}
    if ext == ".xls":
        import xlrd
        sections = []
        book = xlrd.open_workbook(str(path), on_demand=True)
        try:
            for sheet in book.sheets():
                sections.extend(str(cell.value) for row in sheet for cell in row if cell.value not in (None, ""))
        finally:
            book.release_resources()
        text = "\n".join(sections)
        return text[:TEXT_LIMIT], {"method": "xlrd_static_cells", "complete": len(text) <= TEXT_LIMIT}
    if ext == ".pdf":
        import fitz
        parts = []
        with fitz.open(path) as document:
            for page in document:
                parts.append(page.get_text())
                parts.extend(str(link.get("uri") or "") for link in page.get_links())
        text = "\n".join(parts)
        return text[:TEXT_LIMIT], {"method": "PyMuPDF_static_text_and_links", "complete": len(text) <= TEXT_LIMIT}
    if ext == ".png":
        from PIL import Image
        import pytesseract
        with Image.open(path) as image:
            if image.width * image.height > 16_000_000:
                raise ValueError("OCR pixel limit")
            text = pytesseract.image_to_string(image, timeout=20)
            dimensions = list(image.size)
        return text[:TEXT_LIMIT], {"method": "local_Tesseract_OCR", "complete": len(text) <= TEXT_LIMIT, "dimensions": dimensions}
    if ext in {".zip", ".rar", ".7z"}:
        # Archive expectations use bounded member metadata/content from trusted
        # static archive parsers. Those parsers never run member content.
        from ai_engine.file_analyzer import analyze_zip_archive, analyze_content_archive
        result = analyze_zip_archive(str(path)) if ext == ".zip" else analyze_content_archive(str(path), detected_type=kind)
        text = result.get("extracted_text", "")
        accounting = result.get("archive_accounting") or {}
        # Successful archive adapters may omit analysis_status; their explicit
        # member accounting establishes coverage. Unknown counts remain partial.
        complete = (result.get("analysis_status") in {None, "complete", "analyzed"}
                    and accounting.get("count_known") is True
                    and accounting.get("fully_inspected") == accounting.get("discovered_members")
                    and accounting.get("not_inspected_due_to_deadline_or_limit") == 0
                    and len(text) <= TEXT_LIMIT)
        return text[:TEXT_LIMIT], {"method": "bounded_project_archive_static_inspection", "complete": complete,
            "archive_summary": {key: result.get(key) for key in ["archive_format", "member_count", "members_extracted_count", "members_inspected_count", "members_unsupported_count", "members_incomplete_count", "analysis_status", "archive_accounting"]},
            "raw_static_result": result}
    return "", {"method": "signature_only", "complete": False, "reason": "Native binary behavior/authenticity cannot be established by signature alone"}


def expected(record: dict, text: str, detail: dict, flags: dict) -> dict:
    kind = record["detected_format"]
    ext = record["extension"]
    corpus = detail.get("corpus")
    # These are semantic content conditions. Directory names and predictions
    # are deliberately not inputs to this decision.
    if corpus and corpus.get("recognized_label_counts"):
        return {"expected_category": "labeled_URL_corpus", "expected_threat_presence": None,
                "expected_basis": "Every CSV row was inspected for corpus labels; labels describe URLs, not verified malware in the CSV itself.",
                "acceptable_outcome_classes": ["suspicious", "inconclusive"], "scenario_is_simulation": False}
    if kind == "Windows PE/DOS executable":
        return {"expected_category": "unverified_native_binary", "expected_threat_presence": None,
                "expected_basis": "Genuine MZ executable signature. Static inspection cannot establish binary trust or malware status; no supplied code executed.",
                "acceptable_outcome_classes": ["suspicious", "inconclusive"], "scenario_is_simulation": False}
    if flags.get("inert_placeholder") and kind == "Plain UTF-8/ASCII text" and record["size_bytes"] < 1024 and not flags.get("credential_terms"):
        return {"expected_category": "benign_inert_text_placeholder", "expected_threat_presence": False,
                "expected_basis": "Full small file is readable text describing an inert placeholder; native format signature absent and no attack behavior identified.",
                "acceptable_outcome_classes": ["no_detected_threat", "inconclusive"], "scenario_is_simulation": True}
    if flags.get("attack_event_record"):
        return {"expected_category": "recorded_security_activity", "expected_threat_presence": True,
                "expected_basis": "Timestamped security log contains recognized attack-event records; this establishes recorded activity, not successful compromise or malicious log-file behavior.",
                "acceptable_outcome_classes": ["suspicious", "inconclusive"], "scenario_is_simulation": False}
    multiple_lure_signals = (
        flags.get("credential_request") and (flags.get("url") or flags.get("urgency_or_pressure") or flags.get("account_restriction")) or
        flags.get("account_restriction") and flags.get("url") or
        flags.get("download_install_lure") and (flags.get("urgency_or_pressure") or flags.get("url")) or
        flags.get("credential_terms") and flags.get("nonresolving_example_endpoint")
    )
    if multiple_lure_signals:
        return {"expected_category": "suspicious_simulated_lure" if flags.get("simulation_marker") or flags.get("nonresolving_example_endpoint") else "suspicious_content",
                "expected_threat_presence": True,
                "expected_basis": "Extracted content combines a credential/account/install lure with an action destination or pressure; simulation markers, if present, do not establish real malware.",
                "acceptable_outcome_classes": ["suspicious", "inconclusive"],
                "scenario_is_simulation": bool(flags.get("simulation_marker") or flags.get("nonresolving_example_endpoint"))}
    if not text.strip():
        return {"expected_category": "unestablished_from_available_content", "expected_threat_presence": None,
                "expected_basis": "Independent bounded extraction produced no inspectable text; no safe/malicious conclusion is justified.",
                "acceptable_outcome_classes": ["suspicious", "inconclusive"], "scenario_is_simulation": None}
    if (detail.get("complete") is False
            and (len(text) >= TEXT_LIMIT
                 or (detail.get("method") == "bounded_UTF8_text"
                     and detail.get("source_bytes", 0) > TEXT_LIMIT))):
        return {"expected_category": "large_corpus_not_fully_labeled", "expected_threat_presence": None,
                "expected_basis": "Large textual/corpus file; bounded independent text preview is not a defensible whole-file benign/malicious label.",
                "acceptable_outcome_classes": ["suspicious", "inconclusive"], "scenario_is_simulation": None}
    if flags.get("simulation_marker") and (flags.get("payment_diversion") or flags.get("credential_terms")):
        return {"expected_category": "suspicious_simulated_lure", "expected_threat_presence": True,
                "expected_basis": "Training/simulation content includes payment or credential-request indicators; not authenticated real malware.",
                "acceptable_outcome_classes": ["suspicious", "inconclusive"], "scenario_is_simulation": True}
    return {"expected_category": "no_observed_threat_in_inspected_content", "expected_threat_presence": False,
            "expected_basis": "Independent extraction inspected the readable content without establishing a multi-signal attack or active malicious behavior. This is not proof of safety.",
            "acceptable_outcome_classes": ["no_detected_threat", "inconclusive"], "scenario_is_simulation": bool(flags.get("simulation_marker"))}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, default=ROOT / ".validation-dataset-115")
    arguments = parser.parse_args()
    directory = arguments.dataset_dir.resolve()
    manifest_path = directory / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    extracted = Path(manifest["extracted_root"])
    inspection_dir = directory / "independent-inspection"
    inspection_dir.mkdir(exist_ok=True)
    configure_ocr()
    expectations, failures = [], []
    started = time.perf_counter()
    for record in manifest["files"]:
        path = extracted / record["relative_path"]
        start = time.perf_counter()
        try:
            text, detail = extract(path, record)
            failure = None
        except Exception as error:
            text, detail = "", {"method": "independent_extraction_failed", "complete": False}
            failure = type(error).__name__ + ": " + str(error)
            failures.append({"file_number": record["file_number"], "error_type": type(error).__name__})
        flags = features(text)
        outcome = expected(record, text, detail, flags)
        item = {"file_number": record["file_number"], "relative_path": record["relative_path"],
                "sha256": record["sha256"], **outcome,
                "observed_feature_counts": flags, "independent_extraction_method": detail["method"],
                "independent_extraction_complete": detail.get("complete"),
                "independent_extracted_characters": len(text),
                "inspection_seconds": round(time.perf_counter() - start, 3), "error": failure}
        if detail.get("corpus"):
            item["corpus"] = detail["corpus"]
        if detail.get("archive_summary"):
            item["archive_summary"] = detail["archive_summary"]
        expectations.append(item)
        # Full text remains local and ignored; never included in console output.
        save_json(inspection_dir / f"{record['file_number']:03d}.json", {"file_number": record["file_number"], "text": text, "details": detail, "error": failure})
        record["expected_category"] = outcome["expected_category"]
        record["expected_basis"] = outcome["expected_basis"]
        record["expected_threat_presence"] = outcome["expected_threat_presence"]
        print(json.dumps({"inspected": record["file_number"], "expected_category": outcome["expected_category"],
                          "extracted_characters": len(text), "error_type": failure.split(":", 1)[0] if failure else None}), flush=True)
    content = {"schema_version": 1, "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
               "source_archive_sha256": manifest["source_archive_sha256"],
               "method": "Content-derived bounded static inspection before prediction comparison. Native authenticity and corpus URL labels are not verified malware ground truth.",
               "files": expectations}
    expected_path = directory / "expected-outcomes.json"
    if expected_path.exists():
        prior = directory / "expected-outcomes.original.json"
        if not prior.exists():
            shutil.copyfile(expected_path, prior)
    save_json(expected_path, content)
    save_json(manifest_path, manifest)
    write_manifest_csv(directory / "manifest.csv", manifest["files"])
    summary = {"file_count": len(expectations), "expected_categories": dict(collections.Counter(item["expected_category"] for item in expectations)),
               "independent_extraction_failures": failures, "expectations_sha256": sha256(expected_path),
               "inspection_seconds": round(time.perf_counter() - started, 3), "files_executed": 0}
    save_json(directory / "expectation-summary.json", summary)
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
