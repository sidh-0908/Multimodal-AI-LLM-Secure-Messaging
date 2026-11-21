"""Generate synthetic fixtures and optionally verify real parser/OCR evidence.

Development fixture builders are reused from existing regression modules.
Every source is synthetic and no contained URL is contacted.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import sys
import textwrap
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fitz
import openpyxl
import xlwt
from docx import Document
from PIL import Image, ImageDraw, ImageFont
from pptx import Presentation

from ai_engine.cross_verifier import verify_evidence
from ai_engine.evidence_extractor import extract_evidence
from ai_engine.file_analyzer import analyze_file
from backend.tests.test_document_analysis_end_to_end import make_legacy_doc
from backend.tests.test_document_threat_pipeline import odt_bytes
from backend.tests.test_legacy_office_analysis import make_ppt
from backend.tests.test_log_analysis_end_to_end import BENIGN_LOG, THREAT_LOG

SAFE = (
    "The team meeting is scheduled for Thursday at 10 AM. "
    "We will review routine maintenance tasks and the library schedule."
)
SUSPICIOUS = (
    "Send your current password and one-time code before your account is "
    "restricted within 15 minutes."
)
EXTENSIONS = ["pdf", "txt", "doc", "docx", "odt", "rtf", "xls", "xlsx", "csv",
              "ppt", "pptx", "png", "jpg", "jpeg", "log", "zip"]


def write_file(path: Path, text: str, suspicious: bool) -> None:
    ext = path.suffix.lower()
    if ext == ".pdf":
        doc = fitz.open()
        page = doc.new_page()
        page.insert_textbox(fitz.Rect(50, 50, 550, 750), text, fontsize=18)
        doc.save(path)
        doc.close()
    elif ext in {".txt", ".rtf", ".log"}:
        content = ("{\\rtf1\\ansi " + text + "}") if ext == ".rtf" else text
        if ext == ".log":
            content = THREAT_LOG if suspicious else BENIGN_LOG
        path.write_text(content, encoding="utf-8")
    elif ext == ".doc":
        make_legacy_doc(path, text)
    elif ext == ".docx":
        doc = Document()
        doc.add_paragraph(text)
        doc.save(path)
    elif ext == ".odt":
        path.write_bytes(odt_bytes(text))
    elif ext == ".xls":
        workbook = xlwt.Workbook()
        sheet = workbook.add_sheet("Review")
        sheet.write(0, 0, text)
        workbook.save(str(path))
    elif ext == ".xlsx":
        workbook = openpyxl.Workbook()
        workbook.active["A1"] = text
        workbook.save(path)
        workbook.close()
    elif ext == ".csv":
        with path.open("w", newline="", encoding="utf-8") as target:
            csv.writer(target).writerows([["message"], [text]])
    elif ext == ".ppt":
        make_ppt(path, text)
    elif ext == ".pptx":
        presentation = Presentation()
        slide = presentation.slides.add_slide(presentation.slide_layouts[5])
        slide.shapes.title.text = text
        presentation.save(path)
    elif ext in {".png", ".jpg", ".jpeg"}:
        image = Image.new("RGB", (1800, 500), "white")
        draw = ImageDraw.Draw(image)
        font = ImageFont.truetype("C:/Windows/Fonts/arial.ttf", 45)
        draw.multiline_text((40, 40), "\n".join(textwrap.wrap(text, 65)),
                            fill="black", font=font, spacing=20)
        image.save(path)
    elif ext == ".zip":
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("message.txt", text)
    else:
        raise ValueError(ext)


def evidence_for(result: dict) -> dict:
    category = result.get("category")
    source = {"image": "image_text", "pdf": "pdf_text", "document": "document_text",
              "spreadsheet": "spreadsheet_text", "presentation": "presentation_text"}.get(
                  category, "document_text")
    kwargs = {} if isinstance(result.get("log_analysis"), dict) else {
        source: result.get("extracted_text", "")}
    return verify_evidence(extract_evidence(file_analysis=result, **kwargs))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path,
                        help="New or empty evidence directory; populated directories are refused.")
    parser.add_argument("--verify", action="store_true",
                        help="Run real parsers, Tesseract and deterministic verification; no LLM calls.")
    arguments = parser.parse_args()
    output = arguments.output.resolve()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        parser.error("--output must be a new or empty directory; existing fixtures are never overwritten")
    output.mkdir(parents=True, exist_ok=True)
    fixture_root = output / "fixtures"
    fixture_root.mkdir()
    rows = []
    manifest = []
    failures = []
    started = time.perf_counter()
    for suspicious in (False, True):
        label = "suspicious" if suspicious else "safe"
        text = SUSPICIOUS if suspicious else SAFE
        for extension in EXTENSIONS:
            path = fixture_root / f"{label}.{extension}"
            write_file(path, text, suspicious)
            before = hashlib.sha256(path.read_bytes()).hexdigest()
            manifest.append({"filename": path.name, "path": str(path), "kind": label,
                             "sha256": before, "synthetic": True})
            if not arguments.verify:
                continue
            tick = time.perf_counter()
            result = analyze_file(str(path))
            evidence = evidence_for(result)
            elapsed = time.perf_counter() - tick
            after = hashlib.sha256(path.read_bytes()).hexdigest()
            finding_count = evidence.get("finding_count", 0)
            errors = []
            if result.get("execution_performed") is not False:
                errors.append("execution_performed must be false")
            if before != after:
                errors.append("source bytes changed")
            if result.get("analysis_status") not in {"analyzed", "partial"}:
                errors.append("parser did not analyze supported fixture")
            if result.get("content_extraction", {}).get("status") != "extracted":
                errors.append("fixture content was not completely extracted")
            if suspicious and finding_count == 0:
                errors.append("suspicious source has no verified evidence")
            if not suspicious and finding_count != 0:
                errors.append("benign source generated a security finding")
            if extension not in {"log", "zip"} and not result.get("extracted_text", "").strip():
                errors.append("empty extracted text")
            row = {
                "filename": path.name, "path": str(path), "synthetic": True,
                "kind": label, "sha256": before, "source_unchanged": before == after,
                "elapsed_seconds": round(elapsed, 4), "errors": errors,
                "analysis_status": result.get("analysis_status"),
                "content_extraction": result.get("content_extraction"),
                "file_info": result.get("file_info"), "category": result.get("category"),
                "extracted_text": result.get("extracted_text"),
                "finding_count": finding_count,
                "normalized_evidence": evidence.get("normalized_evidence"),
                "security_analysis": result.get("security_analysis"),
                "log_analysis": result.get("log_analysis"),
                "execution_performed": result.get("execution_performed"),
            }
            rows.append(row)
            if errors:
                failures.append({"filename": path.name, "errors": errors})
            print(json.dumps({key: row[key] for key in (
                "filename", "analysis_status", "finding_count", "elapsed_seconds", "errors")}), flush=True)
    if arguments.verify:
        summary = {"fixtures": len(rows), "formats": len(EXTENSIONS),
                   "elapsed_seconds": round(time.perf_counter() - started, 4),
                   "failed_fixtures": failures, "results": rows,
                   "model_calls": 0, "parser_or_ocr_replacements": False}
        (output / "parser-matrix-results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (output / "fixture-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"fixtures_generated": len(manifest), "parsers_verified": arguments.verify,
                      "failed_fixtures": len(failures), "output": str(output)}), flush=True)
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
