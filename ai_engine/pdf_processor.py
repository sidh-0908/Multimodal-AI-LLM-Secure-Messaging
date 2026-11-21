
from io import BytesIO
import os
import time

try:
    import pymupdf
except ImportError:
    pymupdf = None

from PIL import Image

from ai_engine.ocr_processor import extract_image_text_from_image

MAX_PDF_PAGES = 100
MAX_PDF_IMAGES_PER_PAGE = 20
MAX_PDF_IMAGES_TOTAL = 100
MAX_PDF_SCANNED_PAGES = 30
MAX_PDF_EXTRACTED_TEXT_CHARS = 250_000
try:
    MAX_PDF_PROCESSING_SECONDS = max(
        1, min(int(os.getenv("SECURECHAT_MAX_FILE_PROCESSING_SECONDS", "60")), 3600)
    )
except (TypeError, ValueError):
    MAX_PDF_PROCESSING_SECONDS = 60


def extract_pdf_text(file_path: str, details: dict | None = None) -> str:
    """
    Extract selectable text and OCR text from a PDF.

    Processing:
    1. Extract selectable text from each page.
    2. OCR images embedded inside each page.
    3. OCR the rendered page if it contains no selectable text.

    All processing happens locally. ``details`` distinguishes successful OCR
    with no recognized text from unavailable, failed or skipped inspection.
    """

    details = details if details is not None else {}
    details.update({
        "parser": "PyMuPDF selectable text and configured image/page OCR",
        "status": "partial", "text_extraction_status": "partial",
        "ocr_status": "not_required", "configured_inspection_complete": False,
        "inspection_scope": "configured_pdf_text_and_image_ocr",
        "coverage_notes": [], "pages_processed": 0,
        "embedded_images_ocr_attempted": 0, "embedded_images_ocr_inspected": 0,
        "embedded_images_ocr_no_text": 0, "embedded_image_ocr": [],
        "scanned_pages_ocr_attempted": 0, "scanned_pages_ocr_inspected": 0,
        "scanned_pages_ocr_no_text": 0, "scanned_page_ocr": [],
        "image_ocr_characters_extracted": 0,
    })
    limitations = []

    def limited(message: str) -> None:
        if message not in limitations:
            limitations.append(message)

    def inspect_ocr(text: str, record: dict, prefix: str) -> str:
        """The OCR wrapper returns diagnostic markers for actual failures."""
        text = text.strip()
        if text.casefold().startswith((
            "[ocr skipped:", "[ocr unavailable:", "[ocr incomplete:", "[ocr truncated:",
        )):
            record["ocr_status"] = "unavailable" if "[ocr unavailable:" in text.casefold() else "partial"
            record["limitation"] = text
            limited(text)
        else:
            record["ocr_status"] = "completed" if text else "no_text"
            record["characters_extracted"] = len(text)
            details[f"{prefix}_ocr_inspected"] += 1
            if not text:
                details[f"{prefix}_ocr_no_text"] += 1
            details["image_ocr_characters_extracted"] += len(text)
        return text

    if pymupdf is None:
        details.update(status="unsupported", text_extraction_status="unsupported",
                       limitation="The PyMuPDF parser is unavailable.")
        return "[PDF extraction skipped: the PyMuPDF parser is unavailable.]"

    extracted_sections = []
    extracted_chars = 0
    embedded_images_ocr = 0
    scanned_pages_ocr = 0
    deadline = time.monotonic() + MAX_PDF_PROCESSING_SECONDS

    with pymupdf.open(file_path) as pdf_document:
        if getattr(pdf_document, "needs_pass", False):
            details.update(status="encrypted", text_extraction_status="encrypted",
                           limitation="The PDF is encrypted or password protected.")
            return "[PDF extraction skipped: the document is encrypted or password protected.]"
        details["pages_total"] = pdf_document.page_count
        if pdf_document.page_count == 0:
            details["limitation"] = "The PDF contains no pages to inspect."
            return "[PDF contains no pages; no document content could be inspected.]"
        inspected_pages = min(pdf_document.page_count, MAX_PDF_PAGES)
        for page_index in range(inspected_pages):
            if time.monotonic() >= deadline:
                limited("PDF processing reached the configured time limit before all pages were inspected.")
                extracted_sections.append(
                    "[PDF analysis truncated: configured processing-time limit reached.]"
                )
                break
            if extracted_chars >= MAX_PDF_EXTRACTED_TEXT_CHARS:
                break
            page_number = page_index + 1
            page = pdf_document.load_page(page_index)
            details["pages_processed"] += 1
            page_sections = []

            # Apply the shared document character limit below. Per-page slices
            # silently dropped later evidence while reporting full extraction.
            page_text = page.get_text("text").strip()
            if page_text:
                page_sections.append(
                    f"[PDF PAGE {page_number} - SELECTABLE TEXT]\n{page_text}"
                )

            page_images = page.get_images(full=True)
            image_budget = max(0, MAX_PDF_IMAGES_TOTAL - embedded_images_ocr)
            image_limit = min(MAX_PDF_IMAGES_PER_PAGE, image_budget)
            image_texts = []
            for image_info in page_images[:image_limit]:
                if time.monotonic() >= deadline:
                    limited("Embedded-image OCR reached the PDF processing-time limit.")
                    details["ocr_status"] = "partial"
                    image_texts.append(
                        "[OCR incomplete: PDF processing exceeded its configured time limit.]"
                    )
                    break
                embedded_images_ocr += 1
                width = image_info[2] if len(image_info) > 3 else 0
                height = image_info[3] if len(image_info) > 3 else 0
                record = {"page": page_number, "xref": image_info[0], "width": width, "height": height}
                details["embedded_image_ocr"].append(record)
                if width and height and width * height > 16_000_000:
                    record.update(ocr_status="pixel_limit", limitation="Embedded image exceeds the safe pixel limit.")
                    limited(record["limitation"])
                    image_texts.append("[OCR skipped: embedded image exceeds the safe pixel limit.]")
                    continue
                try:
                    image_data = pdf_document.extract_image(image_info[0])
                    with Image.open(BytesIO(image_data["image"])) as image:
                        details["embedded_images_ocr_attempted"] += 1
                        ocr_text = extract_image_text_from_image(image)
                    ocr_text = inspect_ocr(ocr_text, record, "embedded_images")
                    if ocr_text:
                        image_texts.append(ocr_text)
                except Exception:
                    record.update(ocr_status="failed", limitation="An embedded PDF image could not be inspected.")
                    limited(record["limitation"])
                    image_texts.append("[OCR incomplete: an embedded PDF image could not be inspected.]")

            if image_texts:
                page_sections.append(
                    f"[PDF PAGE {page_number} - EMBEDDED IMAGE OCR]\n" + "\n".join(image_texts)
                )
            if len(page_images) > image_limit:
                limited("The embedded-image OCR count limit left PDF images uninspected.")
                details["ocr_status"] = "partial"
                page_sections.append(
                    f"[PDF page {page_number}: embedded-image OCR limit reached.]"
                )

            if not page_text:
                record = {"page": page_number}
                details["scanned_page_ocr"].append(record)
                if scanned_pages_ocr >= MAX_PDF_SCANNED_PAGES:
                    record.update(ocr_status="page_limit", limitation="The scanned-page OCR count limit was reached.")
                    limited(record["limitation"])
                    page_sections.append(
                        "[Scanned-page OCR limit reached; this page was not OCR inspected.]"
                    )
                elif time.monotonic() >= deadline:
                    record.update(ocr_status="deadline", limitation="Scanned-page OCR reached the PDF processing-time limit.")
                    limited(record["limitation"])
                    page_sections.append("[OCR incomplete: PDF processing exceeded its configured time limit.]")
                else:
                    scanned_pages_ocr += 1
                    estimated_pixels = page.rect.width * page.rect.height * 2.25
                    if estimated_pixels > 16_000_000:
                        record.update(ocr_status="pixel_limit", limitation="Scanned PDF page exceeds the safe pixel limit.")
                        limited(record["limitation"])
                        page_sections.append(
                            "[OCR skipped: scanned PDF page exceeds the safe pixel limit.]"
                        )
                    else:
                        try:
                            pixmap = page.get_pixmap(
                                matrix=pymupdf.Matrix(1.5, 1.5),
                                alpha=False
                            )
                            with Image.open(BytesIO(pixmap.tobytes("png"))) as page_image:
                                details["scanned_pages_ocr_attempted"] += 1
                                scanned_text = extract_image_text_from_image(page_image)
                            scanned_text = inspect_ocr(scanned_text, record, "scanned_pages")
                            if scanned_text:
                                page_sections.append(
                                    f"[PDF PAGE {page_number} - SCANNED PAGE OCR]\n{scanned_text}"
                                )
                        except Exception:
                            record.update(ocr_status="failed", limitation="A scanned PDF page could not be inspected.")
                            limited(record["limitation"])
                            page_sections.append(
                                "[OCR incomplete: a scanned PDF page could not be inspected.]"
                            )

            if page_sections:
                page_section = "\n\n".join(page_sections)
                remaining = MAX_PDF_EXTRACTED_TEXT_CHARS - extracted_chars
                extracted_sections.append(page_section[:remaining])
                extracted_chars += min(len(page_section), remaining)

        if pdf_document.page_count > inspected_pages:
            limited("The PDF page-count limit left additional pages uninspected.")
            extracted_sections.append(
                f"[PDF analysis truncated: only the first {inspected_pages} of "
                f"{pdf_document.page_count} pages were inspected.]"
            )
        elif extracted_chars >= MAX_PDF_EXTRACTED_TEXT_CHARS:
            limited("PDF text extraction reached the safe text limit; omitted content was not inspected.")
            details["character_truncated"] = True
            extracted_sections.append("[PDF text extraction reached the safe text limit.]")

    ocr_records = details["embedded_image_ocr"] + details["scanned_page_ocr"]
    if ocr_records:
        details["coverage_notes"].append(
            "PDF image/page inspection uses OCR for text. Non-text visual meaning and QR decoding "
            "are outside this inspection. Successful OCR with no recognized text does not establish "
            "that visual content, the attachment or external destinations are safe."
        )
        details["ocr_status"] = (
            "partial" if details["ocr_status"] == "partial"
            or any(record.get("ocr_status") not in {"completed", "no_text"}
                   for record in ocr_records) else "completed"
        )
    output = "\n\n".join(extracted_sections)[:MAX_PDF_EXTRACTED_TEXT_CHARS + 1000]
    status = "partial" if limitations else "extracted" if output.strip() else "no_text_extracted"
    details.update(status=status, text_extraction_status=status,
                   configured_inspection_complete=not limitations)
    if limitations:
        details["limitation"] = " ".join(limitations)
    return output
