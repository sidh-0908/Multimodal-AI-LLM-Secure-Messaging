"""PDF extraction must retain source evidence or disclose its shared limit."""

from io import BytesIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pymupdf
from PIL import Image

from ai_engine import pdf_processor
from ai_engine.cross_verifier import verify_evidence
from ai_engine.evidence_extractor import extract_evidence
from ai_engine.file_analyzer import analyze_file


REQUEST = (
    "Send your current password and one-time code before your account is "
    "restricted within 15 minutes."
)


class PdfEvidenceCoverageTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-pdf-coverage-")
        self.root = Path(self.directory.name)
        self.addCleanup(self.directory.cleanup)

    def make_text_pdf(self, name="large-page.pdf"):
        path = self.root / name
        with pymupdf.open() as document:
            page = document.new_page(width=1000, height=1000)
            for index in range(130):
                page.insert_text(
                    (10, 10 + index * 4), "Routine meeting note. " * 25, fontsize=1,
                )
            page.insert_text((10, 600), REQUEST, fontsize=8)
            document.save(path)
        return path

    def make_image_pdf(self, *, selectable):
        image = Image.new("RGB", (100, 60), "white")
        output = BytesIO()
        image.save(output, "PNG")
        path = self.root / ("embedded.pdf" if selectable else "scanned.pdf")
        with pymupdf.open() as document:
            page = document.new_page(width=600, height=800)
            page.insert_image(pymupdf.Rect(20, 20, 120, 80), stream=output.getvalue())
            if selectable:
                page.insert_text((20, 120), "Routine meeting notes.")
            document.save(path)
        return path

    def assert_request_is_verified(self, result):
        evidence = verify_evidence(extract_evidence(
            pdf_text=result["extracted_text"], file_analysis=result,
        ))
        self.assertTrue(evidence["credential_request_evidence"]["credential_request_detected"])
        self.assertGreater(evidence["finding_count"], 0)

    def test_selectable_page_over_50000_characters_preserves_late_request(self):
        path = self.make_text_pdf()
        with pymupdf.open(path) as source:
            source_text = source[0].get_text("text")
        self.assertGreater(source_text.index(REQUEST), 50_000)
        result = analyze_file(str(path))
        self.assertIn(REQUEST, result["extracted_text"])
        self.assertEqual(result["analysis_status"], "analyzed")
        self.assertEqual(result["content_extraction"]["status"], "extracted")
        self.assert_request_is_verified(result)

    def test_embedded_image_ocr_over_10000_characters_preserves_late_request(self):
        path = self.make_image_pdf(selectable=True)
        ocr_text = "Routine meeting note. " * 550 + REQUEST
        self.assertGreater(ocr_text.index(REQUEST), 10_000)
        # The OCR boundary is controlled here to isolate retention from OCR
        # recognition; the separate multimodal matrix runs real Tesseract.
        with patch.object(pdf_processor, "extract_image_text_from_image", return_value=ocr_text):
            result = analyze_file(str(path))
        self.assertIn(REQUEST, result["extracted_text"])
        self.assertEqual(result["content_extraction"]["status"], "extracted")
        self.assert_request_is_verified(result)

    def test_scanned_page_ocr_over_10000_characters_preserves_late_request(self):
        path = self.make_image_pdf(selectable=False)
        ocr_text = "Routine meeting note. " * 550 + REQUEST
        with patch.object(
            pdf_processor, "extract_image_text_from_image", side_effect=["image text", ocr_text],
        ):
            result = analyze_file(str(path))
        self.assertIn(REQUEST, result["extracted_text"])
        self.assertEqual(result["content_extraction"]["status"], "extracted")
        self.assert_request_is_verified(result)

    def test_shared_document_character_limit_still_discloses_incomplete_coverage(self):
        path = self.make_text_pdf()
        with patch.object(pdf_processor, "MAX_PDF_EXTRACTED_TEXT_CHARS", 1024):
            result = analyze_file(str(path))
        self.assertNotIn(REQUEST, result["extracted_text"])
        self.assertEqual(result["analysis_status"], "partial")
        self.assertEqual(result["content_extraction"]["status"], "partial")
        self.assertIn("PDF text extraction reached the safe text limit", result["extracted_text"])
        self.assertLess(len(result["extracted_text"]), 2100)

    def test_successful_empty_embedded_ocr_completes_configured_inspection_without_inventing_text(self):
        path = self.make_image_pdf(selectable=True)
        with patch.object(pdf_processor, "extract_image_text_from_image", return_value="") as ocr:
            result = analyze_file(str(path))
        ocr.assert_called_once()
        details = result["content_extraction_details"]
        self.assertEqual(result["analysis_status"], "analyzed")
        self.assertEqual(result["content_extraction"]["status"], "extracted")
        self.assertTrue(details["configured_inspection_complete"])
        self.assertEqual(details["ocr_status"], "completed")
        self.assertEqual(details["embedded_images_ocr_attempted"], 1)
        self.assertEqual(details["embedded_images_ocr_inspected"], 1)
        self.assertEqual(details["embedded_images_ocr_no_text"], 1)
        self.assertEqual(details["embedded_image_ocr"][0]["ocr_status"], "no_text")
        self.assertEqual(details["image_ocr_characters_extracted"], 0)
        self.assertEqual(result["extracted_text"], "[PDF PAGE 1 - SELECTABLE TEXT]\nRoutine meeting notes.")
        self.assertNotIn("limitation", details)
        self.assertTrue(any("Non-text visual meaning and QR decoding" in note
                            and "does not establish" in note for note in details["coverage_notes"]))
        evidence = verify_evidence(extract_evidence(pdf_text=result["extracted_text"], file_analysis=result))
        self.assertEqual(evidence["finding_count"], 0)

    def test_successful_empty_scanned_ocr_is_recorded_as_no_text_without_failure_or_fabricated_evidence(self):
        path = self.make_image_pdf(selectable=False)
        with patch.object(pdf_processor, "extract_image_text_from_image", return_value="") as ocr:
            result = analyze_file(str(path))
        self.assertEqual(ocr.call_count, 2)  # Embedded image and rendered page.
        details = result["content_extraction_details"]
        self.assertEqual(result["analysis_status"], "analyzed")
        self.assertEqual(result["content_extraction"]["status"], "no_text_extracted")
        self.assertTrue(details["configured_inspection_complete"])
        self.assertEqual(details["ocr_status"], "completed")
        self.assertEqual(details["scanned_pages_ocr_attempted"], 1)
        self.assertEqual(details["scanned_pages_ocr_inspected"], 1)
        self.assertEqual(details["scanned_pages_ocr_no_text"], 1)
        self.assertEqual(details["scanned_page_ocr"][0]["ocr_status"], "no_text")
        self.assertEqual(result["extracted_text"], "")
        self.assertGreater(len(details["coverage_notes"]), 0)

    def test_real_ocr_diagnostics_and_exceptions_remain_partial_even_when_selectable_text_succeeds(self):
        path = self.make_image_pdf(selectable=True)
        cases = (
            "[OCR unavailable: the Tesseract executable is not installed.]",
            "[OCR incomplete: OCR exceeded its configured time limit.]",
            "[OCR skipped: image exceeds the safe pixel limit.]",
            RuntimeError("Image decoding failed"),
        )
        for diagnostic in cases:
            with self.subTest(diagnostic=str(diagnostic)):
                boundary = ({"side_effect": diagnostic} if isinstance(diagnostic, Exception)
                            else {"return_value": diagnostic})
                with patch.object(pdf_processor, "extract_image_text_from_image", **boundary):
                    result = analyze_file(str(path))
                details = result["content_extraction_details"]
                self.assertEqual(result["analysis_status"], "partial")
                self.assertEqual(result["content_extraction"]["status"], "partial")
                self.assertFalse(details["configured_inspection_complete"])
                self.assertEqual(details["ocr_status"], "partial")
                self.assertEqual(details["embedded_images_ocr_inspected"], 0)
                self.assertEqual(details["embedded_images_ocr_no_text"], 0)
                self.assertTrue(details["limitation"])
                self.assertIn("Routine meeting notes.", result["extracted_text"])

    def test_image_count_limit_does_not_become_a_successful_empty_ocr_result(self):
        path = self.make_image_pdf(selectable=True)
        with (
            patch.object(pdf_processor, "MAX_PDF_IMAGES_PER_PAGE", 0),
            patch.object(pdf_processor, "extract_image_text_from_image") as ocr,
        ):
            result = analyze_file(str(path))
        ocr.assert_not_called()
        details = result["content_extraction_details"]
        self.assertEqual(result["analysis_status"], "partial")
        self.assertFalse(details["configured_inspection_complete"])
        self.assertEqual(details["ocr_status"], "partial")
        self.assertEqual(details["embedded_images_ocr_inspected"], 0)
        self.assertIn("count limit", details["limitation"])


if __name__ == "__main__":
    unittest.main()
