"""Bounded OCR of inline OpenDocument images, with honest inspection metadata."""

import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from PIL import Image

from ai_engine import file_analyzer, ocr_processor
from ai_engine.analysis_policy import AnalysisBudgetExceeded, use_analysis_budget


ODT_MIME = "application/vnd.oasis.opendocument.text"
OCR_TEXT = "Please provide student identification details today."


def image_bytes(image_format="PNG"):
    output = io.BytesIO()
    Image.new("RGB", (32, 24), "white").save(output, format=image_format)
    return output.getvalue()


def make_odt(path, *, targets=("Pictures/inline.png",), members=None):
    images = "".join(
        f'<draw:frame><draw:image xlink:href="{target}"/></draw:frame>'
        for target in targets
    )
    content = (
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
        'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" '
        'xmlns:xlink="http://www.w3.org/1999/xlink">'
        '<office:body><office:text><text:p>Routine document body.</text:p>'
        f'<text:p>{images}</text:p></office:text></office:body></office:document-content>'
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("mimetype", ODT_MIME, compress_type=zipfile.ZIP_STORED)
        archive.writestr("content.xml", content)
        for name, payload in (members if members is not None else {"Pictures/inline.png": image_bytes()}).items():
            archive.writestr(name, payload)


class OpenDocumentEmbeddedOcrTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-inline-ocr-")
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name, "inline.odt")

    def extract(self, response=OCR_TEXT):
        details = {}
        with patch.object(file_analyzer, "extract_image_text_from_image", return_value=response) as ocr:
            text = file_analyzer.extract_open_document_text(str(self.path), details)
        return text, details, ocr

    def test_inline_png_and_jpeg_are_decoded_and_passed_to_ocr_with_source_location(self):
        for extension, image_format in (("png", "PNG"), ("jpg", "JPEG")):
            with self.subTest(format=image_format):
                target = f"Pictures/inline.{extension}"
                make_odt(self.path, targets=(target,), members={target: image_bytes(image_format)})
                text, details, ocr = self.extract()
                ocr.assert_called_once()
                self.assertEqual(ocr.call_args.args[0].size, (32, 24))
                self.assertIn(OCR_TEXT, text)
                self.assertIn(f"[DOCUMENT PARAGRAPH 2 IMAGE OCR: {target}]", text)
                self.assertEqual(details["embedded_image_references"], 1)
                self.assertEqual(details["embedded_images_ocr_attempted"], 1)
                self.assertEqual(details["embedded_images_ocr_inspected"], 1)
                item = details["embedded_image_ocr"][0]
                self.assertEqual(item["source_member"], target)
                self.assertEqual(item["source_modality"], "image_ocr")
                self.assertEqual(item["ocr_status"], "text_extracted")
                self.assertEqual(item["extracted_characters"], len(OCR_TEXT))
                self.assertEqual(details["status"], "extracted")
                self.assertEqual(details["text_extraction_status"], "extracted")
                self.assertEqual(details["ocr_status"], "completed")
                self.assertTrue(details["configured_inspection_complete"])
                self.assertFalse(details["character_truncated"])
                self.assertEqual(details["limitations"], [])
                self.assertIsNone(details["limitation"])
                self.assertTrue(any("QR codes" in note for note in details["coverage_notes"]))

    def test_unavailable_and_timed_out_ocr_keep_specific_limitations_out_of_source_text(self):
        make_odt(self.path)
        for failure in (
            "[OCR unavailable: the Tesseract executable is not installed.]",
            "[OCR incomplete: OCR exceeded its configured time limit.]",
        ):
            with self.subTest(failure=failure):
                text, details, ocr = self.extract(failure)
                ocr.assert_called_once()
                self.assertEqual(details["status"], "partial")
                self.assertEqual(details["text_extraction_status"], "extracted")
                self.assertEqual(details["ocr_status"], "partial")
                self.assertFalse(details["configured_inspection_complete"])
                self.assertFalse(details["character_truncated"])
                self.assertEqual(details["embedded_images_ocr_attempted"], 1)
                self.assertEqual(details["embedded_images_ocr_inspected"], 0)
                self.assertEqual(details["image_ocr_characters_extracted"], 0)
                item = details["embedded_image_ocr"][0]
                self.assertEqual(item["extracted_characters"], 0)
                self.assertIn(failure, item["limitation"])
                self.assertIn(failure, details["limitation"])
                self.assertNotIn(failure, text)
                self.assertIn("Routine document body.", text)

    def test_empty_successful_ocr_is_inspected_without_invented_image_text(self):
        make_odt(self.path)
        text, details, ocr = self.extract("")
        ocr.assert_called_once()
        self.assertEqual(details["embedded_image_ocr"][0]["ocr_status"], "no_text")
        self.assertEqual(details["embedded_images_ocr_inspected"], 1)
        self.assertEqual(details["image_ocr_characters_extracted"], 0)
        self.assertEqual(details["status"], "extracted")
        self.assertEqual(details["ocr_status"], "completed")
        self.assertTrue(details["configured_inspection_complete"])
        self.assertNotIn("OCR completed", text)
        self.assertNotIn("[[ODF_IMAGE_", text)

    def test_unsafe_or_missing_image_reference_is_never_fetched_or_called_inspected(self):
        for target in ("../outside.png", "https://example.com/picture.png", "Pictures/missing.png"):
            with self.subTest(target=target):
                make_odt(self.path, targets=(target,), members={})
                _, details, ocr = self.extract()
                ocr.assert_not_called()
                self.assertEqual(details["embedded_images_ocr_attempted"], 0)
                self.assertEqual(details["embedded_images_ocr_inspected"], 0)
                self.assertIn(details["embedded_image_ocr"][0]["ocr_status"], {"unsafe_reference", "missing_member"})
                self.assertEqual(details["status"], "partial")

    def test_image_byte_pixel_count_and_total_limits_skip_without_false_inspection(self):
        make_odt(self.path)
        for limit_name in ("MAX_OPEN_DOCUMENT_IMAGE_BYTES", "MAX_OPEN_DOCUMENT_TOTAL_IMAGE_BYTES", "MAX_OCR_PIXELS", "MAX_OPEN_DOCUMENT_IMAGES"):
            with self.subTest(limit=limit_name), patch.object(file_analyzer, limit_name, 0):
                _, details, ocr = self.extract()
                ocr.assert_not_called()
                self.assertEqual(details["embedded_images_ocr_attempted"], 0)
                self.assertEqual(details["embedded_images_ocr_inspected"], 0)
                self.assertEqual(details["status"], "partial")

    def test_duplicate_image_references_reuse_bounded_ocr_without_inflating_completed_images(self):
        make_odt(self.path, targets=("Pictures/inline.png", "Pictures/inline.png"))
        _, details, ocr = self.extract()
        ocr.assert_called_once()
        self.assertEqual(details["embedded_image_references"], 2)
        self.assertEqual(details["embedded_images_ocr_attempted"], 1)
        self.assertEqual(details["embedded_images_ocr_inspected"], 1)
        self.assertEqual(details["image_ocr_characters_extracted"], len(OCR_TEXT))

    def test_duplicate_references_do_not_exhaust_unique_image_or_total_byte_limits(self):
        first, second = "Pictures/first.png", "Pictures/second.png"
        payload = image_bytes()
        make_odt(self.path, targets=(first, first, second), members={first: payload, second: payload})
        with (
            patch.object(file_analyzer, "MAX_OPEN_DOCUMENT_IMAGES", 2),
            patch.object(file_analyzer, "MAX_OPEN_DOCUMENT_TOTAL_IMAGE_BYTES", len(payload) * 2),
        ):
            _, details, ocr = self.extract()
        self.assertEqual(ocr.call_count, 2)
        self.assertEqual(details["embedded_images_ocr_inspected"], 2)
        self.assertEqual(details["image_ocr_characters_extracted"], len(OCR_TEXT) * 2)

    def test_unique_image_count_limit_keeps_skipped_images_out_of_source(self):
        names = ("Pictures/first.png", "Pictures/second.png")
        make_odt(self.path, targets=names, members={name: image_bytes() for name in names})
        with patch.object(file_analyzer, "MAX_OPEN_DOCUMENT_IMAGES", 1):
            text, details, ocr = self.extract()
        ocr.assert_called_once()
        self.assertEqual(details["embedded_images_ocr_attempted"], 1)
        self.assertEqual(details["embedded_images_ocr_inspected"], 1)
        self.assertEqual(details["embedded_image_ocr"][1]["ocr_status"], "image_count_limit")
        self.assertNotIn("image-count limit", text)
        self.assertIn("image-count limit", details["limitation"])

    def test_corrupt_unsupported_and_ambiguous_members_are_not_ocr_inspected(self):
        for payload, expected in ((b"not an image", "invalid_image"), (image_bytes("GIF"), "unsupported_image_format")):
            with self.subTest(status=expected):
                make_odt(self.path, members={"Pictures/inline.png": payload})
                text, details, ocr = self.extract()
                ocr.assert_not_called()
                self.assertEqual(details["embedded_images_ocr_inspected"], 0)
                self.assertEqual(details["embedded_image_ocr"][0]["ocr_status"], expected)
                self.assertNotIn("OCR incomplete", text)
        make_odt(self.path)
        with zipfile.ZipFile(self.path, "a") as archive:
            with self.assertWarns(UserWarning):
                archive.writestr("Pictures/inline.png", image_bytes())
        _, details, ocr = self.extract()
        ocr.assert_not_called()
        self.assertEqual(details["embedded_image_ocr"][0]["ocr_status"], "ambiguous_member")
        self.assertEqual(details["embedded_images_ocr_inspected"], 0)

    def test_failed_duplicate_image_is_attempted_once_and_never_counted_inspected(self):
        make_odt(self.path, targets=("Pictures/inline.png", "Pictures/inline.png"))
        failure = "[OCR unavailable: the Tesseract executable is not installed.]"
        text, details, ocr = self.extract(failure)
        ocr.assert_called_once()
        self.assertEqual(details["embedded_images_ocr_attempted"], 1)
        self.assertEqual(details["embedded_images_ocr_inspected"], 0)
        self.assertEqual(details["image_ocr_characters_extracted"], 0)
        self.assertNotIn(failure, text)

    def test_character_truncation_is_recorded_even_after_successful_ocr(self):
        make_odt(self.path)
        with patch.object(file_analyzer, "MAX_EXTRACTED_TEXT_CHARS", 40):
            text, details, _ = self.extract()
        self.assertLessEqual(len(text), 40)
        self.assertTrue(details["character_truncated"])
        self.assertEqual(details["status"], "partial")
        self.assertEqual(details["text_extraction_status"], "partial")
        self.assertEqual(details["ocr_status"], "completed")
        self.assertFalse(details["configured_inspection_complete"])
        self.assertIn("character limit", details["limitation"])

    @unittest.skipUnless(os.getenv("SECURECHAT_DOCUMENT_FIXTURE_DIR"), "Original training documents are optional local fixtures")
    def test_original_odt_inline_png_reaches_ocr_and_retains_document_text(self):
        self.path = Path(os.environ["SECURECHAT_DOCUMENT_FIXTURE_DIR"], "Silver_Pine.odt")
        text, details, ocr = self.extract()
        ocr.assert_called_once()
        self.assertEqual(details["embedded_image_references"], 1)
        self.assertEqual(details["embedded_images_ocr_inspected"], 1)
        self.assertIn("scholarship", text.casefold())
        self.assertIn(OCR_TEXT, text)


class OcrSharedBudgetTests(unittest.TestCase):
    def test_tesseract_runtime_timeout_keeps_specific_diagnostic_with_budget_remaining(self):
        with use_analysis_budget("inline.odt"):
            with patch.object(
                ocr_processor.pytesseract, "image_to_string",
                side_effect=RuntimeError("Tesseract process timeout"),
            ):
                self.assertEqual(
                    ocr_processor.extract_image_text_from_image(Image.new("RGB", (16, 16))),
                    "[OCR incomplete: OCR exceeded its configured time limit.]",
                )

    def test_remaining_analysis_budget_bounds_the_tesseract_timeout(self):
        image = Image.new("RGB", (16, 16), "white")
        with use_analysis_budget("inline.odt") as budget:
            budget.deadline = budget.started_at + 2
            with patch.object(ocr_processor.pytesseract, "image_to_string", return_value="student details") as ocr:
                self.assertEqual(ocr_processor.extract_image_text_from_image(image), "student details")
        self.assertGreater(ocr.call_args.kwargs["timeout"], 0)
        self.assertLessEqual(ocr.call_args.kwargs["timeout"], 2)

    def test_expired_shared_budget_never_launches_tesseract(self):
        with use_analysis_budget("inline.odt") as budget:
            budget.deadline = budget.started_at - 1
            with patch.object(ocr_processor.pytesseract, "image_to_string") as ocr:
                with self.assertRaises(AnalysisBudgetExceeded):
                    ocr_processor.extract_image_text_from_image(Image.new("RGB", (16, 16)))
        ocr.assert_not_called()

    def test_budget_expiry_during_tesseract_is_not_swallowed_as_parser_failure(self):
        with use_analysis_budget("inline.odt") as budget:
            def expire(*args, **kwargs):
                budget.deadline = budget.started_at - 1
                raise RuntimeError("Tesseract process timeout")
            with patch.object(ocr_processor.pytesseract, "image_to_string", side_effect=expire):
                with self.assertRaises(AnalysisBudgetExceeded):
                    ocr_processor.extract_image_text_from_image(Image.new("RGB", (16, 16)))


if __name__ == "__main__":
    unittest.main()
