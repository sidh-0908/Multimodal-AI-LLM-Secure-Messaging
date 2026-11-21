"""Dataset inspection adapters preserve parser text, bounds and coverage."""

from pathlib import Path
import unittest
from unittest.mock import patch

from tools.dataset import inspect_expectations as inspection


class DatasetExpectationAdapterTests(unittest.TestCase):
    def test_legacy_doc_reads_structured_result_without_slicing_the_dictionary(self):
        parsed = {"text": "Meeting minutes", "status": "extracted",
                  "source_character_count": 15, "inspected_character_count": 15}
        with patch("ai_engine.legacy_doc.extract_legacy_doc_text", return_value=parsed) as parser:
            text, details = inspection.extract(Path("fixture.doc"), {
                "extension": ".doc", "detected_format": "OLE compound document"})

        parser.assert_called_once_with("fixture.doc", max_chars=inspection.TEXT_LIMIT)
        self.assertEqual(text, "Meeting minutes")
        self.assertTrue(details["complete"])
        self.assertEqual(details["details"]["source_character_count"], 15)
        self.assertNotIn("text", details["details"])

    def test_bounded_legacy_doc_keeps_partial_coverage_even_when_text_is_short(self):
        with patch("ai_engine.legacy_doc.extract_legacy_doc_text", return_value={
            "text": "Readable prefix", "status": "partial", "limitation": "Truncated source"}):
            text, details = inspection.extract(Path("fixture.doc"), {
                "extension": ".doc", "detected_format": "OLE compound document"})

        self.assertEqual(text, "Readable prefix")
        self.assertFalse(details["complete"])
        self.assertEqual(details["details"]["limitation"], "Truncated source")

    def test_content_archive_passes_detected_format_and_uses_actual_member_accounting(self):
        for extension, detected in [(".rar", "RAR archive"), (".7z", "7-Zip archive")]:
            with self.subTest(extension=extension), patch(
                "ai_engine.file_analyzer.analyze_content_archive", return_value={
                    "extracted_text": "Maintenance guide", "members_inspected_count": 1,
                    "archive_accounting": {"count_known": True, "discovered_members": 1,
                                           "fully_inspected": 1, "not_inspected_due_to_deadline_or_limit": 0}}) as parser:
                text, details = inspection.extract(Path("fixture" + extension), {
                    "extension": extension, "detected_format": detected})

                parser.assert_called_once_with("fixture" + extension, detected_type=detected)
                self.assertEqual(text, "Maintenance guide")
                self.assertTrue(details["complete"])
                self.assertEqual(details["archive_summary"]["members_inspected_count"], 1)

    def test_archive_unknown_partial_or_truncated_coverage_is_never_complete(self):
        complete = {"count_known": True, "discovered_members": 1, "fully_inspected": 1,
                    "not_inspected_due_to_deadline_or_limit": 0}
        fixtures = [
            {"extracted_text": "Text", "archive_accounting": {}},
            {"extracted_text": "Text", "analysis_status": "partial", "archive_accounting": complete},
            {"extracted_text": "Text", "archive_accounting": {**complete, "fully_inspected": 0}},
            {"extracted_text": "Text", "archive_accounting": {**complete, "count_known": False}},
            {"extracted_text": "x" * (inspection.TEXT_LIMIT + 1), "archive_accounting": complete},
        ]
        for fixture in fixtures:
            with self.subTest(status=fixture.get("analysis_status")), patch(
                "ai_engine.file_analyzer.analyze_zip_archive", return_value=fixture) as parser:
                text, details = inspection.extract(Path("fixture.zip"), {
                    "extension": ".zip", "detected_format": "ZIP container"})

                parser.assert_called_once_with("fixture.zip")
                self.assertFalse(details["complete"])
                self.assertLessEqual(len(text), inspection.TEXT_LIMIT)

    def test_rtf_and_ppt_preserve_partial_parser_status(self):
        for extension, parser_name in [(".rtf", "extract_rtf_text"), (".ppt", "extract_legacy_ppt_text")]:
            def partial(_path, details):
                details.update(status="partial", limitation="Unsupported component")
                return "Extracted portion"

            with self.subTest(extension=extension), patch(
                "ai_engine.file_analyzer." + parser_name, side_effect=partial):
                text, details = inspection.extract(Path("fixture" + extension), {
                    "extension": extension, "detected_format": "document"})

                self.assertEqual(text, "Extracted portion")
                self.assertFalse(details["complete"])

    def test_failed_parser_diagnostic_is_not_used_as_document_content(self):
        def failed(_path, details):
            details.update(status="failed", error="Unreadable structure")
            return "Text extraction failed: Unreadable structure"

        with patch("ai_engine.file_analyzer.extract_rtf_text", side_effect=failed):
            with self.assertRaisesRegex(ValueError, "Unreadable structure"):
                inspection.extract(Path("fixture.rtf"), {
                    "extension": ".rtf", "detected_format": "Rich Text Format document"})

    def test_encoded_image_size_does_not_override_complete_ocr_content(self):
        record = {"extension": ".png", "detected_format": "PNG image",
                  "size_bytes": inspection.TEXT_LIMIT + 1}
        outcome = inspection.expected(record, "Meeting minutes for the project", {
            "method": "local_Tesseract_OCR", "complete": True}, {})

        self.assertEqual(outcome["expected_category"], "no_observed_threat_in_inspected_content")

    def test_bounded_text_corpus_remains_unlabeled_when_inspection_is_partial(self):
        record = {"extension": ".txt", "detected_format": "Plain UTF-8/ASCII text",
                  "size_bytes": inspection.TEXT_LIMIT + 1}
        outcome = inspection.expected(record, "A readable prefix", {
            "method": "bounded_UTF8_text", "complete": False,
            "source_bytes": inspection.TEXT_LIMIT + 1}, {})

        self.assertEqual(outcome["expected_category"], "large_corpus_not_fully_labeled")
        self.assertIsNone(outcome["expected_threat_presence"])

    def test_document_text_truncated_at_character_limit_remains_unlabeled(self):
        record = {"extension": ".docx", "detected_format": "Office Open XML Word package",
                  "size_bytes": 1000}
        outcome = inspection.expected(record, "x" * inspection.TEXT_LIMIT, {
            "method": "bounded_package_XML", "complete": False}, {})

        self.assertEqual(outcome["expected_category"], "large_corpus_not_fully_labeled")


if __name__ == "__main__":
    unittest.main()
