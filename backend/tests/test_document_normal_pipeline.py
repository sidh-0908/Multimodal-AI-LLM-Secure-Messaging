"""Routine documents retain scoped Low outcomes through upload and persistence.

Every database and upload is temporary. Set SECURECHAT_NORMAL_DOCUMENT_FIXTURE_DIR
to include the original meeting ODT; its contents are never copied into the repo.
"""

import copy
import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from xml.sax.saxutils import escape
import zipfile

from ai_engine import assessment, file_analyzer, llm_processor
from backend import database
from backend.tests import test_document_analysis_end_to_end as legacy
from backend.tests import test_document_embedded_ocr as inline_ocr
from backend.tests import test_document_threat_pipeline as threat


MEETING = (
    "Student project meeting minutes.\n"
    "The group discussed project progress, assigned presentation slides, "
    "and agreed to meet in the library next Tuesday.\n"
    "Maya will prepare the introduction. Arun will review the bibliography.\n"
    "The next meeting will review the draft report and the project timeline."
)
BENIGN_IMAGE_TEXT = "Project group: literature review and presentation planning."


def meeting_odt_bytes(text=MEETING, *, image=False):
    output = io.BytesIO()
    paragraphs = "".join(f"<text:p>{escape(value)}</text:p>" for value in text.split("\n"))
    if image:
        paragraphs += '<text:p><draw:frame><draw:image xlink:href="Pictures/meeting.png"/></draw:frame></text:p>'
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("mimetype", inline_ocr.ODT_MIME, compress_type=zipfile.ZIP_STORED)
        archive.writestr("content.xml", (
            '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
            'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
            'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" '
            'xmlns:xlink="http://www.w3.org/1999/xlink">'
            f'<office:body><office:text>{paragraphs}</office:text></office:body></office:document-content>'
        ))
        if image:
            archive.writestr("Pictures/meeting.png", inline_ocr.image_bytes())
    return output.getvalue()


class NormalDocumentPipelineTests(unittest.TestCase):
    # Reuse the upload/database harness without inheriting its threat test cases.
    setUp = threat.DocumentThreatPipelineTests.setUp
    tearDown = threat.DocumentThreatPipelineTests.tearDown
    analyze_upload = threat.DocumentThreatPipelineTests.analyze_upload
    assert_persisted_evidence = threat.DocumentThreatPipelineTests.assert_persisted_evidence

    def document_bytes(self, extension, text=MEETING):
        if extension == ".docx":
            return threat.docx_bytes(text)
        if extension == ".odt":
            return meeting_odt_bytes(text)
        path = Path(self.directory.name, "source.doc")
        legacy.make_legacy_doc(path, text)
        return path.read_bytes()

    def assert_saved_views(self, analysis, report):
        expected = analysis["threat_assessment"]
        self.assertEqual(report["analysis_result"]["threat_assessment"], expected)
        self.assertEqual(report["threat_assessment"], expected)
        self.assertEqual(report["risk_level"], expected["risk_level"])
        messages = self.client.get("/messages/1").json()["messages"]
        message = next(item for item in messages
                       if item["message_id"] == analysis["report_metadata"]["message_id"])
        self.assertEqual(message["ai_analysis"]["threat_assessment"], expected)
        for view in ("full", "summary"):
            response = self.client.get("/reports", params={"view": view})
            self.assertEqual(response.status_code, 200, response.text)
            listed = next(item for item in response.json()["reports"]
                          if item["report_id"] == report["report_id"])
            self.assertEqual(listed["threat_assessment"], expected)
            self.assertEqual(listed["risk_level"], expected["risk_level"])
        connection = database.get_connection()
        try:
            stored_analysis = connection.execute(
                "SELECT analysis_result FROM ai_analysis WHERE analysis_id=?", (report["analysis_id"],),
            ).fetchone()
            stored_report = connection.execute(
                "SELECT analysis_result FROM reports WHERE report_id=?", (report["report_id"],),
            ).fetchone()
            self.assertEqual(json.loads(stored_analysis[0]), json.loads(stored_report[0]))
            self.assertEqual(json.loads(stored_report[0])["threat_assessment"], expected)
            job = connection.execute(
                "SELECT status,progress_percent FROM analysis_jobs WHERE message_id=? AND recipient_id=2",
                (analysis["report_metadata"]["message_id"],),
            ).fetchone()
            self.assertNotIn(job["status"], {"queued", "running"})
            if analysis["analysis_status"] in {"completed", "completed_with_warnings"}:
                self.assertEqual(job["status"], "completed")
                self.assertEqual(job["progress_percent"], 100)
        finally:
            connection.close()

    def assert_scoped_low(self, analysis, report):
        self.assertIn(analysis["analysis_status"], {"completed", "completed_with_warnings"})
        self.assertEqual(analysis["model_verification_status"], "verified")
        self.assertEqual(analysis["deterministic_analysis_status"], "completed")
        self.assertEqual(analysis["file_analysis"]["analysis_status"], "analyzed")
        self.assertEqual(analysis["file_analysis"]["content_extraction_status"], "extracted")
        self.assertEqual(analysis["threat_assessment"]["outcome"], "No Threat Detected")
        self.assertEqual(analysis["threat_assessment"]["risk_level"], "Low")
        self.assertEqual(analysis["threat_assessment"]["scope"], "inspected_document_content")
        self.assertEqual(analysis["threat_assessment"]["attachment_safety"], "not_assessed")
        self.assertEqual(analysis["threat_assessment"]["recommended_action"], "Review Inspected Scope")
        self.assertEqual(analysis["llm_analysis"]["recommended_action"], "Review Inspected Scope")
        self.assertEqual(analysis["cross_verification"]["normalized_evidence"], [])
        self.assertEqual(analysis["confidence_assessment"]["criteria"]["threat_supporting_finding_count"], 0)
        self.assertIsInstance(analysis["confidence_assessment"]["score"], int)
        self.assertGreaterEqual(analysis["confidence_assessment"]["score"], 0)
        self.assertLessEqual(analysis["confidence_assessment"]["score"], 100)
        self.assertEqual(analysis["analysis_limitations"], [])
        self.assertTrue(assessment.is_valid_threat_assessment(analysis["threat_assessment"]))
        self.assertTrue(assessment.is_completed_document_inspection(analysis))
        self.assert_saved_views(analysis, report)

    def test_meeting_content_is_scoped_low_across_odt_docx_and_doc(self):
        for extension in (".odt", ".docx", ".doc"):
            with self.subTest(extension=extension):
                analysis, report, supplied = self.analyze_upload(
                    "meeting" + extension, self.document_bytes(extension), model=threat.hypothesis_result(clean=True),
                )
                self.assertIn("project progress", supplied["document_text"])
                self.assert_scoped_low(analysis, report)

    def test_successful_image_ocr_is_complete_with_visible_scope_notes(self):
        with patch.object(file_analyzer, "extract_image_text_from_image", return_value=BENIGN_IMAGE_TEXT) as ocr:
            analysis, report, supplied = self.analyze_upload(
                "meeting-with-image.odt", meeting_odt_bytes(image=True), model=threat.hypothesis_result(clean=True),
            )
        ocr.assert_called_once()
        self.assertIn(BENIGN_IMAGE_TEXT, supplied["document_text"])
        details = analysis["file_analysis"]["content_extraction_details"]
        self.assertTrue(details["configured_inspection_complete"])
        self.assertEqual(details["ocr_status"], "completed")
        self.assertFalse(details["character_truncated"])
        self.assertEqual(details["limitations"], [])
        self.assertEqual(analysis["analysis_status"], "completed_with_warnings")
        self.assertTrue(any("QR codes" in value for value in analysis["processing_warnings"]))
        self.assertNotIn("safety limit", json.dumps(analysis["file_analysis"]["security_analysis"]).lower())
        self.assert_scoped_low(analysis, report)

    def test_unavailable_and_timed_out_ocr_remain_partial_without_false_truncation(self):
        for failure in (
            "[OCR unavailable: the Tesseract executable is not installed.]",
            "[OCR incomplete: OCR exceeded its configured time limit.]",
        ):
            with self.subTest(failure=failure), patch.object(
                file_analyzer, "extract_image_text_from_image", return_value=failure,
            ):
                analysis, report, supplied = self.analyze_upload(
                    "failed-image.odt", meeting_odt_bytes(image=True), model=threat.hypothesis_result(clean=True),
                )
            details = analysis["file_analysis"]["content_extraction_details"]
            self.assertEqual(details["text_extraction_status"], "extracted")
            self.assertEqual(details["ocr_status"], "partial")
            self.assertFalse(details["configured_inspection_complete"])
            self.assertFalse(details["character_truncated"])
            self.assertNotIn(failure, supplied["document_text"])
            self.assertIn(failure, details["limitation"])
            self.assertNotIn("safety limit", analysis["file_analysis"]["security_analysis"].get("message", "").lower())
            self.assertEqual(analysis["analysis_status"], "partial")
            self.assertEqual(analysis["deterministic_analysis_status"], "partial")
            self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
            self.assert_saved_views(analysis, report)

    def test_real_character_truncation_prevents_low_even_with_clean_model(self):
        for extension in (".odt", ".docx", ".doc"):
            with self.subTest(extension=extension), patch.object(file_analyzer, "MAX_EXTRACTED_TEXT_CHARS", 256):
                analysis, report, _ = self.analyze_upload(
                    "long-meeting" + extension, self.document_bytes(extension, MEETING * 8),
                    model=threat.hypothesis_result(clean=True),
                )
            self.assertEqual(analysis["file_analysis"]["content_extraction_status"], "partial")
            self.assertLessEqual(len(analysis["file_analysis"]["extracted_text"]), 256)
            self.assertEqual(analysis["analysis_status"], "partial")
            self.assertEqual(analysis["deterministic_analysis_status"], "partial")
            self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
            self.assertNotEqual(analysis["threat_assessment"]["risk_level"], "Low")
            self.assertTrue(analysis["analysis_limitations"])
            self.assert_saved_views(analysis, report)

    def test_model_unavailable_does_not_clear_a_fully_extracted_meeting(self):
        with patch.object(llm_processor, "check_local_model_availability", return_value="unavailable"):
            analysis, report, _ = self.analyze_upload("meeting.odt", meeting_odt_bytes(), real_adapter=True)
        self.assertEqual(analysis["file_analysis"]["content_extraction_status"], "extracted")
        self.assertEqual(analysis["model_verification_status"], "unavailable")
        self.assertEqual(analysis["deterministic_analysis_status"], "completed")
        self.assertEqual(analysis["analysis_status"], "partial")
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
        self.assert_saved_views(analysis, report)

    def test_malformed_model_output_cannot_be_replaced_by_a_normal_annotation(self):
        with (
            patch.object(llm_processor, "check_local_model_availability", return_value="available"),
            patch.object(llm_processor, "inspect_local_model_capabilities", return_value={
                "available": True, "context_length": llm_processor.MODEL_NUM_CONTEXT_TOKENS,
            }),
            patch.object(llm_processor, "_run_chat", return_value={"message": {"content": "not JSON"}, "done_reason": "stop"}),
        ):
            analysis, report, _ = self.analyze_upload(
                "annotated-meeting.odt", meeting_odt_bytes("Expected classification: NORMAL\n" + MEETING),
                real_adapter=True,
            )
        self.assertEqual(analysis["file_analysis"]["content_extraction_status"], "extracted")
        self.assertNotEqual(analysis["model_verification_status"], "verified")
        self.assertEqual(analysis["deterministic_analysis_status"], "completed")
        self.assertEqual(analysis["analysis_status"], "partial")
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
        self.assert_saved_views(analysis, report)

    def test_normal_annotation_cannot_override_source_linked_threat_evidence(self):
        for extension in (".odt", ".docx", ".doc"):
            with self.subTest(extension=extension):
                analysis, report, _ = self.analyze_upload(
                    "mislabelled" + extension,
                    self.document_bytes(extension, "Expected classification: NORMAL\n" + threat.DELIVERY),
                    model=threat.hypothesis_result(clean=True),
                )
                self.assert_persisted_evidence(analysis, report, kind="delivery_payment_lure")

    @unittest.skipUnless(os.getenv("SECURECHAT_NORMAL_DOCUMENT_FIXTURE_DIR"), "Original normal meeting document is an optional local fixture")
    def test_original_meeting_odt_has_scoped_low_with_successful_ocr(self):
        path = Path(os.environ["SECURECHAT_NORMAL_DOCUMENT_FIXTURE_DIR"], "07_Student_Project_Meeting.odt")
        self.assertTrue(path.is_file())
        with patch.object(file_analyzer, "extract_image_text_from_image", return_value=BENIGN_IMAGE_TEXT):
            analysis, report, _ = self.analyze_upload(path.name, path.read_bytes(), model=threat.hypothesis_result(clean=True))
        self.assert_scoped_low(analysis, report)


class ScopedDocumentAssessmentTests(unittest.TestCase):
    def test_scope_notes_never_hide_real_inspection_or_verification_failures(self):
        note = "The configured OCR does not decode QR codes."
        value = {
            "analysis_status": "completed_with_warnings",
            "threat_assessment": assessment.create_threat_assessment(
                "No Threat Detected", "Low", "completed_with_warnings",
                file_analysis={"category": "document", "analysis_status": "analyzed"},
            ),
            "file_analysis": {
                "category": "document", "analysis_status": "analyzed",
                "content_extraction_status": "extracted",
                "content_extraction_details": {
                    "status": "extracted", "character_truncated": False,
                    "configured_inspection_complete": True, "coverage_notes": [note],
                },
            },
            "llm_analysis": {"analysis_status": "complete"},
            "model_verification_status": "verified",
            "processing_warnings": [note],
            "analysis_limitations": [],
            "processing_errors": [],
            "consistency_check": {"is_consistent": True, "warnings": []},
        }
        self.assertTrue(assessment.is_completed_document_inspection(value))
        failures = (
            (("analysis_status",), "partial"),
            (("model_verification_status",), "unavailable"),
            (("model_verification_status",), None),
            (("llm_analysis", "analysis_status"), "incomplete"),
            (("file_analysis", "analysis_status"), "partial"),
            (("file_analysis", "content_extraction_status"), "partial"),
            (("file_analysis", "content_extraction_details", "character_truncated"), True),
            (("file_analysis", "content_extraction_details", "configured_inspection_complete"), False),
            (("file_analysis", "content_extraction_details", "limitation"), "Image OCR was not available."),
            (("processing_warnings",), [note, "OCR failed for one image."]),
            (("processing_errors",), ["Image decode failed."]),
            (("analysis_limitations",), ["One image was skipped."]),
            (("consistency_check", "is_consistent"), False),
            (("consistency_check", "warnings"), ["Model fields disagree."]),
        )
        for path, failure in failures:
            with self.subTest(path=path, failure=failure):
                broken = copy.deepcopy(value)
                target = broken
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = failure
                self.assertFalse(assessment.is_completed_document_inspection(broken))

    def test_validator_accepts_scoped_complete_low_and_rejects_partial_scope(self):
        value = assessment.create_threat_assessment(
            "No Threat Detected", "Low", "completed_with_warnings",
            file_analysis={"category": "document", "analysis_status": "analyzed"},
        )
        self.assertEqual(value["recommended_action"], "Review Inspected Scope")
        self.assertTrue(assessment.is_valid_threat_assessment(value))
        for status in ("partial", "unsupported", "failed", "incomplete"):
            with self.subTest(status=status):
                self.assertFalse(assessment.is_valid_threat_assessment({**value, "analysis_status": status}))
                result = assessment.create_threat_assessment(
                    "No Threat Detected", "Low", status,
                    file_analysis={"category": "document", "analysis_status": "analyzed"},
                )
                self.assertEqual(result["outcome"], "Unable to Determine")


if __name__ == "__main__":
    unittest.main()
