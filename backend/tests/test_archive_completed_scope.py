"""Configured PDF/archive completion survives persistence without safety claims."""

import copy
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import pymupdf
from PIL import Image

from ai_engine import pdf_processor
from ai_engine.assessment import is_completed_document_inspection
from backend import database
from backend.tests import test_archive_content_pipeline as harness
from backend.tests import test_report_listing as report_harness
from backend.tests.test_archive_extraction import write_stored_rar


def illustrated_pdf(text="Routine meeting minutes. Maintenance was completed on schedule."):
    image = io.BytesIO()
    Image.new("RGB", (80, 50), "white").save(image, "PNG")
    with pymupdf.open() as document:
        page = document.new_page()
        page.insert_textbox(pymupdf.Rect(60, 60, 550, 300), text, fontsize=12)
        page.insert_image(pymupdf.Rect(60, 350, 140, 400), stream=image.getvalue())
        return document.tobytes()


class ArchiveCompletedScopeTests(unittest.TestCase):
    # Reuse the existing temporary-database upload/job/report harness without
    # inheriting its acceptance tests or rerunning its entire fixture matrix.
    setUp = harness.ArchiveContentPipelineTests.setUp
    tearDown = harness.ArchiveContentPipelineTests.tearDown
    archive_bytes = harness.ArchiveContentPipelineTests.archive_bytes
    analyze_upload = harness.ArchiveContentPipelineTests.analyze_upload

    def analyze_illustrated(self, *, archive=True, text=None, model=None):
        pdf = illustrated_pdf() if text is None else illustrated_pdf(text)
        payload = (write_stored_rar(self.root / "illustrated.rar", [("docs/illustrated.pdf", pdf)]).read_bytes()
                   if archive else pdf)
        return self.analyze_upload("rar" if archive else "pdf", None, payload=payload,
                                   filename="illustrated.rar" if archive else "illustrated.pdf", model_override=model)[0]

    def assert_filtered_report(self, analysis, *, complete):
        for filter, expected in (("complete", 1 if complete else 0), ("partial", 0 if complete else 1)):
            response = self.client.get("/reports", params={"view": "summary", "filter": filter})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["count"], expected, response.text)
        page = self.client.get("/reports", params={"view": "summary"}).json()["reports"][0]
        self.assertEqual(page["threat_assessment"], analysis["threat_assessment"])
        self.assertEqual(page["analysis_status"], analysis["analysis_status"])
        if complete:
            self.assertEqual(page["processing_warnings"], analysis["processing_warnings"])
        else:
            # Compact report cards combine warning and limitation sources. Keep
            # each actual limitation visible rather than requiring identical
            # storage fields in the full snapshot and its compact projection.
            for warning in analysis["processing_warnings"] + analysis["analysis_limitations"]:
                self.assertIn(warning, page["processing_warnings"])
            self.assertIn(analysis["file_analysis"]["security_analysis"]["message"], page["processing_warnings"])
        self.assertEqual(is_completed_document_inspection(analysis), complete)

    def test_successful_empty_pdf_ocr_retains_scoped_low_risk_in_chat_and_report(self):
        with patch.object(pdf_processor, "extract_image_text_from_image", return_value="") as ocr:
            analysis = self.analyze_illustrated(archive=False)
        ocr.assert_called_once()
        assessment = analysis["threat_assessment"]
        self.assertEqual(analysis["analysis_status"], "completed_with_warnings")
        self.assertEqual(assessment["scope"], "inspected_document_content")
        self.assertEqual((assessment["outcome"], assessment["risk_level"]), ("No Threat Detected", "Low"))
        self.assertEqual(assessment["recommended_action"], "Review Inspected Scope")
        self.assertEqual(assessment["attachment_safety"], "not_assessed")
        self.assertEqual(analysis["cross_verification"]["normalized_evidence"], [])
        self.assertNotIn("OCR incomplete", analysis["file_analysis"]["extracted_text"])
        self.assert_filtered_report(analysis, complete=True)

    def test_archive_leaf_scope_notes_keep_one_of_one_inspected_and_completed_with_warnings(self):
        with patch.object(pdf_processor, "extract_image_text_from_image", return_value="") as ocr:
            analysis = self.analyze_illustrated()
        ocr.assert_called_once()
        file = analysis["file_analysis"]
        security = file["security_analysis"]
        self.assertEqual((security["members_inspected_count"], security["regular_file_members_count"]), (1, 1))
        self.assertEqual(security["members_incomplete_count"], 0)
        self.assertTrue(file["content_extraction_details"]["configured_inspection_complete"])
        self.assertEqual(analysis["analysis_status"], "completed_with_warnings")
        self.assertEqual(analysis["threat_assessment"]["scope"], "inspected_archive_content")
        self.assertEqual(analysis["threat_assessment"]["recommended_action"], "Review Inspected Scope")
        self.assertEqual(analysis["threat_assessment"]["attachment_safety"], "not_assessed")
        self.assertEqual(analysis["cross_verification"]["normalized_evidence"], [])
        self.assertTrue(any("docs/illustrated.pdf" in note for note in analysis["processing_warnings"]))
        self.assert_filtered_report(analysis, complete=True)

    def test_failed_ocr_remains_partial_despite_a_completed_clean_model_opinion(self):
        with patch.object(pdf_processor, "extract_image_text_from_image", return_value="[OCR incomplete: OCR exceeded its configured time limit.]"):
            analysis = self.analyze_illustrated()
        file = analysis["file_analysis"]
        self.assertEqual(file["security_analysis"]["members_inspected_count"], 0)
        self.assertEqual(file["security_analysis"]["members_extracted_count"], 1)
        self.assertEqual(file["security_analysis"]["members_incomplete_count"], 1)
        self.assertFalse(file["content_extraction_details"]["configured_inspection_complete"])
        self.assertEqual(analysis["analysis_status"], "partial")
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(analysis["threat_assessment"]["risk_level"], "Undetermined")
        self.assert_filtered_report(analysis, complete=False)

    def test_skipped_image_inspection_does_not_become_an_informational_scope_note(self):
        with patch.object(pdf_processor, "MAX_PDF_IMAGES_PER_PAGE", 0), \
             patch.object(pdf_processor, "extract_image_text_from_image") as ocr:
            analysis = self.analyze_illustrated()
        ocr.assert_not_called()
        self.assertEqual(analysis["analysis_status"], "partial")
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(analysis["file_analysis"]["security_analysis"]["members_inspected_count"], 0)
        self.assert_filtered_report(analysis, complete=False)

    def test_supported_pdf_threat_with_scope_notes_keeps_observed_archive_scope(self):
        request = "Send your current password and one-time code within 15 minutes to prevent account restriction."
        with patch.object(pdf_processor, "extract_image_text_from_image", return_value=""):
            analysis = self.analyze_illustrated(text=request)
        self.assertEqual(analysis["analysis_status"], "completed_with_warnings")
        assessment = analysis["threat_assessment"]
        self.assertEqual(assessment["scope"], "observed_archive_content")
        self.assertEqual((assessment["outcome"], assessment["risk_level"]), ("Threat Detected", "High"))
        self.assertFalse(assessment["compromise_confirmed"])
        self.assertEqual(assessment["attachment_safety"], "not_assessed")
        self.assertTrue(analysis["cross_verification"]["normalized_evidence"])
        self.assert_filtered_report(analysis, complete=True)

    def test_model_claim_cannot_create_findings_or_override_observed_benign_content(self):
        opinion = harness.model_result(True)
        opinion.update(threat_category="Credential Theft", risk_level="Critical", evidence=["Invented credential exfiltration"],
                       explanation="The model claims credential theft without a matching source request.")
        with patch.object(pdf_processor, "extract_image_text_from_image", return_value=""):
            analysis = self.analyze_illustrated(model=opinion)
        self.assertEqual(analysis["cross_verification"]["normalized_evidence"], [])
        self.assertEqual(analysis["cross_verification"]["finding_count"], 0)
        self.assertNotEqual(analysis["threat_assessment"]["outcome"], "Threat Detected")
        self.assertIsInstance(analysis["confidence_assessment"]["score"], int)
        self.assertGreaterEqual(analysis["confidence_assessment"]["score"], 0)
        self.assertLessEqual(analysis["confidence_assessment"]["score"], 100)


class ArchiveScopeSummaryPolicyTests(unittest.TestCase):
    setUp = report_harness.ReportListingTests.setUp
    tearDown = report_harness.ReportListingTests.tearDown
    add = report_harness.ReportListingTests.add
    page = report_harness.ReportListingTests.page
    scoped_document = report_harness.ReportListingTests.scoped_document

    def scoped_archive(self):
        saved = self.scoped_document()
        saved["threat_assessment"]["scope"] = "inspected_archive_content"
        saved["file_analysis"]["category"] = "archive"
        saved["file_analysis"]["security_analysis"] = {"archive_format": "RAR archive", "member_count_known": True,
            "regular_file_members_count": 1, "members_extracted_count": 1, "members_inspected_count": 1,
            "members_incomplete_count": 0, "members_encrypted_count": 0, "members_unsupported_count": 0,
            "members_skipped_count": 0, "members_failed_count": 0}
        saved["file_analysis"]["content_extraction_details"]["inspection_scope"] = "archive_members_and_configured_static_checks"
        return saved

    def test_v4_scope_projection_rebuild_preserves_archive_history_ids_and_expiry(self):
        saved = self.scoped_archive()
        self.add(17, status="completed_with_warnings", saved_extra=saved)
        self.page()
        connection = database.get_connection()
        original = dict(connection.execute("SELECT * FROM reports WHERE report_id=17").fetchone())
        connection.execute("UPDATE report_list_index_metadata SET value='4' WHERE key='policy_version'")
        connection.execute("UPDATE report_list_index SET outcome='Unable to Determine', incomplete=1, summary_json='{}'")
        connection.commit()
        connection.close()
        database.initialize_database()
        summary = self.page()["reports"][0]
        self.assertEqual(summary["threat_assessment"], saved["threat_assessment"])
        self.assertEqual(self.page(filter="complete")["count"], 1)
        self.assertEqual(self.page(filter="safe")["count"], 1)
        self.assertEqual(self.page(filter="partial")["count"], 0)
        connection = database.get_connection()
        self.assertEqual(dict(connection.execute("SELECT * FROM reports WHERE report_id=17").fetchone()), original)
        self.assertEqual(connection.execute("SELECT value FROM report_list_index_metadata WHERE key='policy_version'").fetchone()[0], report_harness.REPORT_SUMMARY_POLICY_VERSION)
        connection.close()

    def test_invalid_archive_measurements_cannot_claim_a_completed_inspection(self):
        mutations = [
            {"members_inspected_count": None, "regular_file_members_count": None},
            {"members_inspected_count": -1, "regular_file_members_count": -1},
            {"members_inspected_count": True, "regular_file_members_count": True},
            {"members_inspected_count": 1.0},
            {"members_extracted_count": None},
            {"members_extracted_count": True},
            {"members_extracted_count": 0},
            {"analysis_status": "partial"},
            {"status": "encrypted"},
            {"content_inspection": "metadata_only"},
            {"members_incomplete_count": None},
            {"members_failed_count": False},
        ]
        for change in mutations:
            saved = self.scoped_archive()
            saved["file_analysis"]["security_analysis"].update(change)
            with self.subTest(change=change):
                self.assertFalse(is_completed_document_inspection(saved))

    def test_confirmed_empty_archive_can_have_completed_scoped_inspection(self):
        saved = self.scoped_archive()
        saved["file_analysis"]["security_analysis"].update({
            "regular_file_members_count": 0, "members_extracted_count": 0,
            "members_inspected_count": 0,
        })
        self.assertTrue(is_completed_document_inspection(saved))

    def test_real_archive_limitations_remain_incomplete_in_summary_and_detail(self):
        for report_id, change in enumerate((
            {"members_inspected_count": 0, "members_incomplete_count": 1},
            {"members_skipped_count": 1}, {"members_failed_count": 1},
            {"member_count_known": False}, {"container_password_required": True},
        ), 1):
            saved = self.scoped_archive()
            saved["file_analysis"]["security_analysis"].update(change)
            self.add(report_id, status="completed_with_warnings", saved_extra=saved)
            summary = next(item for item in self.page()["reports"] if item["report_id"] == report_id)
            detail = self.client.get(f"/reports/{report_id}").json()
            with self.subTest(change=change):
                self.assertFalse(is_completed_document_inspection(saved))
                self.assertEqual(summary["threat_assessment"]["outcome"], "Unable to Determine")
                self.assertEqual(detail["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(self.page(filter="safe")["count"], 0)


if __name__ == "__main__":
    unittest.main()
