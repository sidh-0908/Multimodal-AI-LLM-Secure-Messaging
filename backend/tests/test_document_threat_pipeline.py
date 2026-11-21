"""Document lures must survive real upload, verification and report persistence.

Set SECURECHAT_DOCUMENT_FIXTURE_DIR to run the three original user documents.
Original document bytes never enter the repository; every database/upload in
these tests is temporary. Only local inference is replaced unless noted.
"""

import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from xml.sax.saxutils import escape
import zipfile

from docx import Document
from fastapi.testclient import TestClient

from ai_engine import ai_pipeline, llm_processor
from backend import database, main


DELIVERY = (
    "Fictional training notice. Your parcel could not be delivered. "
    "Pay the handling fee within 24 hours to arrange delivery. "
    "Review the delivery status at https://example.com/delivery."
)
SCHOLARSHIP = (
    "Fictional scholarship notice. Your student award application will be removed today. "
    "Submit your student identification number and date of birth within 12 hours "
    "at https://example.com/student-award to keep your application active."
)
ACCOUNT = (
    "Fictional account notice. We detected an unusual sign-in. "
    "Your account access will be restricted unless you review your account details "
    "within 30 minutes at https://example.com/account-review."
)
HARMLESS = (
    "The library closes early today. Please return books within 24 hours. "
    "The urgent maintenance schedule is at https://example.com/library. "
    "No payment, student identification or account verification is requested."
)


def docx_bytes(text):
    document = Document()
    for paragraph in text.split("\n"):
        document.add_paragraph(paragraph)
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


def odt_bytes(text):
    output = io.BytesIO()
    paragraphs = "".join(f"<text:p>{escape(paragraph)}</text:p>" for paragraph in text.split("\n"))
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("mimetype", "application/vnd.oasis.opendocument.text")
        archive.writestr("content.xml", (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
            'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:version="1.2">'
            f'<office:body><office:text>{paragraphs}</office:text></office:body></office:document-content>'
        ))
    return output.getvalue()


def hypothesis_result(*, clean=False):
    """An LLM opinion is deliberately unsupported by any model evidence record."""
    return {
        "analysis_status": "complete", "retryable": False,
        "threat_category": "No Threat Detected" if clean else "Phishing",
        "risk_level": "Low" if clean else "Medium", "confidence": None,
        "confidence_status": "not_calibrated", "evidence": [],
        "explanation": (
            "The supplied wording appears routine." if clean
            else "Phishing is a hypothesis requiring verification against source text."
        ),
        "recommended_action": "May Open" if clean else "Review the source request independently.",
    }


class DocumentThreatPipelineTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-document-threat-")
        self.previous_database = database.DATABASE_NAME
        self.previous_files = main.FILES_DIR
        self.previous_worker_ready = main._analysis_worker_ready
        self.previous_overrides = dict(main.app.dependency_overrides)
        database.DATABASE_NAME = os.path.join(self.directory.name, "documents.db")
        database.initialize_database()
        main.FILES_DIR = os.path.join(self.directory.name, "attachments")
        Path(main.FILES_DIR).mkdir()
        main._analysis_worker_ready = False
        self.current_user = 1
        main.app.dependency_overrides[main.get_current_user] = lambda: {"user_id": self.current_user}
        connection = database.get_connection()
        try:
            connection.executemany(
                "INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,'unused')",
                [(1, "Document sender", "document-threat-sender"),
                 (2, "Document recipient", "document-threat-recipient"),
                 (3, "Unrelated recipient", "document-threat-other")],
            )
            connection.execute("INSERT INTO chats(chat_id,user1_id,user2_id) VALUES(1,1,2)")
            connection.commit()
        finally:
            connection.close()
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        main.app.dependency_overrides.clear()
        main.app.dependency_overrides.update(self.previous_overrides)
        main._analysis_worker_ready = self.previous_worker_ready
        main.FILES_DIR = self.previous_files
        database.DATABASE_NAME = self.previous_database
        self.directory.cleanup()

    def analyze_upload(self, filename, payload, *, model=None, real_adapter=False):
        self.current_user = 1
        uploaded = self.client.post(
            "/messages/send-attachment",
            data={"chat_id": 1, "sender_id": 1, "recipient_id": 2},
            files={"file": (filename, payload, "application/octet-stream")},
        )
        self.assertEqual(uploaded.status_code, 200, uploaded.text)
        message_id = uploaded.json()["message_id"]
        connection = database.get_connection()
        try:
            row = connection.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id=? AND recipient_id=2", (message_id,),
            ).fetchone()
            self.assertIsNotNone(row)
            job_id = row["job_id"]
        finally:
            connection.close()
        options = {"wraps": llm_processor.analyze_with_llm} if real_adapter else {
            "return_value": copy.deepcopy(model if model is not None else hypothesis_result())
        }
        with patch.object(ai_pipeline, "analyze_with_llm", **options) as inference:
            main._execute_persistent_analysis_job(job_id)
        inference.assert_called_once()
        self.current_user = 2
        connection = database.get_connection()
        try:
            stored = connection.execute(
                "SELECT analysis_id,analysis_result FROM ai_analysis WHERE message_id=? AND recipient_id=2",
                (message_id,),
            ).fetchone()
            self.assertIsNotNone(stored)
            analysis = json.loads(stored["analysis_result"])
            report = connection.execute(
                "SELECT report_id FROM reports WHERE analysis_id=? AND recipient_id=2", (stored["analysis_id"],),
            ).fetchone()
            self.assertIsNotNone(report)
        finally:
            connection.close()
        detail = self.client.get(f"/reports/{report['report_id']}")
        self.assertEqual(detail.status_code, 200, detail.text)
        return analysis, detail.json(), inference.call_args.args[0]

    def assert_persisted_evidence(self, analysis, report, *, kind):
        self.assertTrue(analysis["file_analysis"]["extracted_text"].strip())
        self.assertTrue(analysis["evidence"]["document_text"].strip())
        canonical = analysis["cross_verification"]["normalized_evidence"]
        self.assertEqual(len({item["id"] for item in canonical}), len(canonical))
        self.assertEqual(analysis["cross_verification"]["finding_count"], len(canonical))
        document = [item for item in canonical if item.get("kind") == kind]
        self.assertTrue(document, (kind, canonical))
        for finding in document:
            self.assertTrue(finding["matched_evidence"].strip())
            self.assertTrue(finding["provenance"])
            self.assertTrue(finding.get("source_location"))
            self.assertTrue(finding.get("source_modality"))
            self.assertEqual(finding.get("rule_id"), "document." + kind)
            self.assertEqual(finding.get("severity"), "Medium")
            self.assertFalse(finding.get("compromise_confirmed", False))
            self.assertTrue(any(entry.get("file_sha256") for entry in finding["provenance"]))
        assessment = analysis["threat_assessment"]
        self.assertEqual(assessment["outcome"], "Threat Detected")
        self.assertEqual(analysis["llm_analysis"]["threat_category"], "Phishing")
        self.assertEqual(assessment["risk_level"], "Medium")
        self.assertFalse(assessment.get("compromise_confirmed", False))
        criteria = analysis["confidence_assessment"]["criteria"]
        self.assertEqual(criteria["direct_finding_count"], len(canonical))
        self.assertGreaterEqual(criteria["threat_supporting_finding_count"], len(document))
        self.assertEqual(criteria["highest_supported_severity"], "Medium")
        self.assertEqual(criteria["highest_observed_severity"], "Medium")
        self.assertIsInstance(analysis["confidence_assessment"]["score"], int)
        self.assertGreaterEqual(analysis["confidence_assessment"]["score"], 0)
        self.assertLessEqual(analysis["confidence_assessment"]["score"], 100)
        self.assertIsNone(analysis["llm_analysis"]["confidence"])
        self.assertEqual(report["analysis_result"]["cross_verification"]["normalized_evidence"], canonical)
        self.assertEqual(report["analysis_result"]["threat_assessment"], assessment)
        self.assertEqual(report["threat_assessment"], assessment)
        self.assertEqual(report["threat_category"], "Phishing")
        self.assertEqual(report["risk_level"], "Medium")
        self.assertEqual(report["analysis_result"]["report_metadata"]["finding_count"], len(canonical))
        messages = self.client.get("/messages/1").json()["messages"]
        saved = next(item for item in messages if item["message_id"] == analysis["report_metadata"]["message_id"])
        self.assertEqual(saved["ai_analysis"]["threat_assessment"], assessment)
        self.assertEqual(saved["ai_analysis"]["cross_verification"]["normalized_evidence"], canonical)
        connection = database.get_connection()
        try:
            raw = connection.execute(
                "SELECT analysis_result,threat_category,risk_level FROM reports WHERE report_id=?", (report["report_id"],),
            ).fetchone()
            raw_analysis = connection.execute(
                "SELECT analysis_result FROM ai_analysis WHERE analysis_id=?", (report["analysis_id"],),
            ).fetchone()
            self.assertEqual(json.loads(raw["analysis_result"]), json.loads(raw_analysis["analysis_result"]))
            self.assertEqual(json.loads(raw["analysis_result"])["threat_assessment"], assessment)
            self.assertEqual(raw["threat_category"], "Phishing")
            self.assertEqual(raw["risk_level"], "Medium")
        finally:
            connection.close()
        return document

    def test_delivery_payment_lure_survives_saved_report_and_chat(self):
        analysis, report, supplied = self.analyze_upload("delivery.docx", docx_bytes(DELIVERY))
        self.assertIn("handling fee", supplied["document_text"])
        self.assert_persisted_evidence(analysis, report, kind="delivery_payment_lure")

    def test_student_sensitive_information_request_survives_saved_odt_report(self):
        analysis, report, _ = self.analyze_upload("student-award.odt", odt_bytes(SCHOLARSHIP))
        self.assert_persisted_evidence(analysis, report, kind="sensitive_information_lure")

    def test_account_review_lure_survives_saved_report_without_password_disclosure(self):
        analysis, report, _ = self.analyze_upload("account.docx", docx_bytes(ACCOUNT))
        self.assert_persisted_evidence(analysis, report, kind="urgent_account_restriction")

    def test_harmless_urgency_and_reserved_url_do_not_support_phishing(self):
        for text in (HARMLESS, "Documentation reference: https://example.com/account-review"):
            with self.subTest(text=text):
                analysis, report, _ = self.analyze_upload("routine.docx", docx_bytes(text))
                self.assertNotEqual(analysis["threat_assessment"]["outcome"], "Threat Detected")
                self.assertEqual(analysis["confidence_assessment"]["criteria"]["threat_supporting_finding_count"], 0)
                self.assertEqual(report["threat_assessment"], analysis["threat_assessment"])
                self.assertIsInstance(analysis["confidence_assessment"]["score"], int)
                self.assertGreaterEqual(analysis["confidence_assessment"]["score"], 0)
                self.assertLessEqual(analysis["confidence_assessment"]["score"], 100)

    def test_document_rules_override_a_clean_model_opinion_with_scoped_source_evidence(self):
        analysis, report, _ = self.analyze_upload(
            "model-disagrees.docx", docx_bytes(DELIVERY), model=hypothesis_result(clean=True),
        )
        self.assert_persisted_evidence(analysis, report, kind="delivery_payment_lure")
        interpretation = analysis["llm_analysis"]["model_interpretation"]
        self.assertEqual(interpretation["threat_category"], "No Threat Detected")
        self.assertEqual(interpretation["claims_status"], "unverified_model_interpretation")
        self.assertEqual(analysis["threat_assessment"]["scope"], "observed_document_content")
        self.assertFalse(analysis["threat_assessment"]["compromise_confirmed"])
        explanation = analysis["llm_analysis"]["explanation"]
        self.assertIn("fictional or training", explanation)
        self.assertIn("test references", explanation)

    def test_lure_after_model_excerpt_limit_is_still_deterministically_verified_and_saved(self):
        # Many early account keywords fill the bounded model excerpt before the
        # final request. The deterministic verifier must use retained source text.
        filler = ("Routine account inventory entry; no action is requested. " * 18 + "\n") * 20
        analysis, report, supplied = self.analyze_upload(
            "late-lure.docx", docx_bytes(filler + DELIVERY), model=hypothesis_result(clean=True),
        )
        self.assertGreater(len(analysis["file_analysis"]["extracted_text"]), 12000)
        self.assertLessEqual(len(supplied["document_text"]), 12000)
        self.assertNotIn("handling fee", supplied["document_text"])
        self.assert_persisted_evidence(analysis, report, kind="delivery_payment_lure")

    def test_empty_and_malformed_local_model_output_preserve_deterministic_assessment(self):
        for raw in ("", "This response is not JSON"):
            with (
                self.subTest(raw=raw),
                patch.object(llm_processor, "check_local_model_availability", return_value="available"),
                patch.object(llm_processor, "inspect_local_model_capabilities", return_value={
                    "available": True, "context_length": llm_processor.MODEL_NUM_CONTEXT_TOKENS,
                }),
                patch.object(llm_processor, "_run_chat", return_value={"message": {"content": raw}, "done_reason": "stop"}),
            ):
                analysis, report, _ = self.analyze_upload("bad-model.docx", docx_bytes(DELIVERY), real_adapter=True)
                self.assert_persisted_evidence(analysis, report, kind="delivery_payment_lure")
                self.assertEqual(analysis["llm_analysis"]["analysis_status"], "incomplete")
                self.assertNotEqual(analysis["model_verification_status"], "verified")
                self.assertEqual(analysis["analysis_status"], "partial")
                self.assertTrue(analysis["llm_analysis"]["technical_error"])

    def test_repeat_refresh_preserves_report_identity_expiry_and_evidence_records(self):
        analysis, report, _ = self.analyze_upload("repeat.docx", docx_bytes(DELIVERY))
        self.assert_persisted_evidence(analysis, report, kind="delivery_payment_lure")
        initial_ids = {item["id"] for item in analysis["cross_verification"]["normalized_evidence"]}
        for _ in range(2):
            with patch.object(ai_pipeline, "analyze_with_llm", return_value=hypothesis_result()):
                response = self.client.post(f"/messages/{analysis['report_metadata']['message_id']}/analysis/refresh")
            self.assertEqual(response.status_code, 200, response.text)
            refreshed = response.json()["ai_analysis"]
            detail = self.client.get(f"/reports/{report['report_id']}").json()
            self.assert_persisted_evidence(refreshed, detail, kind="delivery_payment_lure")
            self.assertEqual(refreshed["analysis_id"], report["analysis_id"])
            self.assertEqual(refreshed["report_id"], report["report_id"])
            self.assertEqual(detail["expires_at"], report["expires_at"])
            self.assertEqual({item["id"] for item in refreshed["cross_verification"]["normalized_evidence"]}, initial_ids)
        self.current_user = 3
        self.assertEqual(self.client.get(f"/reports/{report['report_id']}").status_code, 404)

    def check_original(self, filename, kind):
        source = Path(os.environ["SECURECHAT_DOCUMENT_FIXTURE_DIR"], filename)
        self.assertTrue(source.is_file(), source)
        analysis, report, _ = self.analyze_upload(filename, source.read_bytes())
        self.assert_persisted_evidence(analysis, report, kind=kind)
        for url in analysis["evidence"].get("url_analysis", []):
            if "example.com" in str(url.get("url", "")):
                self.assertFalse(url.get("meaningful_risk", False))

    @unittest.skipUnless(os.getenv("SECURECHAT_DOCUMENT_FIXTURE_DIR"), "Original documents are optional local fixtures")
    def test_original_maple_docx_saved_assessment(self):
        self.check_original("Maple_482.docx", "delivery_payment_lure")

    @unittest.skipUnless(os.getenv("SECURECHAT_DOCUMENT_FIXTURE_DIR"), "Original documents are optional local fixtures")
    def test_original_silver_pine_odt_saved_assessment(self):
        self.check_original("Silver_Pine.odt", "sensitive_information_lure")

    @unittest.skipUnless(os.getenv("SECURECHAT_DOCUMENT_FIXTURE_DIR"), "Original documents are optional local fixtures")
    def test_original_willow_doc_saved_assessment(self):
        self.check_original("Willow_35.doc", "urgent_account_restriction")


if __name__ == "__main__":
    unittest.main()
