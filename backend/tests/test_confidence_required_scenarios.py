"""Mandatory confidence across real message/upload -> job -> SQLite -> API paths.

Parsers and persistence are real. Only model inference and the OCR recognition
boundary are controlled, making unavailable-model and OCR cases reproducible.
These synthetic cases verify invariants; they are not a calibration corpus.
"""
import copy
import json
import math
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import uuid4

from ai_engine import ai_pipeline, ocr_processor
from backend import database, main
from backend.tests import test_document_analysis_end_to_end as legacy
from backend.tests import test_document_threat_pipeline as documents
from backend.tests.archive_acceptance_fixtures import (
    pdf_bytes, png_bytes, write_password_rar4, zip_bytes,
)
from backend.tests.test_archive_extraction import write_stored_rar


ROUTINE = "The team reviewed the project schedule and meeting minutes. The next meeting is Tuesday."
REQUEST = ("Your account will be restricted today. Send your current password and one-time code "
           "within 15 minutes to verify your account at https://example.com/account-review.")


class RequiredConfidenceScenarioTests(unittest.TestCase):
    setUp = documents.DocumentThreatPipelineTests.setUp
    tearDown = documents.DocumentThreatPipelineTests.tearDown

    def assert_confidence(self, result):
        assessment = result["confidence_assessment"]
        score = assessment["score"]
        self.assertIs(type(score), int)
        self.assertTrue(math.isfinite(score))
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 100)
        self.assertEqual(assessment["display"], f"{score}%")
        self.assertEqual(assessment["status"], "scored")
        self.assertEqual(assessment["calibration_status"], "provisional_methodology_based")
        self.assertEqual(result["confidence_score"], score)
        for field in ("confidence_method", "confidence_explanation", "confidence_calibration_status"):
            self.assertTrue(result[field], field)
        self.assertIsInstance(result["confidence_components"], dict)
        self.assertIs(type(assessment["evidence_count"]), int)
        self.assertTrue(assessment["evidence_quality"])
        self.assertTrue(assessment["analysis_completion_status"])
        self.assertTrue(assessment["explanation"])
        self.assertIn("classification", assessment["interpretation"].lower())
        return score

    def analyze(self, *, text="", filename=None, payload=None, model=None, outcome=None, maximum=None):
        self.current_user = 1
        if filename:
            response = self.client.post(
                "/messages/send-attachment",
                data={"chat_id": 1, "sender_id": 1, "recipient_id": 2, "message_text": text},
                files={"file": (filename, payload, "application/octet-stream")},
            )
        else:
            response = self.client.post("/messages/send", json={
                "chat_id": 1, "sender_id": 1, "recipient_id": 2,
                "message_text": text, "client_message_id": str(uuid4()),
            })
        self.assertEqual(response.status_code, 200, response.text)
        message_id = response.json()["message_id"]
        connection = database.get_connection()
        try:
            job = connection.execute("SELECT job_id FROM analysis_jobs WHERE message_id=?", (message_id,)).fetchone()
        finally:
            connection.close()
        self.assertIsNotNone(job)
        pipeline_results = []

        def run_pipeline(*args, **kwargs):
            result = ai_pipeline.run_security_analysis(*args, **kwargs)
            pipeline_results.append(copy.deepcopy(result))
            return result

        with patch.object(ai_pipeline, "analyze_with_llm", return_value=copy.deepcopy(
            model if model is not None else documents.hypothesis_result(clean=True)
        )), patch.object(main, "run_security_analysis", side_effect=run_pipeline):
            main._execute_persistent_analysis_job(job["job_id"])
        self.assertEqual(len(pipeline_results), 1)
        pipeline = pipeline_results[0]
        self.assert_confidence(pipeline)
        self.current_user = 2
        connection = database.get_connection()
        try:
            stored = connection.execute("SELECT * FROM ai_analysis WHERE message_id=?", (message_id,)).fetchone()
            self.assertIsNotNone(stored)
            report = connection.execute("SELECT * FROM reports WHERE analysis_id=?", (stored["analysis_id"],)).fetchone()
            self.assertIsNotNone(report)
            for row in (stored, report):
                saved = json.loads(row["analysis_result"])
                score = self.assert_confidence(saved)
                self.assertEqual(row["confidence_score"], score)
                self.assertEqual(row["confidence_method"], saved["confidence_method"])
                self.assertEqual(json.loads(row["confidence_components"]), saved["confidence_components"])
        finally:
            connection.close()
        detail_response = self.client.get(f"/reports/{report['report_id']}")
        self.assertEqual(detail_response.status_code, 200, detail_response.text)
        detail = detail_response.json()
        score = self.assert_confidence(detail)
        self.assert_confidence(detail["analysis_result"])
        snapshot = self.client.get("/messages/1").json()
        incoming = next(message for message in snapshot["messages"] if message["message_id"] == message_id)
        self.assertEqual(self.assert_confidence(incoming["ai_analysis"]), score)
        summary_response = self.client.get("/reports?view=summary&limit=40")
        self.assertEqual(summary_response.status_code, 200, summary_response.text)
        summary = next(row for row in summary_response.json()["reports"] if row["report_id"] == report["report_id"])
        self.assertEqual(self.assert_confidence(summary), score)
        self.assertEqual(detail["threat_assessment"], pipeline["threat_assessment"])
        if outcome:
            self.assertEqual(detail["threat_assessment"]["outcome"], outcome)
        if maximum is not None:
            self.assertLessEqual(score, maximum)
        return pipeline, detail

    def test_clearly_malicious_phishing_message(self):
        self.analyze(text=REQUEST, outcome="Threat Detected")

    def test_suspicious_url(self):
        self.analyze(text="Review http://paypal-account-review.com/verify/password immediately.")

    def test_harmless_message(self):
        self.analyze(text=ROUTINE, outcome="No Threat Detected", maximum=80)

    def test_clean_pdf(self):
        self.analyze(filename="minutes.pdf", payload=pdf_bytes(ROUTINE), maximum=80)

    def test_suspicious_pdf(self):
        self.analyze(filename="account.pdf", payload=pdf_bytes(REQUEST), outcome="Threat Detected")

    def test_doc(self):
        path = Path(self.directory.name, "minutes.doc")
        legacy.make_legacy_doc(str(path), ROUTINE)
        self.analyze(filename=path.name, payload=path.read_bytes(), maximum=80)

    def test_docx(self):
        self.analyze(filename="minutes.docx", payload=documents.docx_bytes(ROUTINE), maximum=80)

    def test_odt(self):
        self.analyze(filename="minutes.odt", payload=documents.odt_bytes(ROUTINE), maximum=80)

    def test_txt(self):
        self.analyze(filename="minutes.txt", payload=ROUTINE.encode(), maximum=80)

    def test_image_with_ocr(self):
        with patch.object(ocr_processor, "extract_image_text_from_image", return_value=ROUTINE) as ocr:
            pipeline, _ = self.analyze(filename="minutes.png", payload=png_bytes(), maximum=80)
        ocr.assert_called_once()
        self.assertIn("project schedule", pipeline["file_analysis"]["extracted_text"])

    def test_zip_archive(self):
        self.analyze(filename="minutes.zip", payload=zip_bytes([("minutes.txt", ROUTINE.encode())]), maximum=80)

    def test_rar_archive(self):
        path = write_stored_rar(Path(self.directory.name, "minutes.rar"), [("minutes.txt", ROUTINE.encode())])
        self.analyze(filename=path.name, payload=path.read_bytes(), maximum=80)

    def test_encrypted_file(self):
        path = write_password_rar4(Path(self.directory.name, "private.rar"))
        self.analyze(filename=path.name, payload=path.read_bytes(), outcome="Unable to Determine", maximum=40)

    def test_unsupported_file_format(self):
        # Null-heavy opaque data cannot be interpreted as printable UTF-16,
        # unlike the former six-byte fixture, which was valid inspectable text.
        self.analyze(filename="opaque.unknownext", payload=b"\0" * 128 + b"\x01\x02" * 8,
                     outcome="Unable to Determine", maximum=40)

    def test_partially_inspected_file(self):
        self.analyze(filename="mixed.zip", payload=zip_bytes([
            ("minutes.txt", ROUTINE.encode()), ("opaque.unknownext", b"\0\xff\x01\0")
        ]), outcome="Unable to Determine", maximum=60)

    def test_insufficient_evidence(self):
        self.analyze(filename="blank.txt", payload=b" \n\t ", outcome="Unable to Determine", maximum=40)

    def test_ai_model_unavailable(self):
        unavailable = {
            "analysis_status": "incomplete", "threat_category": "Unknown", "risk_level": "Unknown",
            "confidence": None, "evidence": [], "explanation": "Local model unavailable.",
            "technical_error": "Local model could not be reached.", "model_verification_status": "unavailable",
            "recommended_action": "Cannot Determine Safely",
        }
        self.analyze(text=ROUTINE, model=unavailable, outcome="Unable to Determine", maximum=60)


if __name__ == "__main__":
    unittest.main()
