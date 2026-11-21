import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.opc.constants import RELATIONSHIP_TYPE as RT

from ai_engine import ai_pipeline
from ai_engine.assessment import is_valid_threat_assessment
from ai_engine.cross_verifier import verify_evidence
from ai_engine.file_analyzer import analyze_file
from ai_engine.url_processor import analyze_url


def _model_result(category, risk, evidence=None, explanation=None):
    return {
        "analysis_status": "complete",
        "retryable": False,
        "threat_category": category,
        "risk_level": risk,
        "confidence": 94,
        "confidence_status": "not_calibrated",
        "evidence": evidence or [],
        "explanation": explanation or "Synthetic model response for regression testing.",
        "recommended_action": "Follow the analysis result.",
    }


def _add_hyperlink(paragraph, label, url):
    relation_id = paragraph.part.relate_to(url, RT.HYPERLINK, is_external=True)
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("r:id"), relation_id)
    run = OxmlElement("w:r")
    properties = OxmlElement("w:rPr")
    style = OxmlElement("w:rStyle")
    style.set(qn("w:val"), "Hyperlink")
    properties.append(style)
    run.append(properties)
    text = OxmlElement("w:t")
    text.text = label
    run.append(text)
    hyperlink.append(run)
    paragraph._p.append(hyperlink)


class DocxFalsePositiveRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-docx-regression-")
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def _write_docx(self, filename, paragraphs, hyperlink=None):
        path = self.root / filename
        document = Document()
        for value in paragraphs:
            document.add_paragraph(value)
        if hyperlink:
            _add_hyperlink(document.add_paragraph(), hyperlink[0], hyperlink[1])
        document.save(path)
        return path

    def _run_with_model(self, path, model_result):
        with patch.object(ai_pipeline, "analyze_with_llm", return_value=model_result):
            return ai_pipeline.run_security_analysis(file_path=str(path))

    def test_laboratory_maintenance_docx_rejects_contradictory_credential_claim(self):
        path = self._write_docx(
            "01_Lab_Maintenance_Report.docx",
            [
                "Laboratory maintenance report",
                "Workstations were inspected and operating-system updates were applied on schedule.",
                "Keyboards were replaced, network connections were checked, and one minor monitor issue was recorded.",
                "The technician verified user credentials after workstation maintenance.",
                "No passwords, one-time codes, or other credentials were requested or collected.",
                "An immediate follow-up was scheduled for the monitor issue.",
            ],
        )
        result = self._run_with_model(
            path,
            _model_result(
                "Credential Theft",
                "High",
                ["A credential-theft risk exists although no credential request was found."],
                "No credential requests or suspicious content were found.",
            ),
        )

        extracted = result["file_analysis"]["extracted_text"]
        self.assertIn("verified user credentials", extracted)
        self.assertFalse(result["cross_verification"]["credential_request_evidence"]["credential_request_detected"])
        self.assertEqual(result["llm_analysis"]["threat_category"], "Unknown")
        self.assertEqual(result["llm_analysis"]["risk_level"], "Undetermined")
        self.assertEqual(result["llm_analysis"]["model_risk_level"], "Unknown")
        self.assertEqual(result["analysis_status"], "partial")
        self.assertEqual(result["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(result["threat_assessment"]["risk_level"], "Undetermined")
        self.assertEqual(result["threat_assessment"]["recommended_action"], "Cannot Determine Safely")
        self.assertEqual(result["llm_analysis"]["evidence"], [])
        self.assertNotIn("no credential requests", result["llm_analysis"]["explanation"].lower())
        self.assertTrue(is_valid_threat_assessment(result["threat_assessment"]))

    def test_password_and_account_security_mentions_are_not_disclosure_requests(self):
        evidence = verify_evidence({
            "document_text": (
                "Password and account-security policies were reviewed. "
                "The technician verified user credentials after workstation updates. "
                "Staff were reminded never to share passwords by email. "
                "An unrelated monitor repair is due immediately."
            )
        })
        credential = evidence["credential_request_evidence"]

        self.assertFalse(credential["credential_request_detected"])
        self.assertFalse(credential["supporting_evidence"])
        self.assertFalse(credential["credential_request_urgency_indicators"])
        self.assertTrue(credential["urgency_indicators"])
        self.assertFalse(evidence["cross_evidence_detected"])

    def test_normal_https_docx_hyperlink_without_reputation_is_undetermined(self):
        url = "https://support.example.com/maintenance"
        path = self._write_docx(
            "routine_hyperlink.docx",
            ["Routine maintenance resources are available here:"],
            ("maintenance guide", url),
        )
        result = self._run_with_model(
            path,
            _model_result(
                "Suspicious Link",
                "High",
                [url],
                "The document contains a suspicious link.",
            ),
        )

        self.assertIn(url, result["file_analysis"]["extracted_text"])
        self.assertIn(url, result["evidence"]["detected_urls"])
        self.assertEqual(result["cross_verification"]["meaningful_suspicious_urls"], [])
        self.assertEqual(result["llm_analysis"]["threat_category"], "Unknown")
        self.assertEqual(result["llm_analysis"]["risk_level"], "Undetermined")
        self.assertEqual(result["llm_analysis"]["model_risk_level"], "Unknown")
        self.assertEqual(result["analysis_status"], "partial")
        self.assertEqual(result["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(result["threat_assessment"]["risk_level"], "Undetermined")
        self.assertEqual(result["threat_assessment"]["recommended_action"], "Cannot Determine Safely")

    def test_explicit_password_submission_through_suspicious_link_is_detected(self):
        text = (
            "Submit your current password through this link immediately to restore access: "
            "https://apple-login.invalid/verify"
        )
        url = "https://apple-login.invalid/verify"
        cross = verify_evidence({
            "document_text": text,
            "detected_urls": [url],
            "url_analysis": [analyze_url(url)],
        })
        result, findings = ai_pipeline._apply_deterministic_safety_rules(
            _model_result("No Threat Detected", "Low"),
            cross,
            {"analysis_status": "analyzed", "security_analysis": {"suspicious": False, "suspicious_indicators": []}},
        )
        credential = cross["credential_request_evidence"]

        self.assertTrue(credential["credential_request_detected"])
        self.assertTrue(credential["credential_request_urgency_indicators"])
        self.assertEqual(credential["supporting_evidence"][0]["source"], "document")
        self.assertIn("Submit your current password", credential["supporting_evidence"][0]["text"])
        self.assertEqual(result["threat_category"], "Credential Theft")
        self.assertEqual(result["risk_level"], "High")
        self.assertTrue(any("document:" in item for item in result["evidence"]))
        self.assertTrue(any("document:" in item for item in findings))

    def test_urgency_impersonation_and_credential_harvesting_remain_high_risk(self):
        text = (
            "Apple HR Support: provide your password and two-factor authentication code "
            "within 15 minutes or your account will be suspended."
        )
        url = "https://apple-hr-login.invalid/verify"
        cross = verify_evidence({
            "message_text": text + " " + url,
            "detected_urls": [url],
            "url_analysis": [analyze_url(url)],
        })
        result, _ = ai_pipeline._apply_deterministic_safety_rules(
            _model_result("No Threat Detected", "Low"),
            cross,
            None,
        )

        self.assertEqual(result["threat_category"], "Credential Theft")
        self.assertEqual(result["risk_level"], "High")
        self.assertTrue(cross["url_impersonation_evidence"])
        self.assertTrue(any("message:" in item for item in result["evidence"]))
        self.assertIn("Do not provide passwords", result["recommended_action"])

    def test_unsupported_contradictory_llm_credential_claim_is_not_reported(self):
        cross = verify_evidence({
            "document_text": "The technician verified user credentials after routine workstation maintenance."
        })
        result, findings = ai_pipeline._apply_deterministic_safety_rules(
            _model_result(
                "Credential Theft",
                "High",
                ["The file asks the reader to disclose credentials."],
                "No credential requests or suspicious content were found.",
            ),
            cross,
            {"analysis_status": "analyzed", "security_analysis": {"suspicious": False, "suspicious_indicators": []}},
        )

        self.assertEqual(result["threat_category"], "Unknown")
        self.assertEqual(result["risk_level"], "Unknown")
        self.assertEqual(result["analysis_status"], "incomplete")
        self.assertEqual(result["recommended_action"], "Cannot Determine Safely")
        self.assertEqual(result["evidence"], [])
        self.assertIn("not been cleared as safe", result["explanation"].lower())
        self.assertTrue(any("no matching credential-disclosure evidence" in item for item in findings))

    def test_docx_extraction_failure_cannot_be_reported_safe(self):
        path = self.root / "broken.docx"
        path.write_bytes(b"not a valid DOCX package")
        model = _model_result("No Threat Detected", "Low", [], "No threat indicators were returned.")
        result = self._run_with_model(path, model)

        self.assertEqual(result["file_analysis"]["analysis_status"], "partial")
        self.assertRegex(
            result["file_analysis"]["extracted_text"],
            r"DOCX extraction (?:failed|skipped)",
        )
        self.assertEqual(result["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(result["threat_assessment"]["risk_level"], "Undetermined")
        self.assertEqual(result["threat_assessment"]["recommended_action"], "Cannot Determine Safely")
        self.assertTrue(result["analysis_limitations"])

    def test_threat_risk_action_evidence_and_confidence_are_consistent(self):
        text = (
            "Submit your password immediately to avoid account suspension. "
            "https://apple-login.invalid/verify"
        )
        url = "https://apple-login.invalid/verify"
        cross = verify_evidence({
            "document_text": text,
            "detected_urls": [url],
            "url_analysis": [analyze_url(url)],
        })
        result, _ = ai_pipeline._apply_deterministic_safety_rules(
            _model_result("No Threat Detected", "Low"),
            cross,
            None,
        )
        assessment = ai_pipeline.create_threat_assessment(
            result["threat_category"], result["risk_level"], "completed"
        )

        self.assertEqual(result["threat_category"], "Credential Theft")
        self.assertEqual(result["risk_level"], "High")
        self.assertEqual(assessment["outcome"], "Threat Detected")
        self.assertEqual(assessment["risk_level"], "High")
        self.assertEqual(assessment["recommended_action"], "Do Not Open")
        self.assertTrue(result["evidence"])
        self.assertIsNone(result["confidence"])
        self.assertEqual(result["confidence_status"], "not_calibrated")
        self.assertTrue(is_valid_threat_assessment(assessment))


if __name__ == "__main__":
    unittest.main()
