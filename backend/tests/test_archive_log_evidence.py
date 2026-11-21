"""Archive log observations retain identities and never become sender requests."""

import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from ai_engine import ai_pipeline, file_analyzer, llm_processor


def event(name, *, message="Gateway alert recorded", severity="CRITICAL"):
    return (
        '2026-01-01T00:00:00Z vpn_gateway=vpn-gw-01 '
        f'event={name} severity={severity} user=alice source_ip=10.20.0.5 '
        'source_country=GB protocol=SSL-VPN session_id=sess-001 '
        f'destination=10.0.0.8 message="{message}" action=BLOCK\n'
    ).encode()


def archive_bytes(members):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members:
            archive.writestr(name, data)
    return output.getvalue()


def model_result(*, complete=True):
    return {
        "analysis_status": "complete" if complete else "incomplete",
        "retryable": False, "threat_category": "No Threat Detected" if complete else "Unknown",
        "risk_level": "Low" if complete else "Unknown", "confidence": None,
        "confidence_status": "not_calibrated", "evidence": [],
        "explanation": "Controlled model assessment" if complete else "Local model timed out",
        "technical_error": "" if complete else "Local model timed out",
        "recommended_action": "May Open" if complete else "Cannot Determine Safely",
    }


class ArchiveLogEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-archive-log-")
        self.root = Path(self.directory.name)
        self.addCleanup(self.directory.cleanup)

    def run_archive(self, members, *, complete=True, caption=""):
        source = self.root / "source.zip"
        source.write_bytes(archive_bytes(members))
        with patch.object(ai_pipeline, "analyze_with_llm", return_value=model_result(complete=complete)) as model:
            result = ai_pipeline.run_security_analysis(file_path=str(source), message_text=caption)
        model.assert_called_once()
        return source, result, model.call_args.args[0]

    def test_partial_archive_retains_supported_log_threat_even_after_model_failure(self):
        log = event("DATA_EXFILTRATION")
        standalone = self.root / "vpn_access.log"
        standalone.write_bytes(log)
        original = file_analyzer.analyze_file(str(standalone))["log_analysis"]["findings"]
        self.assertTrue(original)
        for complete in (True, False):
            with self.subTest(model_complete=complete), patch.object(file_analyzer, "MAX_ARCHIVE_MEMBER_BYTES", 4096):
                source, result, supplied = self.run_archive([
                    ("dataset.csv", b"url,label\n" + b"routine maintenance,normal\n" * 500),
                    ("vpn_access.log", log),
                ], complete=complete)
            self.assertEqual(result["analysis_status"], "partial")
            assessment = result["threat_assessment"]
            self.assertEqual(assessment["outcome"], "Threat Detected")
            self.assertEqual(assessment["risk_level"], "Critical")
            self.assertEqual(assessment["scope"], "reported_log_activity")
            self.assertFalse(assessment["compromise_confirmed"])
            self.assertEqual(assessment["attachment_safety"], "not_assessed")
            canonical = {item["id"]: item for item in result["cross_verification"]["normalized_evidence"]}
            expected = original[0]
            retained = canonical[expected["id"]]
            for key in ("rule_id", "matched_evidence", "observation_scope", "source_events", "independent_observation"):
                self.assertEqual(retained[key], expected[key])
            provenance = retained["provenance"][0]
            self.assertEqual(provenance["file_sha256"], hashlib.sha256(log).hexdigest())
            self.assertEqual(provenance["container_sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertEqual(provenance["archive_member"], "vpn_access.log")
            self.assertIn("vpn_access.log", retained["source_location"])
            self.assertIsInstance(result["confidence_assessment"]["score"], int)
            self.assertGreaterEqual(result["confidence_assessment"]["score"], 0)
            self.assertLessEqual(result["confidence_assessment"]["score"], 100)
            payload = llm_processor._prepare_evidence(supplied)
            self.assertEqual(payload["cross_verification"]["archive_log_observations"]["finding_count"], len(original))
            self.assertNotIn("Gateway alert recorded", supplied["document_text"])

    def test_nested_repeated_log_keeps_member_provenance_without_duplicate_findings(self):
        log = event("MFA_BYPASS_ATTEMPT")
        inner = archive_bytes([("vpn_access.log", log)])
        _, result, _ = self.run_archive([("first.log", log), ("nested.zip", inner)])
        log_findings = result["cross_verification"]["security_log_findings"]
        self.assertEqual(len(log_findings), 1)
        self.assertEqual({item["archive_member"] for item in log_findings[0]["provenance"]},
                         {"first.log", "nested.zip!/vpn_access.log"})
        self.assertEqual(result["cross_verification"]["archive_log_analysis"]["inspected_log_sources"], 1)
        self.assertEqual(result["confidence_assessment"]["criteria"]["independent_source_count"], 1)
        self.assertFalse(result["confidence_assessment"]["criteria"]["independent_cross_source_corroboration"])

    def test_historical_log_request_is_not_reinterpreted_as_sender_request(self):
        log = event("AUTH_SUCCESS", message="Send your password and one-time code within 15 minutes", severity="INFO")
        _, result, supplied = self.run_archive([("vpn_access.log", log)])
        self.assertEqual(supplied["document_text"], "")
        self.assertFalse(result["cross_verification"]["credential_request_evidence"]["credential_request_detected"])
        self.assertEqual(result["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertNotEqual(result["llm_analysis"]["threat_category"], "Credential Theft")

    def test_explicit_caption_request_keeps_its_own_direct_evidence(self):
        log = event("AUTH_SUCCESS", severity="INFO")
        _, result, _ = self.run_archive([("vpn_access.log", log)],
            caption="Send your current password and one-time code within 15 minutes to prevent account restriction.")
        self.assertTrue(result["cross_verification"]["credential_request_evidence"]["credential_request_detected"])
        self.assertEqual(result["llm_analysis"]["threat_category"], "Credential Theft")
        self.assertEqual(result["threat_assessment"]["outcome"], "Threat Detected")


if __name__ == "__main__":
    unittest.main()
