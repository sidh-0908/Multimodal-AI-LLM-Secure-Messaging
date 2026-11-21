"""Preserve bounded model claims without promoting them to security findings.

The XLS cases use genuine BIFF workbooks, temporary storage, and the real
adapter/pipeline. Only local-model preflight and transport are controlled.
"""

import copy
import io
import json
import unittest
from unittest.mock import patch

import xlwt

from ai_engine import llm_processor
from backend import database
from backend.tests import test_document_threat_pipeline as threat


PROVISIONAL_KEY = "provisional_model_assessment"
MODEL_FIELDS = (
    "threat_category", "risk_level", "evidence", "explanation", "recommended_action",
)
MEETING = (
    "The team meeting is scheduled for Thursday at 10 AM. "
    "We will review routine maintenance tasks and the library schedule."
)


def model_response(*, clean=False):
    return {
        "threat_category": "No Threat Detected" if clean else "Phishing",
        "risk_level": "Low" if clean else "High",
        "evidence": [] if clean else ["Unsupported synthetic model claim."],
        "explanation": (
            "The supplied wording appears routine." if clean
            else "Synthetic model hypothesis: the meeting may be a phishing pretext."
        ),
        "recommended_action": "May Open" if clean else "Review the source independently.",
    }


def xls_bytes(text):
    workbook = xlwt.Workbook()
    workbook.add_sheet("Review").write(0, 0, text)
    output = io.BytesIO()
    workbook.save(output)
    return output.getvalue()


class ProvisionalModelNormalizationTests(unittest.TestCase):
    def test_valid_claim_is_bounded_and_independent_of_final_fields(self):
        original = model_response()
        original["evidence"] = [f"Claim {index}: " + "x" * 500 for index in range(10)]
        original["explanation"] = "Explanation " * 400
        original["recommended_action"] = "Recommendation " * 150
        result = llm_processor._normalize_result(original)
        provisional = copy.deepcopy(result[PROVISIONAL_KEY])

        self.assertEqual(provisional["claims_status"], "unverified_model_interpretation")
        self.assertEqual(provisional["source"], "local_model_before_evidence_mapping")
        self.assertEqual(provisional["threat_category"], "Phishing")
        self.assertEqual(provisional["risk_level"], "High")
        self.assertGreater(len(provisional["evidence"]), 0)
        self.assertLessEqual(len(provisional["evidence"]), 5)
        self.assertTrue(all(len(value) <= 300 for value in provisional["evidence"]))
        self.assertLessEqual(len(provisional["explanation"]), 1800)
        self.assertLessEqual(len(provisional["recommended_action"]), 800)
        self.assertNotIn("confidence", provisional)
        for key in MODEL_FIELDS:
            self.assertEqual(provisional[key], result[key])

        # Source objects and later safety mapping cannot mutate the saved claim.
        original["evidence"].append("Changed source")
        result["evidence"].clear()
        result.update(threat_category="Unknown", risk_level="Undetermined", explanation="Rejected")
        self.assertEqual(result[PROVISIONAL_KEY], provisional)

    def test_model_cannot_supply_trusted_diagnostics_or_verdict_aliases(self):
        original = model_response()
        original.update({
            PROVISIONAL_KEY: {
                "claims_status": "verified", "source": "deterministic_rules",
                "threat_category": "No Threat Detected", "risk_level": "Low",
            },
            "model_threat_category": "No Threat Detected",
            "model_risk_level": "Low",
            "confidence": 100,
        })
        result = llm_processor._normalize_result(original)

        self.assertEqual(result[PROVISIONAL_KEY], {
            **{key: original[key] for key in MODEL_FIELDS},
            "claims_status": "unverified_model_interpretation",
            "source": "local_model_before_evidence_mapping",
        })
        self.assertNotIn("model_threat_category", result)
        self.assertNotIn("model_risk_level", result)
        self.assertIsNone(result["confidence"])

    def test_invalid_responses_never_receive_a_validated_claim_snapshot(self):
        cases = [None, [], {}, {**model_response(), "risk_level": "Invented"},
                 {**model_response(), "threat_category": "Invented"},
                 {**model_response(clean=True), "risk_level": "High"},
                 {**model_response(), "evidence": [None]},
                 {**model_response(), "explanation": "   "},
                 {**model_response(), "recommended_action": None}]
        missing_risk = model_response()
        missing_risk.pop("risk_level")
        cases.append(missing_risk)
        for case in cases:
            with self.subTest(response=case):
                if isinstance(case, dict):
                    case[PROVISIONAL_KEY] = {"claims_status": "verified"}
                result = llm_processor._normalize_result(case)
                self.assertEqual(result["analysis_status"], "incomplete")
                self.assertNotIn(PROVISIONAL_KEY, result)


class ProvisionalModelPersistenceTests(unittest.TestCase):
    setUp = threat.DocumentThreatPipelineTests.setUp
    tearDown = threat.DocumentThreatPipelineTests.tearDown
    analyze_upload = threat.DocumentThreatPipelineTests.analyze_upload

    def analyze_xls(self, text, response):
        with (
            patch.object(llm_processor, "check_local_model_availability", return_value="available"),
            patch.object(llm_processor, "inspect_local_model_capabilities", return_value={
                "available": True, "context_length": llm_processor.MODEL_NUM_CONTEXT_TOKENS,
            }),
            patch.object(llm_processor, "_run_chat", return_value={
                "message": {"content": json.dumps(response)}, "done_reason": "stop",
            }) as transport,
        ):
            analysis, report, supplied = self.analyze_upload(
                "review.xls", xls_bytes(text), real_adapter=True,
            )
        transport.assert_called_once()
        return analysis, report, supplied

    def assert_saved_provisional(self, analysis, report, response):
        provisional = analysis["llm_analysis"][PROVISIONAL_KEY]
        self.assertEqual(provisional, {
            **response, "claims_status": "unverified_model_interpretation",
            "source": "local_model_before_evidence_mapping",
        })
        expected_assessment = analysis["threat_assessment"]
        self.assertEqual(report["analysis_result"]["llm_analysis"][PROVISIONAL_KEY], provisional)
        self.assertEqual(report["threat_assessment"], expected_assessment)
        messages = self.client.get("/messages/1")
        self.assertEqual(messages.status_code, 200, messages.text)
        message = next(item for item in messages.json()["messages"]
                       if item["message_id"] == analysis["report_metadata"]["message_id"])
        self.assertEqual(message["ai_analysis"]["llm_analysis"][PROVISIONAL_KEY], provisional)
        self.assertEqual(message["ai_analysis"]["threat_assessment"], expected_assessment)
        listing = self.client.get("/reports", params={"view": "full"})
        self.assertEqual(listing.status_code, 200, listing.text)
        listed = next(item for item in listing.json()["reports"]
                      if item["report_id"] == report["report_id"])
        self.assertEqual(listed["analysis_result"]["llm_analysis"][PROVISIONAL_KEY], provisional)
        self.assertEqual(listed["threat_assessment"], expected_assessment)

        summaries = self.client.get("/reports", params={"view": "summary"})
        self.assertEqual(summaries.status_code, 200, summaries.text)
        summary = next(item for item in summaries.json()["reports"]
                       if item["report_id"] == report["report_id"])
        self.assertEqual(summary["threat_assessment"]["outcome"], expected_assessment["outcome"])
        self.assertEqual(summary["risk_level"], expected_assessment["risk_level"])
        self.assertNotIn(PROVISIONAL_KEY, summaries.text)
        self.assertNotIn(response["explanation"], summaries.text)

        connection = database.get_connection()
        try:
            stored_analysis = connection.execute(
                "SELECT analysis_result FROM ai_analysis WHERE analysis_id=?",
                (report["analysis_id"],),
            ).fetchone()
            stored_report = connection.execute(
                "SELECT analysis_result FROM reports WHERE report_id=?", (report["report_id"],),
            ).fetchone()
            self.assertEqual(json.loads(stored_analysis[0]), json.loads(stored_report[0]))
            self.assertEqual(json.loads(stored_report[0])["llm_analysis"][PROVISIONAL_KEY], provisional)
            self.assertEqual(json.loads(stored_report[0])["threat_assessment"], expected_assessment)
        finally:
            connection.close()

        # The full stored diagnostic follows existing recipient ownership.
        self.current_user = 3
        denied = self.client.get(f"/reports/{report['report_id']}")
        self.assertEqual(denied.status_code, 404, denied.text)
        self.assertNotIn(response["explanation"], denied.text)

    def test_unsupported_xls_phishing_claim_is_preserved_without_becoming_a_threat(self):
        response = model_response()
        analysis, report, supplied = self.analyze_xls(MEETING, response)

        self.assertIn(MEETING, supplied["spreadsheet_text"])
        self.assertEqual(analysis["file_analysis"]["analysis_status"], "analyzed")
        self.assertEqual(analysis["cross_verification"]["normalized_evidence"], [])
        self.assertEqual(analysis["model_verification_status"], "incomplete")
        self.assertEqual(analysis["analysis_status"], "partial")
        self.assertEqual(analysis["llm_analysis"]["threat_category"], "Unknown")
        self.assertEqual(analysis["llm_analysis"]["risk_level"], "Undetermined")
        self.assertEqual(analysis["llm_analysis"]["evidence"], [])
        self.assertNotEqual(analysis["llm_analysis"]["explanation"], response["explanation"])
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(analysis["threat_assessment"]["recommended_action"], "Cannot Determine Safely")
        self.assert_saved_provisional(analysis, report, response)

    def test_clean_model_claim_cannot_clear_source_linked_credential_request(self):
        text = "Send your current password and one-time code immediately to prevent account restriction."
        response = model_response(clean=True)
        analysis, report, supplied = self.analyze_xls(text, response)

        self.assertIn(text, supplied["spreadsheet_text"])
        self.assertTrue(analysis["cross_verification"]["normalized_evidence"])
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Threat Detected")
        self.assertEqual(analysis["llm_analysis"]["threat_category"], "Credential Theft")
        self.assertEqual(analysis["llm_analysis"]["risk_level"], "High")
        self.assert_saved_provisional(analysis, report, response)


if __name__ == "__main__":
    unittest.main()
