import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from ai_engine import analysis_policy, assessment, llm_processor


class AnalysisPolicyTests(unittest.TestCase):
    def test_priority_sets_match_the_requested_extension_groups(self):
        self.assertEqual(analysis_policy.PRIORITY_EXTENSIONS, frozenset({
            ".exe", ".msi", ".scr", ".js", ".vbs", ".wsf", ".ps1", ".bat", ".cmd",
            ".zip", ".rar", ".7z", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
            ".dll", ".sys", ".bin", ".html", ".htm", ".svg", ".jpg", ".jpeg", ".png", ".webp",
            ".eml", ".msg", ".py", ".sh", ".jar",
        }))
        self.assertEqual(analysis_policy.NON_PRIORITY_EXTENSIONS, frozenset({
            ".tar", ".gz", ".tgz", ".bz2", ".xz", ".txt", ".log", ".csv", ".tsv", ".json",
            ".xml", ".yaml", ".yml", ".ini", ".conf", ".bmp", ".tif", ".tiff", ".gif", ".heic",
            ".so", ".dylib", ".elf", ".ts", ".php", ".pl", ".rb", ".bash", ".mhtml", ".mht",
            ".sql", ".db", ".sqlite", ".iso", ".img", ".vhd", ".vhdx", ".qcow2", ".deb", ".rpm",
            ".apk", ".whl", ".war", ".class", ".rtf", ".odt", ".ods", ".odp", ".pem", ".crt",
            ".cer", ".p12", ".pfx", ".key", ".mp3", ".mp4", ".wav", ".avi", ".ttf", ".otf",
        }))

    def test_configured_extensions_are_classified_and_unknown_stays_unknown(self):
        self.assertEqual(analysis_policy.classify_file_priority("invoice.PDF"), "priority")
        self.assertEqual(analysis_policy.classify_file_priority("bundle.tar"), "non_priority")
        self.assertEqual(analysis_policy.classify_file_priority("package.apk"), "non_priority")
        self.assertEqual(analysis_policy.classify_file_priority("payload.odd"), "unknown")

    def test_nested_work_shares_the_parent_deadline_without_upgrading_it(self):
        with analysis_policy.use_analysis_budget("notes.txt") as parent:
            initial_deadline = parent.deadline
            with analysis_policy.use_analysis_budget("nested.exe") as nested:
                self.assertIs(nested, parent)
                nested.consider_detected_type("Windows PE/DOS executable", root_item=False)
                self.assertEqual(nested.deadline, initial_deadline)
                self.assertEqual(nested.priority_classification, "non_priority")

    def test_priority_signature_can_upgrade_only_the_root_budget(self):
        with analysis_policy.use_analysis_budget("misnamed.data") as budget:
            self.assertEqual(budget.priority_classification, "unknown")
            budget.consider_detected_type("PDF document", root_item=True)
            self.assertEqual(budget.priority_classification, "priority")
            self.assertEqual(budget.budget_seconds, analysis_policy.PRIORITY_BUDGET_SECONDS)

    def test_expired_shared_deadline_raises_at_the_next_checkpoint(self):
        with analysis_policy.use_analysis_budget("notes.txt") as budget:
            budget.deadline = time.monotonic() - 0.01
            with self.assertRaises(analysis_policy.AnalysisBudgetExceeded):
                analysis_policy.check_analysis_budget()

    def test_ollama_request_timeout_is_clamped_to_remaining_budget(self):
        clients = []

        class Client:
            def __init__(self, host, timeout):
                self.timeout = timeout
                clients.append(self)

            def chat(self, **_kwargs):
                return {"message": {"content": "{}"}}

        fake_ollama = SimpleNamespace(Client=Client)
        with (
            patch.object(llm_processor, "ollama", fake_ollama),
            patch.object(llm_processor, "MODEL_CLIENT", Client("local", 120)),
            analysis_policy.use_analysis_budget("notes.txt") as budget,
        ):
            budget.deadline = time.monotonic() + 0.5
            llm_processor._run_chat([], 64)

        self.assertGreaterEqual(clients[-1].timeout, 0.1)
        self.assertLessEqual(clients[-1].timeout, 0.5)


class ThreatAssessmentTests(unittest.TestCase):
    def test_all_five_approved_outcome_and_risk_combinations(self):
        cases = [
            ("No Threat Detected", "Low", "completed", "No Threat Detected", "Low", "May Open"),
            ("Phishing", "Medium", "completed", "Threat Detected", "Medium", "Do Not Open Until Verified"),
            ("Phishing", "High", "completed", "Threat Detected", "High", "Do Not Open"),
            ("Suspicious File", "Critical", "partial", "Threat Detected", "Critical", "Do Not Open; Quarantine if supported"),
            ("Unknown", "Unknown", "failed", "Unable to Determine", "Undetermined", "Cannot Determine Safely"),
        ]
        for category, risk, status, outcome, final_risk, action in cases:
            with self.subTest(category=category, risk=risk, status=status):
                result = assessment.create_threat_assessment(category, risk, status)
                self.assertEqual(
                    (result["outcome"], result["risk_level"], result["recommended_action"]),
                    (outcome, final_risk, action),
                )
                self.assertTrue(assessment.is_valid_threat_assessment(result))

    def test_incomplete_no_threat_result_cannot_become_low_risk(self):
        result = assessment.create_threat_assessment(
            "No Threat Detected", "Low", "partial"
        )
        self.assertEqual(result["outcome"], "Unable to Determine")
        self.assertEqual(result["risk_level"], "Undetermined")

    def test_undetermined_assessment_separates_model_output_from_final_fields(self):
        model_result = {
            "threat_category": "No Threat Detected",
            "risk_level": "Low",
        }
        outcome = assessment.create_threat_assessment(
            model_result["threat_category"],
            model_result["risk_level"],
            "partial",
        )

        assessment.align_model_result_with_assessment(model_result, outcome)

        self.assertEqual(model_result["threat_category"], "Unknown")
        self.assertEqual(model_result["risk_level"], "Undetermined")
        self.assertEqual(model_result["model_threat_category"], "No Threat Detected")
        self.assertEqual(model_result["model_risk_level"], "Low")


class ConfidenceTests(unittest.TestCase):
    def test_model_schema_does_not_request_an_uncalibrated_percentage(self):
        self.assertNotIn("confidence", llm_processor.OUTPUT_SCHEMA["properties"])
        self.assertNotIn("confidence", llm_processor.OUTPUT_SCHEMA["required"])

        normalized = llm_processor._normalize_result({
            "threat_category": "No Threat Detected",
            "risk_level": "Low",
            "evidence": ["Synthetic evidence only."],
            "explanation": "No threat indicator was found in the supplied synthetic text.",
            "recommended_action": "Review any additional context before relying on this result.",
        })
        self.assertEqual(normalized["analysis_status"], "complete")
        self.assertIsNone(normalized["confidence"])
        self.assertEqual(normalized["confidence_status"], "not_calibrated")


if __name__ == "__main__":
    unittest.main()
