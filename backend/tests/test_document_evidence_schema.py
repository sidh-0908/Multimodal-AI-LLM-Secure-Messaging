"""Document rule metadata must survive canonical records and confidence criteria."""

import copy
import hashlib
import unittest

from ai_engine.confidence import calculate_confidence_assessment
from ai_engine.evidence_schema import merge_evidence_records, normalize_evidence_records


class DocumentEvidenceSchemaTests(unittest.TestCase):
    file_info = {"filename": "training.docx", "sha256": "a" * 64}

    @staticmethod
    def finding(kind="delivery_payment_lure", **changes):
        item = {
            "kind": kind,
            "text": "Pay the handling fee within 24 hours to arrange delivery.",
            "source": "document", "source_location": "Document paragraph 2",
            "source_modality": "extracted_text", "rule_id": "document." + kind,
            "severity": "Medium", "compromise_confirmed": False,
            "indicators": ["delivery problem", "payment request", "urgent deadline"],
            "reported_context": {"simulation_disclosed": True},
        }
        item.update(changes)
        return item

    def test_document_rule_source_and_scope_survive_with_existing_identity_contract(self):
        for kind in ("delivery_payment_lure", "sensitive_information_lure", "urgent_account_restriction"):
            with self.subTest(kind=kind):
                finding = self.finding(kind)
                record = normalize_evidence_records([finding], file_info=self.file_info)[0]
                identity = "\0".join((kind, finding["text"].casefold(), self.file_info["sha256"]))
                expected_id = "ev_" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
                self.assertEqual(record["id"], expected_id)
                for key in ("source_location", "source_modality", "rule_id", "severity",
                            "compromise_confirmed", "indicators", "reported_context"):
                    self.assertEqual(record[key], finding[key])
                self.assertEqual(record["provenance"][0]["file_sha256"], self.file_info["sha256"])
                self.assertEqual(record["provenance"][0]["source_location"], "Document paragraph 2")
                self.assertEqual(record["provenance"][0]["source_modality"], "extracted_text")

    def test_repeated_excerpts_merge_locations_and_modalities_without_inflated_counts(self):
        original = self.finding()
        repeated = self.finding(source_location="Pictures/notice.png", source_modality="image_ocr")
        combined = normalize_evidence_records([original, repeated], file_info=self.file_info)
        separately = merge_evidence_records(
            normalize_evidence_records([original], file_info=self.file_info),
            normalize_evidence_records([repeated], file_info=self.file_info),
        )
        for records in (combined, separately):
            self.assertEqual(len(records), 1)
            record = records[0]
            self.assertEqual(record["source_locations"], ["Document paragraph 2", "Pictures/notice.png"])
            self.assertEqual(record["source_modalities"], ["extracted_text", "image_ocr"])
            self.assertEqual(len(record["provenance"]), 2)
            result = calculate_confidence_assessment({"outcome": "Threat Detected"}, [], {
                "normalized_evidence": records,
                "cross_evidence_matches": ["Repeated source wording."],
            })
            self.assertEqual(result["criteria"]["direct_finding_count"], 1)
            self.assertEqual(result["criteria"]["threat_supporting_finding_count"], 1)
            self.assertEqual(result["criteria"]["independent_source_count"], 1)
            self.assertFalse(result["criteria"]["independent_cross_source_corroboration"])
            self.assertIsInstance(result["score"], int)
            self.assertLessEqual(result["score"], 60)

    def test_location_enrichment_does_not_change_evidence_identity_or_input(self):
        original = self.finding()
        original_snapshot = copy.deepcopy(original)
        without_location = {key: value for key, value in original.items()
                            if key not in {"source_location", "source_modality"}}
        sparse = normalize_evidence_records([without_location], file_info=self.file_info)
        complete = normalize_evidence_records([original], file_info=self.file_info)
        merged = merge_evidence_records(sparse, complete)
        self.assertEqual(sparse[0]["id"], complete[0]["id"])
        self.assertEqual(merged[0]["source_location"], original["source_location"])
        self.assertEqual(original, original_snapshot)

    def test_document_rule_severity_is_observed_without_becoming_model_confidence(self):
        records = normalize_evidence_records([self.finding()], file_info=self.file_info)
        model_record = {**records[0], "id": "model-opinion", "source": "llm", "severity": "Critical"}
        for outcome, support in (("Threat Detected", 1), ("Unable to Determine", 0)):
            with self.subTest(outcome=outcome):
                result = calculate_confidence_assessment({"outcome": outcome}, [], {
                    "normalized_evidence": [*records, model_record],
                })
                criteria = result["criteria"]
                self.assertEqual(criteria["direct_finding_count"], 1)
                self.assertEqual(criteria["threat_supporting_finding_count"], support)
                self.assertEqual(criteria["highest_observed_severity"], "Medium")
                self.assertEqual(criteria["highest_supported_severity"], "Medium")
                self.assertIsInstance(result["score"], int)
                self.assertLessEqual(result["score"], 60 if support else 49)

    def test_mixed_log_recorded_severity_remains_distinct_from_configured_rule_risk(self):
        document = normalize_evidence_records([self.finding()], file_info=self.file_info)
        log = {
            "id": "recorded-observation", "kind": "security_log_indicator", "source": "file",
            "extraction_method": "security_log_rules_v1", "severity": "High",
            "recorded_severity": ["Info"], "observation_scope": "reported_security_log_signal",
            "provenance": [{"source": "file", "file_sha256": "b" * 64}],
        }
        result = calculate_confidence_assessment({"outcome": "Threat Detected"}, [], {
            "normalized_evidence": [*document, log],
        })
        self.assertEqual(result["criteria"]["highest_supported_severity"], "High")
        self.assertEqual(result["criteria"]["highest_observed_severity"], "Medium")
        self.assertEqual(result["criteria"]["threat_supporting_finding_count"], 1)

    def test_absent_and_invalid_severity_remain_absent(self):
        for severity in (None, "", "Guaranteed malicious"):
            with self.subTest(severity=severity):
                records = normalize_evidence_records([self.finding(severity=severity)], file_info=self.file_info)
                self.assertNotIn("severity", records[0])
                result = calculate_confidence_assessment({"outcome": "Unable to Determine"}, [], {
                    "normalized_evidence": records,
                })
                self.assertIsNone(result["criteria"]["highest_supported_severity"])
                self.assertIsNone(result["criteria"]["highest_observed_severity"])


if __name__ == "__main__":
    unittest.main()
