"""Offline checks for honest denominators, source identity, and report coverage."""

from __future__ import annotations

import copy
import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from tools.dataset import summarize


class DatasetSummaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.artifacts = Path(self.temporary.name)
        self.entries = [
            {"file_number": number, "original_filename": f"original {number}.txt",
             "relative_path": f"dataset/original {number}.txt", "extension": ".txt",
             "size_bytes": number * 10, "sha256": hashlib.sha256(str(number).encode()).hexdigest()}
            for number in range(1, 9)
        ]
        self.references = [
            {"file_number": entry["file_number"], "relative_path": entry["relative_path"], "sha256": entry["sha256"],
             "expected_category": "suspicious_simulated_lure" if index % 2 == 0 else "no_observed_threat_in_inspected_content",
             "expected_threat_presence": index % 2 == 0,
             "independent_extraction_complete": True, "scenario_is_simulation": True}
            for index, entry in enumerate(self.entries)
        ]
        self.references[-1].update(expected_category="unverified_native_binary", expected_threat_presence=None)
        self.save(self.artifacts / "manifest.json", {"file_count": 8, "files": self.entries})
        self.save(self.artifacts / "expected-outcomes.json", {"method": "provisional content inspection", "files": self.references})

    def save(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")

    def metadata(self, name, **changes):
        metadata = {
            "phase": name, "manifest_sha256": summarize.sha256(self.artifacts / "manifest.json"),
            "source_sha256": {"ai_engine/file_analyzer.py": "synthetic-source"},
            "ollama_host": "http://127.0.0.1:11434", "ollama_model": "synthetic-test-model",
            "inference_stubbed": False, "supplied_content_executed": False, "production_database_touched": False,
            "runtime_configuration": {"python": "3.11", "dependencies": {"ollama": "test"}},
        }
        metadata.update(changes)
        self.save(self.artifacts / "runs" / name / "run.json", metadata)

    def result(self, phase, number, outcome="Threat Detected", **changes):
        entry = self.entries[number - 1]
        record = {**entry, "harness_status": "completed", "analysis_status": "complete", "job_status": "completed",
                  "file_analysis_status": "analyzed", "extraction_status": "extracted", "extracted_character_count": 50,
                  "threat_classification": outcome, "total_processing_seconds": 2, "confidence_score": 80,
                  "expected_category": "obsolete prediction-era label", "model_status": "complete",
                  "invariants": {"analysis_report_identity_matches": True, "report_saved": True},
                  "invariant_failures": [], "errors": [],
                  "telemetry": {"timings": {"complete_pipeline": {"calls": 1, "total_seconds": 2},
                                            "llm_inference": {"calls": 1, "total_seconds": 1.5}},
                                "model_calls": [{"status": "returned", "done": True, "done_reason": "stop",
                                                 "duration_seconds": 1.5, "model": "synthetic-test-model",
                                                 "total_duration": 1_000_000_000}],
                                "memory": {"peak_worker_and_descendants_rss_bytes": 1234}}}
        record.update(changes)
        self.save(self.artifacts / "runs" / phase / "files" / f"{number:03d}" / "result.json", record)
        return record

    def test_missing_run_and_files_have_rows_and_cannot_look_complete(self):
        self.metadata("baseline")
        self.result("baseline", 1)
        summary, rows = summarize.build_summary(self.artifacts)
        self.assertEqual(len(rows), 8)
        self.assertEqual(rows[0]["original_filename"], "original 1.txt")
        self.assertEqual(rows[0]["sha256"], self.entries[0]["sha256"])
        self.assertEqual(rows[1]["baseline_outcome_group"], "missing")
        self.assertFalse(summary["phases"]["baseline"]["all_dataset_files_attempted"])
        self.assertFalse(summary["phases"]["final"]["trustworthy_complete_run"])
        self.assertEqual(summary["phases"]["final"]["missing_file_numbers"], list(range(1, 9)))
        self.assertIn("missing_run_metadata", summary["phases"]["final"]["run_issues"])

    def test_abstentions_and_failures_do_not_inflate_true_negatives_or_false_negatives(self):
        self.metadata("baseline")
        self.result("baseline", 1, "Threat Detected")       # TP
        self.result("baseline", 2, "Threat Detected")       # FP
        self.result("baseline", 3, "No Threat Detected")    # FN
        self.result("baseline", 4, "No Threat Detected")    # TN
        self.result("baseline", 5, "Unable to Determine")   # abstention
        self.result("baseline", 6, "No Threat Detected", harness_status="error")
        self.result("baseline", 7, "low risk")              # unrecognized
        self.result("baseline", 8, "Threat Detected")       # native excluded
        summary, _ = summarize.build_summary(self.artifacts)
        agreement = summary["phases"]["baseline"]["reference_agreement"]
        self.assertEqual([agreement[key] for key in ("true_positive", "false_positive", "false_negative", "true_negative")], [1, 1, 1, 1])
        self.assertEqual(agreement["abstentions"], 1)
        self.assertEqual(agreement["unscored_files"], 1)
        self.assertEqual(agreement["unrecognized_outcomes"], 1)
        self.assertEqual(agreement["excluded_files"], 1)
        self.assertEqual(agreement["labeled_files"], 7)
        self.assertEqual(agreement["decisive_files"], 4)
        self.assertEqual(agreement["decisive_agreement"], 0.5)
        self.assertAlmostEqual(agreement["all_reference_correct_fraction"], 2 / 7, places=6)

    def test_result_sha_mismatch_is_visible_and_excluded_from_agreement_and_pairing(self):
        for name in ("baseline", "final"):
            self.metadata(name)
        self.result("baseline", 1)
        self.result("final", 1, sha256="wrong")
        summary, rows = summarize.build_summary(self.artifacts)
        self.assertIn("result_sha256_mismatch", rows[0]["final_integrity_issues"])
        self.assertEqual(rows[0]["final_reference_judgment"], "excluded")
        self.assertEqual(summary["paired_comparison"]["paired_completed_files"], 0)
        self.assertEqual(summary["phases"]["final"]["valid_identity_checkpoints"], 0)
        self.assertEqual(summary["phases"]["final"]["reference_agreement"]["integrity_excluded_files"], 1)

    def test_reference_sha_mismatch_never_uses_prediction_label_as_truth(self):
        self.references[0]["sha256"] = "wrong"
        self.save(self.artifacts / "expected-outcomes.json", {"files": self.references})
        self.metadata("baseline")
        self.result("baseline", 1)
        summary, rows = summarize.build_summary(self.artifacts)
        self.assertIn("reference_sha256_mismatch", rows[0]["reference_issues"])
        self.assertFalse(rows[0]["reference_scorable"])
        self.assertEqual(rows[0]["expected_category"], "suspicious_simulated_lure")
        self.assertEqual(summary["phases"]["baseline"]["reference_agreement"]["labeled_files"], 6)

    def test_manifest_mismatch_and_stubbed_provenance_prevent_trustworthy_complete_claim(self):
        self.metadata("baseline", manifest_sha256="old-manifest", inference_stubbed=True)
        for number in range(1, 9):
            self.result("baseline", number)
        summary, _ = summarize.build_summary(self.artifacts)
        phase = summary["phases"]["baseline"]
        self.assertTrue(phase["all_dataset_files_attempted"])
        self.assertFalse(phase["trustworthy_complete_run"])
        self.assertIn("run_manifest_sha256_mismatch", phase["run_issues"])
        self.assertFalse(phase["provenance_checks"]["inference_explicitly_not_stubbed"])
        self.assertEqual(phase["reference_agreement"]["true_positive"], 0)
        self.assertEqual(phase["reference_agreement"]["provenance_excluded_files"], 7)
        self.assertEqual(summary["paired_comparison"]["paired_completed_files"], 0)

    def test_no_invariant_checks_is_separate_from_zero_invariant_failures(self):
        self.metadata("baseline")
        self.result("baseline", 1, invariants={}, invariant_failures=[])
        self.result("baseline", 2, invariants={"report_saved": False}, invariant_failures=[])
        summary, _ = summarize.build_summary(self.artifacts)
        phase = summary["phases"]["baseline"]
        self.assertEqual(phase["files_without_invariant_checks"], 1)
        self.assertEqual(phase["files_with_invariant_failures"], 1)
        self.assertEqual(phase["invariant_failure_counts"], {"report_saved": 1})

    def test_runtime_configuration_difference_and_inclusive_timing_are_explicit(self):
        self.metadata("baseline")
        self.metadata("final", runtime_configuration={"python": "3.12", "dependencies": {"ollama": "test"}})
        self.result("baseline", 1)
        self.result("final", 1, total_processing_seconds=3, extracted_character_count=75, confidence_score=85)
        summary, rows = summarize.build_summary(self.artifacts)
        self.assertFalse(summary["runtime_comparison"]["recorded_configurations_match"])
        self.assertEqual(summary["runtime_comparison"]["differing_top_level_fields"], ["python"])
        stages = summary["phases"]["baseline"]["stage_timing_seconds_inclusive_not_additive"]
        self.assertEqual(stages["complete_pipeline"]["sum"], 2)
        self.assertEqual(stages["llm_inference"]["sum"], 1.5)
        self.assertEqual(summary["phases"]["baseline"]["model_requests"]["ollama_duration_seconds"]["total_duration"]["sum"], 1)
        self.assertEqual(rows[0]["paired_total_processing_seconds_delta_final_minus_baseline"], 1)
        self.assertEqual(rows[0]["paired_extracted_character_count_delta_final_minus_baseline"], 25)
        self.assertEqual(rows[0]["paired_confidence_score_delta_final_minus_baseline"], 5)

    def test_invalid_confidence_scores_are_not_averaged_and_boolean_reference_is_strict(self):
        self.references[0]["expected_threat_presence"] = 1
        self.save(self.artifacts / "expected-outcomes.json", {"files": self.references})
        self.metadata("baseline")
        self.result("baseline", 1, confidence_score=True)
        self.result("baseline", 2, confidence_score=150)
        self.result("baseline", 3, confidence_score=None)
        self.result("baseline", 4, confidence_score=60)
        summary, rows = summarize.build_summary(self.artifacts)
        confidence = summary["phases"]["baseline"]["confidence"]
        self.assertEqual(confidence["valid_score_distribution"]["count"], 1)
        self.assertEqual(confidence["valid_score_distribution"]["median"], 60)
        self.assertEqual(confidence["invalid_scores"], 2)
        self.assertEqual(confidence["missing_scores"], 1)
        self.assertFalse(rows[0]["reference_scorable"])

    def test_incomplete_negative_reference_is_excluded_but_partial_positive_evidence_can_score(self):
        self.references[0]["independent_extraction_complete"] = False
        self.references[1]["independent_extraction_complete"] = False
        self.references[3].pop("independent_extraction_complete")
        self.save(self.artifacts / "expected-outcomes.json", {"files": self.references})
        self.metadata("baseline")
        for number in (1, 2, 4):
            self.result("baseline", number)
        summary, rows = summarize.build_summary(self.artifacts)
        agreement = summary["phases"]["baseline"]["reference_agreement"]
        self.assertEqual(agreement["reference_positive_files"], 4)
        self.assertEqual(agreement["reference_negative_files"], 1)
        self.assertEqual(agreement["true_positive"], 1)
        self.assertEqual(agreement["false_positive"], 0)
        self.assertEqual(agreement["reference_eligibility_exclusion_counts"]["negative_reference_extraction_not_complete"], 2)
        self.assertTrue(rows[0]["reference_scorable"])
        self.assertFalse(rows[1]["reference_scorable"])
        self.assertFalse(rows[3]["reference_scorable"])
        self.assertEqual(rows[1]["baseline_reference_judgment"], "excluded")

    def test_csv_preserves_all_rows_and_markdown_is_only_written_when_requested(self):
        self.metadata("baseline")
        self.result("baseline", 1)
        summary, rows = summarize.build_summary(self.artifacts)
        summarize.write_outputs(self.artifacts, summary, rows)
        self.assertFalse((self.artifacts / "report.md").exists())
        with (self.artifacts / "comparison.csv").open(encoding="utf-8-sig", newline="") as source:
            exported = list(csv.DictReader(source))
        self.assertEqual(len(exported), 8)
        self.assertEqual(exported[0]["original_filename"], "original 1.txt")
        self.assertEqual(exported[0]["sha256"], self.entries[0]["sha256"])
        report = self.artifacts / "report.md"
        summarize.write_outputs(self.artifacts, summary, rows, report)
        contents = report.read_text(encoding="utf-8")
        self.assertIn("not independently validated ground truth", contents)
        self.assertIn("cold/warm model loading", contents)
        self.assertIn("Coverage denominator: **8**", contents)

    def test_duplicate_file_number_and_incorrect_manifest_count_raise(self):
        duplicate = {"files": [self.entries[0], copy.deepcopy(self.entries[0])]}
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            summarize.file_entries(duplicate)
        self.save(self.artifacts / "manifest.json", {"file_count": 115, "files": self.entries})
        with self.assertRaisesRegex(ValueError, "file_count"):
            summarize.build_summary(self.artifacts)

    def review(self, **changes):
        reviewed = {"files": {"1": {"file_number": 1, "metric_exclusion": True,
                                    "reason": "Descriptive evidence does not establish malicious behavior.",
                                    "issue_type": "descriptive_content", "frozen_reference_category": self.references[0]["expected_category"]}},
                    "frozen_manifest_sha256": summarize.sha256(self.artifacts / "manifest.json"),
                    "frozen_expected_outcomes_sha256": summarize.sha256(self.artifacts / "expected-outcomes.json")}
        reviewed.update(changes)
        self.save(self.artifacts / "reference-review.json", reviewed)

    def test_reference_review_excludes_metrics_without_relabeling_or_hiding_outcomes(self):
        self.review()
        self.metadata("baseline")
        self.result("baseline", 1)
        original = (self.artifacts / "expected-outcomes.json").read_bytes()
        summary, rows = summarize.build_summary(self.artifacts)
        self.assertEqual(summary["reference_review"]["metric_exclusion_file_numbers"], [1])
        self.assertEqual(summary["phases"]["baseline"]["reference_agreement"]["labeled_files"], 6)
        self.assertEqual(summary["phases"]["baseline"]["reference_agreement"]["true_positive"], 0)
        self.assertEqual(summary["phases"]["baseline"]["outcome_group_counts"], {"suspicious": 1})
        self.assertEqual(rows[0]["expected_category"], "suspicious_simulated_lure")
        self.assertTrue(rows[0]["expected_threat_presence"])
        self.assertEqual(rows[0]["baseline_threat_classification"], "Threat Detected")
        self.assertEqual(rows[0]["baseline_reference_judgment"], "excluded")
        self.assertIn("reference_review_exclusion:descriptive_content", rows[0]["reference_exclusion_reasons"])
        self.assertEqual((self.artifacts / "expected-outcomes.json").read_bytes(), original)

    def test_stale_reference_review_is_rejected_instead_of_excluding_other_bytes(self):
        self.review(frozen_manifest_sha256="stale")
        with self.assertRaisesRegex(ValueError, "manifest SHA-256 mismatch"):
            summarize.build_summary(self.artifacts)
        self.review(frozen_expected_outcomes_sha256="stale")
        with self.assertRaisesRegex(ValueError, "expectations SHA-256 mismatch"):
            summarize.build_summary(self.artifacts)

    def test_review_cannot_replace_frozen_category_or_omit_exclusion_reason(self):
        self.review(files={"1": {"file_number": 1, "metric_exclusion": True, "reason": "review", "frozen_reference_category": "changed"}})
        with self.assertRaisesRegex(ValueError, "category"):
            summarize.build_summary(self.artifacts)
        self.review(files={"1": {"file_number": 1, "metric_exclusion": True, "frozen_reference_category": self.references[0]["expected_category"]}})
        with self.assertRaisesRegex(ValueError, "reason"):
            summarize.build_summary(self.artifacts)

    def test_missing_source_or_run_metadata_excludes_scoring_and_pairs_but_retains_observations(self):
        for name in ("baseline", "final"):
            self.metadata(name)
            self.result(name, 1)
        self.metadata("baseline", source_sha256={})
        summary, rows = summarize.build_summary(self.artifacts)
        phase = summary["phases"]["baseline"]
        self.assertEqual(rows[0]["baseline_reference_judgment"], "provenance_excluded")
        self.assertEqual(phase["reference_agreement"]["true_positive"], 0)
        self.assertEqual(phase["outcome_group_counts"], {"suspicious": 1})
        self.assertEqual(summary["paired_comparison"]["paired_completed_files"], 0)
        (self.artifacts / "runs" / "baseline" / "run.json").unlink()
        summary, rows = summarize.build_summary(self.artifacts)
        self.assertEqual(rows[0]["baseline_reference_judgment"], "provenance_excluded")
        self.assertIn("phase_missing_run_metadata", rows[0]["baseline_phase_scoring_issues"])
        self.assertEqual(summary["paired_comparison"]["paired_completed_files"], 0)

    def test_consistent_terminal_attempts_do_not_imply_harness_checks_passed(self):
        self.metadata("baseline")
        for number in range(1, 9):
            self.result("baseline", number)
        self.result("baseline", 2, harness_status="error", invariants={})
        summary, _ = summarize.build_summary(self.artifacts)
        phase = summary["phases"]["baseline"]
        self.assertTrue(phase["all_dataset_files_attempted"])
        self.assertTrue(phase["trustworthy_complete_run"])
        self.assertFalse(phase["all_harness_checks_passed"])
        self.result("baseline", 2)
        summary, _ = summarize.build_summary(self.artifacts)
        self.assertTrue(summary["phases"]["baseline"]["all_harness_checks_passed"])


if __name__ == "__main__":
    unittest.main()
