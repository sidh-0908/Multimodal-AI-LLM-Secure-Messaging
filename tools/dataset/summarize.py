"""Summarize isolated dataset checkpoints without opening specimens or a database.

Run from the repository root with the project's Python environment::

    backend\\venv\\Scripts\\python.exe tools/dataset/summarize.py --baseline baseline --final final --report docs/dataset-115-evaluation.md

Missing runs and files remain visible. Reference labels are bounded heuristic
content observations, not independently adjudicated malware ground truth.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import statistics


ROOT = Path(__file__).resolve().parents[2]
OUTCOMES = {
    "No Threat Detected": "no_detected_threat",
    "Threat Detected": "suspicious",
    "Unable to Determine": "inconclusive",
}
TERMINAL_HARNESS = {"completed", "error", "worker_timeout", "worker_crash"}
EXCLUDED_CATEGORIES = {
    "labeled_URL_corpus", "unverified_native_binary",
    "unestablished_from_available_content", "large_corpus_not_fully_labeled",
    "not_yet_established",
}
LIMITATIONS = [
    "Reference labels are content-derived provisional labels, not independently validated ground truth. Bounded inspection reuses project static DOC/RTF/PPT/archive parsers and regex heuristics; OCR/PDF/XML use separate adapters.",
    "Filenames and benign/malicious directory labels are not used as classification truth. Saved prediction labels are not used to revise reference labels.",
    "Simulation content, attack-event records, and real malicious software are different evidence scopes. A suspicious simulation is not verified malware.",
    "Only explicit Boolean content-presence references enter agreement metrics. Native-binary authenticity, URL corpora, unknown content, and unlabeled large corpora are excluded.",
    "A negative reference enters false-positive/true-negative denominators only when independent extraction was explicitly complete. Positive observed evidence can remain eligible after partial extraction.",
    "An inconclusive outcome is an abstention, counted separately from false positives and false negatives. Unrecognized outcomes and harness failures are separately unscored.",
    "Decisive agreement excludes abstentions and failures; decisive coverage and all-reference correct fraction expose that denominator. These figures do not establish deployment detection accuracy.",
    "Stage timings include nested calls and must not be added across stages. Worker memory excludes the Ollama server.",
    "Timing includes cold/warm model loading and local runtime variation. Before/after differences cannot be attributed solely to source changes, even when recorded settings match.",
    "Saved model telemetry verifies observed requests, not their factual correctness. Confidence scores are application evidence scores, not calibrated malware probabilities.",
    "Static attachment inspection does not execute submitted programs, prove binary trust, or establish that an attachment is safe.",
]


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def file_entries(value):
    records = value if isinstance(value, list) else value.get("files", [])
    indexed = {}
    for record in records:
        number = record.get("file_number")
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise ValueError("File numbers must be positive integers")
        if number in indexed:
            raise ValueError(f"Duplicate file number: {number}")
        indexed[number] = record
    return indexed


def numeric(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def distribution(values):
    ordered = sorted(float(value) for value in values if numeric(value))
    if not ordered:
        return {"count": 0, "sum": 0, "minimum": None, "median": None, "p95": None, "maximum": None}
    position = (len(ordered) - 1) * 0.95
    lower = math.floor(position)
    p95 = ordered[lower] + (ordered[math.ceil(position)] - ordered[lower]) * (position - lower)
    return {"count": len(ordered), "sum": round(sum(ordered), 6), "minimum": ordered[0],
            "median": statistics.median(ordered), "p95": round(p95, 6), "maximum": ordered[-1]}


def ratio(numerator, denominator):
    return round(numerator / denominator, 6) if denominator else None


def outcome_group(value):
    # Deliberately exact: similar prose and invented labels cannot become clearances.
    return OUTCOMES.get(value, "unrecognized")


def label_for(entry, references):
    reference = references.get(entry["file_number"])
    issues = []
    if reference is None:
        return entry, ["missing_independent_reference"]
    for field in ("sha256", "relative_path"):
        if reference.get(field) != entry.get(field):
            issues.append(f"reference_{field}_mismatch")
    return reference, issues


def reference_exclusion_reasons(reference, issues=()):
    reasons = list(issues)
    if type(reference.get("expected_threat_presence")) is not bool:
        reasons.append("reference_presence_not_boolean")
    if reference.get("expected_category") in EXCLUDED_CATEGORIES:
        reasons.append(f"excluded_reference_category:{reference['expected_category']}")
    if reference.get("expected_threat_presence") is False and reference.get("independent_extraction_complete") is not True:
        reasons.append("negative_reference_extraction_not_complete")
    if reference.get("error"):
        reasons.append("independent_reference_extraction_error")
    review = reference.get("_metric_review") or {}
    if review.get("metric_exclusion") is True:
        reasons.append(f"reference_review_exclusion:{review.get('issue_type') or 'reviewed_reference_defect'}")
    return sorted(set(reasons))


def scorable(reference, issues=()):
    return not reference_exclusion_reasons(reference, issues)


def apply_reference_review(artifacts, references, entries, manifest_hash, expectations_hash):
    """Apply exclusion-only review; frozen labels and source documents stay intact."""
    path = artifacts / "reference-review.json"
    if not path.is_file():
        return {"present": False, "sha256": None, "metric_exclusion_file_numbers": [], "files": {}}
    review = read_json(path)
    if review.get("frozen_manifest_sha256") != manifest_hash:
        raise ValueError("Reference review frozen manifest SHA-256 mismatch")
    if review.get("frozen_expected_outcomes_sha256") != expectations_hash:
        raise ValueError("Reference review frozen expectations SHA-256 mismatch")
    reviewed = review.get("files")
    if not isinstance(reviewed, dict):
        raise ValueError("Reference review files must be an object keyed by file number")
    exclusions = []
    for key, item in reviewed.items():
        if not isinstance(item, dict) or not str(key).isdigit():
            raise ValueError("Invalid reference review file entry")
        number = int(key)
        if number not in entries or number not in references or item.get("file_number") != number:
            raise ValueError("Reference review file number does not match the frozen dataset")
        if type(item.get("metric_exclusion")) is not bool:
            raise ValueError("Reference review metric_exclusion must be Boolean")
        if item.get("frozen_reference_category") != references[number].get("expected_category"):
            raise ValueError("Reference review category does not match the frozen reference")
        if item["metric_exclusion"]:
            if not isinstance(item.get("reason"), str) or not item["reason"].strip():
                raise ValueError("Reference exclusion requires a recorded reason")
            exclusions.append(number)
        references[number] = {**references[number], "_metric_review": dict(item)}
    return {"present": True, "sha256": sha256(path), "created_at_utc": review.get("created_at_utc"),
            "method": review.get("method"), "metric_exclusion_file_numbers": sorted(exclusions),
            "files": reviewed, "context": review.get("context"), "limitations": review.get("limitations", []),
            "frozen_labels_changed": False}


def judgment(reference, record, integrity_issues, phase_issues=()):
    if not scorable(reference, integrity_issues):
        return "excluded"
    if record is None or record.get("harness_status") != "completed":
        return "unscored"
    if phase_issues:
        return "provenance_excluded"
    group = outcome_group(record.get("threat_classification"))
    if group == "inconclusive":
        return "abstention"
    if group == "unrecognized":
        return "unrecognized_outcome"
    positive = reference["expected_threat_presence"]
    return {("suspicious", True): "true_positive", ("suspicious", False): "false_positive",
            ("no_detected_threat", True): "false_negative", ("no_detected_threat", False): "true_negative"}[(group, positive)]


def provenance_checks(phase):
    metadata = phase["metadata"]
    return {
        "run_manifest_matches_current": phase["manifest_matches"],
        "application_source_hashes_present": isinstance(metadata.get("source_sha256"), dict) and bool(metadata["source_sha256"]),
        "inference_explicitly_not_stubbed": metadata.get("inference_stubbed") is False,
        "supplied_content_explicitly_not_executed": metadata.get("supplied_content_executed") is False,
        "production_database_explicitly_not_touched": metadata.get("production_database_touched") is False,
    }


def phase_scoring_issues(phase):
    issues = [f"phase_{issue}" for issue in phase["issues"]]
    issues.extend(f"phase_{name}_not_established" for name, passed in provenance_checks(phase).items() if not passed)
    return sorted(set(issues))


def load_phase(artifacts, name, entries, manifest_hash):
    if not name or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for character in name):
        raise ValueError("Phase names may contain only letters, numbers, underscores and hyphens")
    directory = artifacts / "runs" / name
    metadata = read_json(directory / "run.json") if (directory / "run.json").is_file() else {}
    records, telemetry, issues = {}, {}, []
    metadata_present = bool(metadata)
    if not metadata_present:
        issues.append("missing_run_metadata")
    if metadata.get("manifest_sha256") != manifest_hash:
        issues.append("run_manifest_sha256_mismatch")
    for path in sorted((directory / "files").glob("*/result.json")):
        record = read_json(path)
        number = record.get("file_number")
        if type(number) is not int or number not in entries:
            issues.append(f"unexpected_file_number_at_{path.parent.name}")
            continue
        if number in records:
            raise ValueError(f"Duplicate result for file {number} in phase {name}")
        if path.parent.name != f"{number:03d}":
            issues.append(f"checkpoint_directory_mismatch_{number}")
        records[number] = record
        observed = record.get("telemetry")
        if not isinstance(observed, dict) and (path.parent / "telemetry.json").is_file():
            observed = read_json(path.parent / "telemetry.json")
        telemetry[number] = observed if isinstance(observed, dict) else {}
    return {"name": name, "metadata": metadata, "records": records, "telemetry": telemetry, "issues": issues,
            "manifest_matches": metadata.get("manifest_sha256") == manifest_hash}


def record_issues(entry, record):
    if record is None:
        return []
    return [f"result_{field}_mismatch" for field in ("sha256", "relative_path", "original_filename")
            if record.get(field) != entry.get(field)]


def invariant_failures(record):
    if record is None:
        return []
    failures = set(record.get("invariant_failures") or [])
    failures.update(key for key, passed in (record.get("invariants") or {}).items() if passed is not True)
    return sorted(failures)


def phase_fields(entry, reference, reference_issues, phase):
    record = phase["records"].get(entry["file_number"])
    issues = reference_issues + record_issues(entry, record)
    prefix = phase["name"]
    provenance_issues = phase_scoring_issues(phase)
    values = {
        "record_present": record is not None,
        "integrity_issues": issues,
        "phase_scoring_issues": provenance_issues,
        "reference_judgment": judgment(reference, record, issues, provenance_issues),
        "outcome_group": outcome_group(record.get("threat_classification")) if record else "missing",
        "invariant_failures": invariant_failures(record),
    }
    for field in ("harness_status", "job_status", "analysis_status", "file_analysis_status", "extraction_status",
                  "extracted_character_count", "threat_classification", "risk_level", "recommended_action",
                  "confidence_score", "confidence_method", "confidence_status", "model_status", "model_verification_status",
                  "message_id", "analysis_id", "report_id", "upload_seconds", "total_processing_seconds"):
        values[field] = record.get(field) if record else None
    for field in ("errors", "processing_errors", "processing_warnings", "analysis_limitations"):
        values[f"{field}_count"] = len(record.get(field) or []) if record else 0
    values["file_error_present"] = bool(record and record.get("file_error"))
    values["run_manifest_matches"] = phase["manifest_matches"]
    values["checkpoint_source_sha256"] = record.get("sha256") if record else None
    return {f"{prefix}_{key}": value for key, value in values.items()}


def summarize_phase(entries, references, phase):
    records = phase["records"]
    valid_records, valid_telemetry = [], []
    judgments, outcomes, failures, integrity = Counter(), Counter(), Counter(), Counter()
    by_reference, by_extension = defaultdict(Counter), defaultdict(Counter)
    reference_exclusions = Counter()
    reference_positive = reference_negative = 0
    integrity_excluded_labeled = 0
    provenance_issues = phase_scoring_issues(phase)
    for number, entry in entries.items():
        reference, ref_issues = label_for(entry, references)
        record = records.get(number)
        issues = ref_issues + record_issues(entry, record)
        integrity.update(issues)
        reference_exclusions.update(reference_exclusion_reasons(reference, ref_issues))
        decision = judgment(reference, record, issues, provenance_issues)
        judgments[decision] += 1
        if scorable(reference, ref_issues):
            if reference["expected_threat_presence"]:
                reference_positive += 1
            else:
                reference_negative += 1
            if record_issues(entry, record):
                integrity_excluded_labeled += 1
        category = reference.get("expected_category") or "missing"
        by_reference[category][decision] += 1
        by_extension[entry.get("extension") or "missing"][decision] += 1
        if record is not None and not record_issues(entry, record):
            valid_records.append(record)
            valid_telemetry.append(phase["telemetry"].get(number, {}))
            outcomes[outcome_group(record.get("threat_classification"))] += 1
            failures.update(invariant_failures(record))
    labeled = reference_positive + reference_negative
    decisive = sum(judgments[key] for key in ("true_positive", "true_negative", "false_positive", "false_negative"))
    correct = judgments["true_positive"] + judgments["true_negative"]
    tp, fp, fn = judgments["true_positive"], judgments["false_positive"], judgments["false_negative"]
    attempted = sum(record.get("harness_status") in TERMINAL_HARNESS for record in records.values())
    stages = defaultdict(list)
    stage_call_counts = Counter()
    model_calls, memory = [], []
    for observed in valid_telemetry:
        for stage, timing in (observed.get("timings") or {}).items():
            seconds = timing.get("total_seconds")
            if numeric(seconds) and seconds >= 0:
                stages[stage].append(seconds)
            calls = timing.get("calls")
            if type(calls) is int and calls >= 0:
                stage_call_counts[stage] += calls
        model_calls.extend(call for call in observed.get("model_calls", []) if isinstance(call, dict))
        peak = (observed.get("memory") or {}).get("peak_worker_and_descendants_rss_bytes")
        if numeric(peak) and peak >= 0:
            memory.append(peak)
    scores = [record.get("confidence_score") for record in valid_records
              if numeric(record.get("confidence_score")) and 0 <= record["confidence_score"] <= 100]
    confidence_invalid = sum(record.get("confidence_score") is not None and
                             (not numeric(record["confidence_score"]) or not 0 <= record["confidence_score"] <= 100)
                             for record in valid_records)
    metadata = phase["metadata"]
    complete_attempt = len(entries) > 0 and attempted == len(entries)
    checks = provenance_checks(phase)
    consistent_provenance = not provenance_issues and not integrity
    all_harness_checks_passed = (complete_attempt and consistent_provenance and len(valid_records) == len(entries)
                                 and all(record.get("harness_status") == "completed" and bool(record.get("invariants"))
                                         and not invariant_failures(record) for record in valid_records))
    error_types = Counter(error.get("type", "unspecified") for record in valid_records
                          for error in (record.get("errors") or []) if isinstance(error, dict))
    return {
        "phase": phase["name"], "dataset_files": len(entries), "result_checkpoints": len(records),
        "attempted_terminal_files": attempted, "all_dataset_files_attempted": complete_attempt,
        "harness_completed_files": sum(record.get("harness_status") == "completed" for record in valid_records),
        "valid_identity_checkpoints": len(valid_records), "missing_file_numbers": sorted(set(entries) - set(records)),
        "trustworthy_complete_run": complete_attempt and consistent_provenance,
        "all_harness_checks_passed": all_harness_checks_passed,
        "run_issues": phase["issues"], "file_integrity_issue_counts": dict(integrity),
        "phase_scoring_issues": provenance_issues,
        "provenance_checks": checks,
        "provenance": {key: metadata.get(key) for key in (
            "started_at_utc", "last_completed_at_utc", "manifest_sha256", "source_root", "source_sha256",
            "ollama_host", "ollama_model", "runtime_configuration", "execution_mode", "worker_timeout_seconds", "inference_stubbed",
            "supplied_content_executed", "production_database_touched")},
        "harness_status_counts": dict(Counter(record.get("harness_status") or "missing" for record in valid_records)),
        "analysis_status_counts": dict(Counter(record.get("analysis_status") or "missing" for record in valid_records)),
        "job_status_counts": dict(Counter(record.get("job_status") or "missing" for record in valid_records)),
        "model_status_counts": dict(Counter(record.get("model_status") or "missing" for record in valid_records)),
        "model_verification_status_counts": dict(Counter(record.get("model_verification_status") or "missing" for record in valid_records)),
        "file_analysis_status_counts": dict(Counter(record.get("file_analysis_status") or "missing" for record in valid_records)),
        "extraction_status_counts": dict(Counter(record.get("extraction_status") or "missing" for record in valid_records)),
        "files_with_extracted_text": sum(numeric(record.get("extracted_character_count")) and record["extracted_character_count"] > 0 for record in valid_records),
        "file_inspection_complete_files": sum(record.get("file_analysis_status") in {"analyzed", "complete"} for record in valid_records),
        "outcome_group_counts": dict(outcomes),
        "reference_agreement": {
            "reference_positive_files": reference_positive, "reference_negative_files": reference_negative,
            "labeled_files": labeled, "excluded_files": len(entries) - labeled,
            "true_positive": tp, "true_negative": judgments["true_negative"], "false_positive": fp, "false_negative": fn,
            "abstentions": judgments["abstention"], "unscored_files": judgments["unscored"],
            "unrecognized_outcomes": judgments["unrecognized_outcome"],
            "integrity_excluded_files": integrity_excluded_labeled,
            "provenance_excluded_files": judgments["provenance_excluded"],
            "reference_eligibility_exclusion_counts": dict(reference_exclusions),
            "decisive_files": decisive, "decisive_coverage": ratio(decisive, labeled),
            "decisive_agreement": ratio(correct, decisive), "all_reference_correct_fraction": ratio(correct, labeled),
            "precision_on_decisive_files": ratio(tp, tp + fp), "recall_on_decisive_files": ratio(tp, tp + fn),
            "judgment_counts": dict(judgments),
        },
        "judgments_by_reference_category": {key: dict(value) for key, value in sorted(by_reference.items())},
        "judgments_by_extension": {key: dict(value) for key, value in sorted(by_extension.items())},
        "invariant_failure_counts": dict(failures),
        "files_with_invariant_failures": sum(bool(invariant_failures(record)) for record in valid_records),
        "files_without_invariant_checks": sum(not record.get("invariants") for record in valid_records),
        "files_with_processing_errors": sum(bool(record.get("processing_errors")) for record in valid_records),
        "files_with_processing_warnings": sum(bool(record.get("processing_warnings")) for record in valid_records),
        "files_with_limitations": sum(bool(record.get("analysis_limitations")) for record in valid_records),
        "files_with_file_error": sum(bool(record.get("file_error")) for record in valid_records),
        "harness_error_type_counts": dict(error_types),
        "total_processing_seconds": distribution(record.get("total_processing_seconds") for record in valid_records),
        "upload_seconds": distribution(record.get("upload_seconds") for record in valid_records),
        "stage_timing_seconds_inclusive_not_additive": {stage: {**distribution(values), "observed_calls": stage_call_counts[stage]}
                                                        for stage, values in sorted(stages.items())},
        "model_requests": {"observed_calls": len(model_calls),
                           "files_with_observed_requests": sum(bool(observed.get("model_calls")) for observed in valid_telemetry),
                           "status_counts": dict(Counter(call.get("status") or "missing" for call in model_calls)),
                           "done_true_calls": sum(call.get("done") is True for call in model_calls),
                           "done_reason_counts": dict(Counter(call.get("done_reason") or "missing" for call in model_calls)),
                           "observed_model_counts": dict(Counter(call.get("model") or "missing" for call in model_calls)),
                           "duration_seconds": distribution(call.get("duration_seconds") for call in model_calls),
                           "ollama_duration_seconds": {field: distribution(call[field] / 1e9 for call in model_calls
                                                                             if numeric(call.get(field)) and call[field] >= 0)
                                                       for field in ("total_duration", "load_duration", "prompt_eval_duration", "eval_duration")}},
        "confidence": {"valid_score_distribution": distribution(scores), "invalid_scores": confidence_invalid,
                       "missing_scores": sum(record.get("confidence_score") is None for record in valid_records),
                       "method_counts": dict(Counter(record.get("confidence_method") or "missing" for record in valid_records)),
                       "status_counts": dict(Counter(record.get("confidence_status") or "missing" for record in valid_records))},
        "peak_worker_and_descendants_rss_bytes_excluding_ollama": distribution(memory),
    }


def build_summary(artifacts, baseline="baseline", final="final"):
    artifacts = Path(artifacts).resolve()
    manifest_path = artifacts / "manifest.json"
    manifest = read_json(manifest_path)
    entries = file_entries(manifest)
    if not entries:
        raise ValueError("Manifest must contain at least one file")
    if isinstance(manifest, dict) and manifest.get("file_count", len(entries)) != len(entries):
        raise ValueError("Manifest file_count does not match file entries")
    reference_path = artifacts / "expected-outcomes.json"
    reference_data = read_json(reference_path) if reference_path.is_file() else {}
    references = file_entries(reference_data)
    manifest_hash = sha256(manifest_path)
    expectations_hash = sha256(reference_path) if reference_path.is_file() else None
    reference_review = apply_reference_review(artifacts, references, entries, manifest_hash, expectations_hash)
    if baseline == final:
        raise ValueError("Baseline and final phases must differ")
    phases = [load_phase(artifacts, name, entries, manifest_hash) for name in (baseline, final)]
    rows = []
    for number, entry in sorted(entries.items()):
        reference, issues = label_for(entry, references)
        row = {key: entry.get(key) for key in ("file_number", "original_filename", "relative_path", "extension", "size_bytes", "sha256", "detected_format")}
        row.update({"expected_category": reference.get("expected_category"),
                    "expected_threat_presence": reference.get("expected_threat_presence"),
                    "reference_issues": issues, "reference_scorable": scorable(reference, issues),
                    "reference_exclusion_reasons": reference_exclusion_reasons(reference, issues),
                    "reference_extraction_complete": reference.get("independent_extraction_complete"),
                    "scenario_is_simulation": reference.get("scenario_is_simulation")})
        review = reference.get("_metric_review") or {}
        row["reference_review_excluded"] = review.get("metric_exclusion") is True
        row["reference_review_issue_type"] = review.get("issue_type")
        row["reference_review_reason"] = review.get("reason")
        for phase in phases:
            row.update(phase_fields(entry, reference, issues, phase))
        paired = all(not phase_scoring_issues(phase)
                     and phase["records"].get(number, {}).get("harness_status") == "completed"
                     and not record_issues(entry, phase["records"].get(number)) for phase in phases)
        row["paired_completed_checkpoints"] = paired
        row["outcome_changed"] = paired and row[f"{baseline}_outcome_group"] != row[f"{final}_outcome_group"]
        for field in ("total_processing_seconds", "extracted_character_count", "confidence_score"):
            before, after = row[f"{baseline}_{field}"], row[f"{final}_{field}"]
            row[f"paired_{field}_delta_final_minus_baseline"] = after - before if paired and numeric(before) and numeric(after) else None
        rows.append(row)
    paired_rows = [row for row in rows if row["paired_completed_checkpoints"]]
    transitions = Counter(f"{row[f'{baseline}_outcome_group']} -> {row[f'{final}_outcome_group']}" for row in paired_rows)
    judgment_transitions = Counter(f"{row[f'{baseline}_reference_judgment']} -> {row[f'{final}_reference_judgment']}" for row in paired_rows)
    summary = {
        "schema_version": 1, "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_files": len(entries), "manifest_sha256": manifest_hash,
        "source_archive_sha256": manifest.get("source_archive_sha256") if isinstance(manifest, dict) else None,
        "expectations_sha256": expectations_hash, "reference_review": reference_review,
        "expectation_method": reference_data.get("method"), "expectations_frozen_at_utc": reference_data.get("frozen_at_utc"),
        "missing_reference_file_numbers": sorted(set(entries) - set(references)),
        "unexpected_reference_file_numbers": sorted(set(references) - set(entries)),
        "reference_category_counts": dict(Counter(label_for(entry, references)[0].get("expected_category") or "missing" for entry in entries.values())),
        "limitations": LIMITATIONS,
        "phases": {phase["name"]: summarize_phase(entries, references, phase) for phase in phases},
        "paired_comparison": {"paired_completed_files": len(paired_rows), "dataset_files": len(entries),
                              "all_dataset_files_paired": len(paired_rows) == len(entries),
                              "outcome_changed_files": sum(row["outcome_changed"] for row in paired_rows),
                              "outcome_transitions": dict(transitions), "reference_judgment_transitions": dict(judgment_transitions),
                              "deltas_final_minus_baseline": {field: distribution(row[f"paired_{field}_delta_final_minus_baseline"] for row in paired_rows)
                                                              for field in ("total_processing_seconds", "extracted_character_count", "confidence_score")}},
    }
    configurations = [phase["metadata"].get("runtime_configuration") for phase in phases]
    summary["runtime_comparison"] = {
        "both_configurations_recorded": all(isinstance(configuration, dict) and bool(configuration) for configuration in configurations),
        "recorded_configurations_match": configurations[0] == configurations[1] if all(configurations) else None,
        "differing_top_level_fields": sorted(key for key in set(configurations[0] or {}) | set(configurations[1] or {})
                                             if (configurations[0] or {}).get(key) != (configurations[1] or {}).get(key)),
        "timing_differences_not_attributable_solely_to_code": True,
    }
    return summary, rows


def markdown(summary, baseline, final):
    count = summary["dataset_files"]
    before, after = (summary["phases"][name] for name in (baseline, final))
    coverage = (
        "Both phases have recorded all file attempts."
        if before["all_dataset_files_attempted"] and after["all_dataset_files_attempted"]
        else f"**Evaluation in progress:** baseline {before['attempted_terminal_files']}/{count}; "
             f"final {after['attempted_terminal_files']}/{count} file attempts recorded."
    )
    lines = [f"# {count}-file attachment evaluation", "", f"Generated at {summary['generated_at_utc']}.", "",
             coverage, "",
             "These are observed local pipeline results against content-derived heuristic references. They do not establish real-world malware detection accuracy.", "",
             "## Run coverage", "", "| Check | Baseline | Final |", "| --- | ---: | ---: |"]
    for label, key in (("Phase", "phase"), ("Terminal file attempts", "attempted_terminal_files"),
                       ("Harness completed", "harness_completed_files"), ("Valid file identity checkpoints", "valid_identity_checkpoints"),
                       ("Complete file inspections", "file_inspection_complete_files"), ("Files with extracted text", "files_with_extracted_text"),
                       ("Files with invariant failures", "files_with_invariant_failures"),
                       ("All dataset files attempted", "all_dataset_files_attempted"),
                       ("All attempts recorded with consistent provenance", "trustworthy_complete_run"),
                       ("All harness checks passed", "all_harness_checks_passed")):
        lines.append(f"| {label} | {before[key]} | {after[key]} |")
    lines.extend(["", f"Coverage denominator: **{count}** files. Missing checkpoints, harness errors, partial analysis, and integrity failures are separate states.", "",
                  "## Agreement with heuristic references", "", "| Metric | Baseline | Final |", "| --- | ---: | ---: |"])
    for label, key in (("Labeled reference files", "labeled_files"), ("Excluded reference files", "excluded_files"),
                       ("True positive", "true_positive"), ("True negative", "true_negative"),
                       ("False positive", "false_positive"), ("False negative", "false_negative"),
                       ("Abstentions", "abstentions"), ("Unscored files", "unscored_files"),
                       ("Unrecognized outcomes", "unrecognized_outcomes"), ("Integrity excluded labeled files", "integrity_excluded_files"),
                       ("Provenance excluded completed files", "provenance_excluded_files"),
                       ("Decisive coverage", "decisive_coverage"), ("Decisive agreement", "decisive_agreement"),
                       ("Correct / all labeled reference files", "all_reference_correct_fraction")):
        a, b = before["reference_agreement"][key], after["reference_agreement"][key]
        lines.append(f"| {label} | {a if a is not None else 'unavailable'} | {b if b is not None else 'unavailable'} |")
    paired = summary["paired_comparison"]
    lines.extend(["", f"Paired completed checkpoints: **{paired['paired_completed_files']}/{count}**. Changed outcome groups: **{paired['outcome_changed_files']}**.", "",
                  "Reference eligibility exclusions (counts can overlap): "
                  f"`{json.dumps(before['reference_agreement']['reference_eligibility_exclusion_counts'], ensure_ascii=False)}`.", "",
                  "## Provenance and timing", "", f"Manifest SHA-256: `{summary['manifest_sha256']}`.", "",
                  f"Expectations SHA-256: `{summary['expectations_sha256']}`. Frozen at: {summary['expectations_frozen_at_utc']}.", ""])
    review = summary["reference_review"]
    lines.extend([f"Exclusion-only reference review present: {review['present']}. Reviewed exclusion file numbers: `{json.dumps(review['metric_exclusion_file_numbers'])}`. Original reference labels are preserved.", ""])
    if review["present"]:
        lines.extend([f"Review SHA-256: `{review['sha256']}`. {review.get('method') or ''}", ""])
        for number in review["metric_exclusion_file_numbers"]:
            item = review["files"][str(number)]
            lines.append(f"- File {number}: {item['reason']}")
        lines.append("")
    runtime = summary["runtime_comparison"]
    lines.extend([f"Runtime configurations recorded for both runs: {runtime['both_configurations_recorded']}; matching: {runtime['recorded_configurations_match']}. Differing fields: `{json.dumps(runtime['differing_top_level_fields'])}`.", "",
                  "Timings include cold/warm model loading and local runtime variation; changes cannot be attributed solely to code.", ""])
    for phase in (before, after):
        model = phase["model_requests"]
        timing = phase["total_processing_seconds"]
        lines.extend([f"### {phase['phase']}", "",
                      f"Model: `{phase['provenance'].get('ollama_model')}` at `{phase['provenance'].get('ollama_host')}`. Observed requests: {model['observed_calls']}; returned with done=true: {model['done_true_calls']}.", "",
                      f"Recorded provenance checks: `{json.dumps(phase['provenance_checks'], ensure_ascii=False)}`.", "",
                      f"Per-file wall time: median {timing['median']} s, p95 {timing['p95']} s, maximum {timing['maximum']} s ({timing['count']} measurements).", "",
                      f"Run issues: `{json.dumps(phase['run_issues'], ensure_ascii=False)}`. File integrity issues: `{json.dumps(phase['file_integrity_issue_counts'], ensure_ascii=False)}`.", "",
                      f"Scoring exclusions from run provenance: `{json.dumps(phase['phase_scoring_issues'], ensure_ascii=False)}`.", "",
                      f"Invariant failures: `{json.dumps(phase['invariant_failure_counts'], ensure_ascii=False)}`.", "",
                      "Source file hashes, model telemetry counts, confidence distributions, error counts, and inclusive stage timing distributions are retained in the aggregate JSON.", ""])
    lines.extend(["## Limits", ""] + [f"- {limitation}" for limitation in summary["limitations"]] + [""])
    return "\n".join(lines)


def write_outputs(artifacts, summary, rows, report=None, baseline="baseline", final="final"):
    artifacts = Path(artifacts)
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "comparison-summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    with (artifacts / "comparison.csv").open("w", encoding="utf-8-sig", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({key: json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value for key, value in row.items()})
    if report:
        destination = Path(report)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(markdown(summary, baseline, final), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, default=ROOT / ".validation-dataset-115")
    parser.add_argument("--baseline", default="baseline")
    parser.add_argument("--final", default="final")
    parser.add_argument("--report", type=Path, help="Write a readable Markdown report only at this explicitly requested path")
    args = parser.parse_args()
    summary, rows = build_summary(args.artifacts, args.baseline, args.final)
    write_outputs(args.artifacts, summary, rows, args.report, args.baseline, args.final)
    print(json.dumps({"dataset_files": summary["dataset_files"],
                      "phases": {name: {key: phase[key] for key in ("attempted_terminal_files", "harness_completed_files", "all_dataset_files_attempted", "trustworthy_complete_run")}
                                 for name, phase in summary["phases"].items()},
                      "paired_completed_files": summary["paired_comparison"]["paired_completed_files"]}))


if __name__ == "__main__":
    main()
