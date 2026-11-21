import unittest
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import patch

from ai_engine import ai_pipeline, llm_processor


class AIPipelineProgressTests(unittest.TestCase):
    def test_zip_member_progress_is_forwarded_through_pipeline_stage(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            archive_path = Path(temporary_directory) / "progress.zip"
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("notes.txt", "real member inspection progress")

            events = []
            with (
                patch.object(ai_pipeline, "extract_evidence", return_value={"detected_urls": []}),
                patch.object(ai_pipeline, "verify_evidence", return_value={}),
                patch.object(
                    ai_pipeline,
                    "analyze_with_llm",
                    return_value={"analysis_status": "complete", "evidence": []},
                ),
                patch.object(
                    ai_pipeline,
                    "validate_consistency",
                    return_value={"is_consistent": True, "warnings": []},
                ),
            ):
                result = ai_pipeline.run_security_analysis(
                    file_path=str(archive_path),
                    progress_callback=lambda stage_id, label, status: events.append(
                        (stage_id, label, status)
                    ),
                )

        self.assertEqual(result["file_analysis"]["analysis_status"], "analyzed")
        archive_events = [
            event for event in events
            if event[0] == "file_inspection"
            and event[2] == "running"
            and event[1].startswith("ZIP depth 1:")
        ]
        self.assertTrue(any("enumerated 1 entries" in event[1] for event in archive_events))
        self.assertTrue(any("processing file member 1 of 1" in event[1] for event in archive_events))
        self.assertTrue(any("1 fully inspected" in event[1] for event in archive_events))

    def test_pipeline_emits_pending_running_and_completed_real_stages(self):
        events = []
        with (
            patch.object(
                ai_pipeline,
                "analyze_file",
                return_value={
                    "category": "document",
                    "extracted_text": "static fixture text",
                    "analysis_status": "analyzed",
                },
            ),
            patch.object(ai_pipeline, "extract_evidence", return_value={"detected_urls": []}),
            patch.object(ai_pipeline, "verify_evidence", return_value={}),
            patch.object(
                ai_pipeline,
                "analyze_with_llm",
                return_value={"analysis_status": "complete", "evidence": []},
            ),
            patch.object(ai_pipeline, "validate_consistency", return_value={"is_consistent": True, "warnings": []}),
        ):
            result = ai_pipeline.run_security_analysis(
                message_text="fixture message",
                file_path="fixture.txt",
                progress_callback=lambda stage_id, label, status: events.append(
                    (stage_id, label, status)
                ),
            )

        self.assertIsNotNone(result)
        planned = [stage for stage in events if stage[2] == "pending"]
        completed = [stage for stage in events if stage[2] == "completed"]
        expected_ids = [
            stage["id"]
            for stage in ai_pipeline.analysis_stage_definitions("fixture.txt")
        ]
        self.assertEqual([stage[0] for stage in planned], expected_ids)
        self.assertEqual([stage[0] for stage in completed], expected_ids)
        for stage_id in expected_ids:
            statuses = [status for current_id, _, status in events if current_id == stage_id]
            self.assertEqual(statuses, ["pending", "running", "completed"])
        local_stage = next(
            stage for stage in ai_pipeline.analysis_stage_definitions("fixture.txt")
            if stage["id"] == "local_llm_analysis"
        )
        self.assertEqual(
            local_stage["label"],
            f"Running local AI analysis ({ai_pipeline.MODEL_NAME})",
        )

    def test_partial_file_inspection_reports_a_concise_live_warning_detail(self):
        events = []
        with (
            patch.object(
                ai_pipeline,
                "analyze_file",
                return_value={
                    "category": "document",
                    "analysis_status": "partial",
                    "error": "The safe deep-analysis size limit was reached.",
                    "security_analysis": {},
                },
            ),
            patch.object(ai_pipeline, "extract_evidence", return_value={"detected_urls": []}),
            patch.object(ai_pipeline, "verify_evidence", return_value={}),
            patch.object(
                ai_pipeline,
                "analyze_with_llm",
                return_value={"analysis_status": "complete", "evidence": []},
            ),
            patch.object(ai_pipeline, "validate_consistency", return_value={"is_consistent": True, "warnings": []}),
        ):
            ai_pipeline.run_security_analysis(
                message_text="fixture message",
                file_path="fixture.txt",
                progress_callback=lambda stage_id, label, status: events.append(
                    (stage_id, label, status)
                ),
            )

        warning = next(
            event for event in events
            if event[0] == "file_inspection" and event[2] == "warning"
        )
        self.assertEqual(
            warning,
            (
                "file_inspection",
                "Partial inspection: The safe deep-analysis size limit was reached.",
                "warning",
            ),
        )

    def test_waiting_for_local_model_capacity_is_a_real_progress_state(self):
        events = []

        def wait_then_analyze(_evidence, progress_callback=None):
            progress_callback("waiting")
            progress_callback("running")
            return {"analysis_status": "complete", "evidence": []}

        with (
            patch.object(ai_pipeline, "extract_evidence", return_value={"detected_urls": []}),
            patch.object(ai_pipeline, "verify_evidence", return_value={}),
            patch.object(ai_pipeline, "analyze_with_llm", side_effect=wait_then_analyze),
            patch.object(ai_pipeline, "validate_consistency", return_value={"is_consistent": True, "warnings": []}),
        ):
            ai_pipeline.run_security_analysis(
                message_text="fixture message",
                progress_callback=lambda stage_id, label, status: events.append(
                    (stage_id, label, status)
                ),
            )

        local_llm_events = [
            (label, status)
            for stage_id, label, status in events
            if stage_id == "local_llm_analysis"
        ]
        self.assertEqual(
            [status for _, status in local_llm_events],
            ["pending", "running", "waiting", "running", "completed"],
        )
        self.assertIn("Waiting for local model capacity", local_llm_events[2][0])

    def test_model_capacity_state_changes_to_running_after_slot_is_acquired(self):
        events = []
        with (
            patch.object(llm_processor, "check_local_model_availability", return_value="available"),
            patch.object(llm_processor, "_model_request_semaphore") as semaphore,
            patch.object(llm_processor, "_run_chat", return_value={}),
            patch.object(llm_processor, "_response_content", return_value="{}"),
            patch.object(llm_processor, "_parse_model_json", return_value={}),
            patch.object(
                llm_processor,
                "_normalize_result",
                return_value={
                    "threat_category": "No Threat Detected",
                    "risk_level": "Low",
                    "confidence": None,
                    "confidence_status": "not_calibrated",
                    "analysis_status": "complete",
                    "retryable": False,
                    "evidence": [],
                    "explanation": "No threat evidence was established.",
                    "recommended_action": "Review additional evidence if available.",
                },
            ),
        ):
            semaphore.acquire.return_value = True
            result = llm_processor.analyze_with_llm(
                {"message_text": "A harmless progress fixture."},
                progress_callback=lambda status, detail=None: events.append((status, detail)),
            )

        self.assertEqual(result["analysis_status"], "complete", result)
        statuses = [status for status, _ in events]
        self.assertEqual(statuses, ["running", "waiting", "running", "completed"])
        self.assertIn("Waiting for local model capacity", events[1][1])
        self.assertEqual(
            events[2],
            ("running", f"Running local AI analysis ({llm_processor.MODEL_NAME})"),
        )

    def test_long_attachment_section_label_is_reflected_in_backend_progress(self):
        events = []

        def analyze_sections(_evidence, progress_callback=None):
            progress_callback(
                "running",
                "Running local LLM analysis (qwen3:4b; section 2 of 3)",
            )
            return {"analysis_status": "complete", "evidence": []}

        with (
            patch.object(ai_pipeline, "extract_evidence", return_value={"detected_urls": []}),
            patch.object(ai_pipeline, "verify_evidence", return_value={}),
            patch.object(ai_pipeline, "analyze_with_llm", side_effect=analyze_sections),
            patch.object(ai_pipeline, "validate_consistency", return_value={"is_consistent": True, "warnings": []}),
        ):
            ai_pipeline.run_security_analysis(
                message_text="fixture message",
                progress_callback=lambda stage_id, label, status: events.append(
                    (stage_id, label, status)
                ),
            )

        self.assertIn(
            (
                "local_llm_analysis",
                "Running local AI analysis (qwen3:4b; section 2 of 3)",
                "running",
            ),
            events,
        )

    def test_incomplete_local_llm_result_marks_that_stage_failed(self):
        events = []
        with (
            patch.object(ai_pipeline, "extract_evidence", return_value={"detected_urls": []}),
            patch.object(ai_pipeline, "verify_evidence", return_value={}),
            patch.object(
                ai_pipeline,
                "analyze_with_llm",
                return_value={"analysis_status": "incomplete", "evidence": []},
            ),
            patch.object(ai_pipeline, "validate_consistency", return_value={"is_consistent": True, "warnings": []}),
        ):
            result = ai_pipeline.run_security_analysis(
                message_text="fixture message",
                progress_callback=lambda stage_id, label, status: events.append(
                    (stage_id, label, status)
                ),
            )

        self.assertEqual(result["llm_analysis"]["analysis_status"], "incomplete")
        llm_statuses = [status for stage_id, _, status in events if stage_id == "local_llm_analysis"]
        self.assertEqual(llm_statuses, ["pending", "running", "failed"])
        consistency_statuses = [
            status for stage_id, _, status in events if stage_id == "consistency_validation"
        ]
        self.assertEqual(consistency_statuses, ["pending", "running", "completed"])

    def test_partial_file_coverage_does_not_clear_overall_analysis(self):
        events = []
        limitation = (
            "Inspected 0 of 23 non-directory archive members across 40 entries; "
            "23 encrypted and 23 incomplete. The archive is not fully inspected."
        )
        with (
            patch.object(
                ai_pipeline,
                "analyze_file",
                return_value={
                    "category": "archive",
                    "analysis_status": "partial",
                    "error": "Deep inspection limit reached.",
                    "security_analysis": {"message": limitation},
                },
            ),
            patch.object(ai_pipeline, "extract_evidence", return_value={"detected_urls": []}),
            patch.object(ai_pipeline, "verify_evidence", return_value={}),
            patch.object(
                ai_pipeline,
                "analyze_with_llm",
                return_value={
                    "analysis_status": "complete",
                    "evidence": [
                        f"File-inspection limitation: {limitation}",
                        "The synthetic archive is safe and low risk.",
                        "payload.bin contains a suspicious command string.",
                    ],
                    "explanation": (
                        "The untrusted ZIP was only partially analyzed (0 of 23 members inspected, "
                        "23 incomplete). No malicious activity was confirmed in the inspected files. "
                        f"File-inspection limitation: {limitation} The archive is not fully inspected; "
                        "do not treat it as safe. The attachment has not been cleared as safe. "
                        "The archive member payload.bin contains a suspicious command string."
                    ),
                },
            ),
            patch.object(ai_pipeline, "validate_consistency", return_value={"is_consistent": True, "warnings": []}),
        ):
            result = ai_pipeline.run_security_analysis(
                message_text="fixture message",
                file_path="fixture.txt",
                progress_callback=lambda stage_id, label, status: events.append(
                    (stage_id, label, status)
                ),
            )

        self.assertEqual(result["llm_analysis"]["analysis_status"], "complete")
        self.assertEqual(result["model_verification_status"], "verified")
        explanation = result["llm_analysis"]["explanation"]
        self.assertEqual(
            explanation,
            "The inspected evidence does not support a settled threat assessment.",
        )
        self.assertNotIn("low risk", explanation.lower())
        self.assertNotIn("safe", explanation.lower())
        self.assertEqual(
            result["llm_analysis"]["evidence"],
            ["payload.bin contains a suspicious command string."],
        )
        self.assertNotIn("Inspected 0 of 23", explanation)
        self.assertNotIn("File-inspection limitation", explanation)
        self.assertNotIn("not fully inspected", explanation.lower())
        self.assertEqual(result["file_analysis"]["security_analysis"]["message"], limitation)
        self.assertEqual(result["analysis_limitations"].count(limitation), 0)
        self.assertNotIn(limitation, result["processing_warnings"])
        self.assertEqual(result["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(result["threat_assessment"]["risk_level"], "Undetermined")
        file_statuses = [
            status for stage_id, _, status in events if stage_id == "file_inspection"
        ]
        self.assertEqual(file_statuses, ["pending", "running", "warning"])

    def test_model_payload_keeps_member_findings_but_excludes_archive_summary_counts(self):
        compact = llm_processor._compact_file_analysis({
            "category": "archive",
            "analysis_status": "partial",
            "security_analysis": {
                "archive_format": "zip",
                "member_count": 40,
                "members_inspected_count": 0,
                "members_incomplete_count": 23,
                "message": "Inspected 0 of 23 members across 40 entries; 23 incomplete.",
                "members_analyzed": [{
                    "filename": "payload.bin",
                    "analysis_status": "analyzed",
                    "size_bytes": 50,
                    "security_analysis": {
                        "suspicious_indicators": ["Suspicious command string"],
                    },
                }],
            },
        })

        self.assertNotIn("message", compact["security_analysis"])
        self.assertNotIn("member_count", compact["security_analysis"])
        self.assertNotIn("members_inspected_count", compact["security_analysis"])
        self.assertEqual(compact["archive_members_reviewed"][0]["filename"], "payload.bin")
        self.assertEqual(
            compact["archive_members_reviewed"][0]["suspicious_indicators"],
            ["Suspicious command string"],
        )

    def test_failed_consistency_validation_makes_analysis_incomplete(self):
        events = []
        with (
            patch.object(ai_pipeline, "extract_evidence", return_value={"detected_urls": []}),
            patch.object(ai_pipeline, "verify_evidence", return_value={}),
            patch.object(
                ai_pipeline,
                "analyze_with_llm",
                return_value={
                    "threat_category": "No Threat Detected",
                    "risk_level": "Low",
                    "confidence": 50,
                    "evidence": [],
                    "explanation": "Synthetic assessment.",
                    "recommended_action": "Review the message.",
                },
            ),
            patch.object(
                ai_pipeline,
                "validate_consistency",
                return_value={
                    "is_consistent": False,
                    "warnings": ["Synthetic consistency failure."],
                },
            ),
        ):
            result = ai_pipeline.run_security_analysis(
                message_text="fixture message",
                progress_callback=lambda stage_id, label, status: events.append(
                    (stage_id, label, status)
                ),
            )

        self.assertEqual(result["llm_analysis"]["analysis_status"], "incomplete")
        self.assertIn("Synthetic consistency failure", result["llm_analysis"]["explanation"])
        validation_statuses = [
            status
            for stage_id, _, status in events
            if stage_id == "consistency_validation"
        ]
        self.assertEqual(validation_statuses, ["pending", "running", "failed"])

    def test_progress_callback_errors_do_not_break_security_analysis(self):
        with (
            patch.object(ai_pipeline, "extract_evidence", return_value={"detected_urls": []}),
            patch.object(ai_pipeline, "verify_evidence", return_value={}),
            patch.object(
                ai_pipeline,
                "analyze_with_llm",
                return_value={"analysis_status": "complete", "evidence": []},
            ),
            patch.object(ai_pipeline, "validate_consistency", return_value={"is_consistent": True, "warnings": []}),
        ):
            result = ai_pipeline.run_security_analysis(
                message_text="fixture message",
                progress_callback=lambda *_: (_ for _ in ()).throw(RuntimeError("progress unavailable")),
            )
        self.assertEqual(result["llm_analysis"]["analysis_status"], "complete")

    def test_image_and_pdf_file_inspection_reports_text_extraction_stage(self):
        for category, extension, field in (
            ("image", ".png", "image_text"),
            ("pdf", ".pdf", "pdf_text"),
        ):
            with self.subTest(category=category):
                events = []
                extracted_text = f"{category} fixture evidence"
                with (
                    patch.object(
                        ai_pipeline,
                        "analyze_file",
                        return_value={
                            "category": category,
                            "extracted_text": extracted_text,
                            "analysis_status": "analyzed",
                        },
                    ),
                    patch.object(ai_pipeline, "extract_evidence", return_value={"detected_urls": []}) as extract,
                    patch.object(ai_pipeline, "verify_evidence", return_value={}),
                    patch.object(
                        ai_pipeline,
                        "analyze_with_llm",
                        return_value={"analysis_status": "complete", "evidence": []},
                    ),
                    patch.object(ai_pipeline, "validate_consistency", return_value={"is_consistent": True, "warnings": []}),
                ):
                    ai_pipeline.run_security_analysis(
                        file_path=f"fixture{extension}",
                        progress_callback=lambda stage_id, label, status: events.append(
                            (stage_id, label, status)
                        ),
                    )

                self.assertEqual(extract.call_args.kwargs[field], extracted_text)
                file_stage = next(
                    event for event in events
                    if event[0] == "file_inspection" and event[2] == "running"
                )
                self.assertIn("extracting text", file_stage[1].lower())


if __name__ == "__main__":
    unittest.main()
