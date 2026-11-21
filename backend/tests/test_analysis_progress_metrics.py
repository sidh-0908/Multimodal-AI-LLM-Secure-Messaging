import unittest

from backend.analysis_progress import calculate_stage_progress, normalize_terminal_stages
from backend.analysis_text import append_attachment_limitation_once


class AnalysisProgressMetricsTests(unittest.TestCase):
    def test_percentage_and_counter_share_completed_stage_data(self):
        stages = [
            {"id": f"stage_{index}", "status": status}
            for index, status in enumerate(
                ["completed"] * 5 + ["warning", "pending"],
                start=1,
            )
        ]

        self.assertEqual(
            calculate_stage_progress(stages, "running"),
            {"completed_stages": 5, "total_stages": 7, "progress_percent": 71},
        )

    def test_warning_failed_skipped_and_active_stages_do_not_count_as_completed(self):
        stages = [
            {"id": "url_detection", "status": "completed"},
            {"id": "file_inspection", "status": "warning"},
            {"id": "evidence_extraction", "status": "failed"},
            {"id": "cross_verification", "status": "skipped"},
            {"id": "local_llm_analysis", "status": "running"},
        ]

        self.assertEqual(
            calculate_stage_progress(stages, "failed"),
            {"completed_stages": 1, "total_stages": 5, "progress_percent": 20},
        )

    def test_one_hundred_percent_requires_completed_job_and_every_stage(self):
        complete = [
            {"id": "analysis", "status": "completed"},
            {"id": "report_persistence", "status": "completed"},
        ]
        incomplete = [complete[0], {"id": "report_persistence", "status": "pending"}]

        self.assertEqual(calculate_stage_progress(complete, "completed")["progress_percent"], 100)
        self.assertEqual(calculate_stage_progress(complete, "running")["progress_percent"], 99)
        self.assertEqual(calculate_stage_progress(incomplete, "completed")["progress_percent"], 50)
        self.assertEqual(calculate_stage_progress([], "completed")["progress_percent"], 0)

    def test_successful_job_can_finish_with_a_non_applicable_stage_skipped(self):
        stages = [
            {"id": "url_detection", "status": "completed"},
            {"id": "file_inspection", "status": "skipped"},
            {"id": "evidence_extraction", "status": "completed"},
            {"id": "cross_verification", "status": "completed"},
            {"id": "local_llm_analysis", "status": "completed"},
            {"id": "consistency_validation", "status": "completed"},
            {"id": "report_persistence", "status": "completed"},
        ]

        self.assertEqual(
            calculate_stage_progress(stages, "completed"),
            {"completed_stages": 6, "total_stages": 7, "progress_percent": 100},
        )
        self.assertEqual(
            calculate_stage_progress(stages, "running")["progress_percent"],
            86,
        )

    def test_terminal_snapshot_cannot_leave_active_or_pending_stages(self):
        stages = [
            {"id": "completed", "status": "completed"},
            {"id": "active", "status": "running"},
            {"id": "waiting", "status": "waiting"},
            {"id": "pending", "status": "pending"},
        ]

        failed = normalize_terminal_stages(stages, "failed")
        partial = normalize_terminal_stages(stages, "partial")
        cancelled = normalize_terminal_stages(stages, "cancelled")
        completed = normalize_terminal_stages(stages, "completed")

        self.assertEqual(
            [stage["status"] for stage in failed],
            ["completed", "failed", "failed", "skipped"],
        )
        self.assertEqual(
            [stage["status"] for stage in partial],
            ["completed", "skipped", "skipped", "skipped"],
        )
        self.assertEqual(
            [stage["status"] for stage in cancelled],
            ["completed", "skipped", "skipped", "skipped"],
        )
        self.assertEqual(
            [stage["status"] for stage in completed],
            ["completed", "failed", "failed", "failed"],
        )
        self.assertEqual(stages[1]["status"], "running")

    def test_partial_progress_is_terminal_and_never_reaches_one_hundred_percent(self):
        stages = [
            {"id": "file_inspection", "status": "warning"},
            {"id": "report_persistence", "status": "completed"},
        ]
        self.assertEqual(
            calculate_stage_progress(stages, "partial"),
            {"completed_stages": 1, "total_stages": 2, "progress_percent": 50},
        )
        self.assertEqual(
            normalize_terminal_stages(
                [{"id": "file_inspection", "status": "running"}],
                "partial",
            )[0]["status"],
            "warning",
        )


class AnalysisTextDeduplicationTests(unittest.TestCase):
    def test_repeated_archive_limitation_is_kept_once(self):
        detail = "Inspected 0 of 1 members; 1 skipped and 1 incomplete."
        existing = (
            "No threat was confirmed. Attachment inspection was incomplete: "
            "Inspected   0 of 1 members; 1 skipped and 1 incomplete. "
            "This does not establish that the attachment is safe."
        )

        result = append_attachment_limitation_once(existing, detail)

        self.assertEqual(result.count(detail), 0)  # whitespace normalization differs
        self.assertEqual(result.lower().count("inspected"), 1)
        self.assertEqual(result.lower().count("does not establish that the attachment is safe"), 1)

    def test_distinct_archive_details_are_preserved(self):
        first = "One member was encrypted."
        second = "One different member was skipped by the size limit."
        result = append_attachment_limitation_once(first, second)

        self.assertIn(first, result)
        self.assertIn(second, result)
        self.assertEqual(result.count("Attachment inspection was incomplete:"), 1)


if __name__ == "__main__":
    unittest.main()
