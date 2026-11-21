"""Pure helpers for progress values derived from persisted analysis stages."""

from __future__ import annotations

from typing import Any


ANALYSIS_STAGE_STATUSES = frozenset({
    "pending",
    "running",
    "waiting",
    "completed",
    "warning",
    "failed",
    "skipped",
})

TERMINAL_ANALYSIS_JOB_STATUSES = frozenset({
    "completed",
    "partial",
    "unsupported",
    "timeout",
    "failed",
    "cancelled",
    "deleted",
})


def calculate_stage_progress(stages: object, job_status: str) -> dict[str, int]:
    """Count completed stages; completed jobs may also contain non-applicable skips."""
    stage_list = [stage for stage in stages if isinstance(stage, dict)] if isinstance(stages, list) else []
    total = len(stage_list)
    completed = sum(stage.get("status") == "completed" for stage in stage_list)
    percent = int((completed * 100 / total) + 0.5) if total else 0
    required_stages = [stage for stage in stage_list if stage.get("status") != "skipped"]
    all_required_stages_completed = (
        total > 0
        and bool(required_stages)
        and all(stage.get("status") == "completed" for stage in required_stages)
    )

    if job_status == "completed" and all_required_stages_completed:
        percent = 100
    else:
        percent = min(percent, 99)

    return {
        "completed_stages": completed,
        "total_stages": total,
        "progress_percent": percent,
    }


def normalize_terminal_stages(stages: object, job_status: str) -> list[dict[str, Any]]:
    """Stop stale active stage states in terminal snapshots without changing storage."""
    stage_list = [dict(stage) for stage in stages if isinstance(stage, dict)] if isinstance(stages, list) else []
    if job_status not in TERMINAL_ANALYSIS_JOB_STATUSES:
        return stage_list

    for stage in stage_list:
        status = stage.get("status")
        if job_status == "completed" and status in {"pending", "running", "waiting"}:
            # A terminal success cannot leave a stage unresolved. Preserve that
            # discrepancy as failure instead of treating missing events as a skip.
            stage["status"] = "failed"
        elif status == "pending":
            stage["status"] = "skipped"
        elif status in {"running", "waiting"}:
            if job_status == "partial" and stage.get("id") == "file_inspection":
                stage["status"] = "warning"
            elif job_status in {"failed", "timeout", "unsupported"}:
                stage["status"] = "failed"
            else:
                stage["status"] = "skipped"
    return stage_list
