import asyncio
import os
import re
import uuid
import json
import secrets
import logging
import copy
import sqlite3
import time
import threading
import hashlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta
from functools import wraps
from pathlib import PurePosixPath
from typing import Annotated

from fastapi import (
    FastAPI,
    HTTPException,
    UploadFile,
    File,
    Form,
    Depends,
    Header,
    Query,
    WebSocket,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from pydantic import BaseModel, Field, field_validator

from backend.database import (
    initialize_database,
    get_connection,
    get_ist_time,
    is_historical_confidence,
)
from backend.analysis_progress import (
    ANALYSIS_STAGE_STATUSES,
    TERMINAL_ANALYSIS_JOB_STATUSES,
    calculate_stage_progress,
    normalize_terminal_stages,
)

from backend.auth import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user
)
from backend.report_summary import ensure_report_summaries
from backend.realtime import hub as realtime_hub, messaging_socket
from backend.deletion_service import (
    AccountAlreadyDeletedError,
    AccountNotFoundError,
    ChatNotFoundError,
    NotChatParticipantError,
    clear_chat_for_user,
    delete_account_for_user,
    delete_all_reports_for_user,
    delete_chat_for_user,
    delete_report_for_user,
    ReportNotFoundError,
    prune_expired_reports_for_user,
    renumber_reports_for_user,
    remove_unreferenced_files,
    unreferenced_file_paths,
)

# ============================================================
# AI ENGINE
# ============================================================

from ai_engine.ai_pipeline import (
    run_security_analysis,
    analysis_stage_definitions,
)
from ai_engine.file_analyzer import MAX_PRIMARY_FILE_BYTES
from ai_engine.assessment import (
    align_model_result_with_assessment,
    create_threat_assessment,
    is_completed_document_inspection,
)
from ai_engine.confidence import ensure_result_confidence, validate_confidence_assessment
from ai_engine.analysis_policy import (
    AnalysisBudgetExceeded,
    NON_PRIORITY_BUDGET_SECONDS,
    PRIORITY_BUDGET_SECONDS,
    current_analysis_budget,
    remaining_analysis_seconds,
    use_analysis_budget,
)
from ai_engine.llm_processor import (
    MODEL_NAME,
    check_local_model_availability,
)

logger = logging.getLogger(__name__)
ANALYSIS_RETRY_COOLDOWN_SECONDS = 120
ANALYSIS_PROGRESS_TTL_SECONDS = 1800
REPORT_RETENTION_CLEANUP_INTERVAL_SECONDS = 24 * 60 * 60
REPORT_RETENTION_DAYS = 30
try:
    MAX_CONCURRENT_ANALYSIS_JOBS = max(
        1, min(int(os.getenv("SECURECHAT_MAX_CONCURRENT_ANALYSIS_JOBS", "2")), 16)
    )
except (TypeError, ValueError):
    MAX_CONCURRENT_ANALYSIS_JOBS = 1
_analysis_job_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_ANALYSIS_JOBS)
_analysis_job_executor = ThreadPoolExecutor(
    max_workers=MAX_CONCURRENT_ANALYSIS_JOBS,
    thread_name_prefix="securechat-analysis",
)
_analysis_job_futures_lock = threading.Lock()
_analysis_job_futures = {}
_analysis_job_worker_id = str(uuid.uuid4())
_analysis_worker_ready = False
_analysis_progress_lock = threading.Lock()
_analysis_progress_sessions: dict[str, dict] = {}
_analysis_execution_lock_guard = threading.Lock()
_analysis_execution_locks: dict[tuple[int, int], dict] = {}
_report_retention_cleanup_task: asyncio.Task | None = None


@contextmanager
def _lock_message_analysis(message_id: int, recipient_id: int, on_wait=None):
    """Serialize analysis attempts for the same received message in this worker."""
    key = (message_id, recipient_id)
    with _analysis_execution_lock_guard:
        entry = _analysis_execution_locks.get(key)
        if entry is None:
            entry = {"lock": threading.Lock(), "users": 0}
            _analysis_execution_locks[key] = entry
        entry["users"] += 1
        message_lock = entry["lock"]
    waited = message_lock.locked()
    if waited and on_wait:
        on_wait()
    message_lock.acquire()
    try:
        yield waited
    finally:
        message_lock.release()
        with _analysis_execution_lock_guard:
            entry["users"] -= 1
            if entry["users"] == 0:
                _analysis_execution_locks.pop(key, None)


def _prune_analysis_progress(now: float | None = None) -> None:
    current_time = now if now is not None else time.monotonic()
    expired = [
        request_id
        for request_id, session in _analysis_progress_sessions.items()
        if current_time - session["updated_at"] > ANALYSIS_PROGRESS_TTL_SECONDS
    ]
    for request_id in expired:
        _analysis_progress_sessions.pop(request_id, None)


def _cancel_analysis_progress_for_chat(user_id: int, chat_id: int) -> None:
    """Mark in-memory progress sessions cancelled by a chat reset."""
    with _analysis_progress_lock:
        for session in _analysis_progress_sessions.values():
            if (
                session["user_id"] != user_id
                or session["chat_id"] != chat_id
                or session["status"] == "cancelled"
            ):
                continue
            session["status"] = "cancelled"
            session["phase"] = "cancelled"
            session["message"] = "Analysis cancelled because this chat history was reset."
            session["waiting_message_id"] = None
            session["waiting_message_number"] = None
            for job in session["jobs"]:
                if job["status"] == "running":
                    job["status"] = "cancelled"
                    job["progress_percent"] = min(job["progress_percent"], 99)
                    job["error"] = "Analysis cancelled because this chat history was reset."
            session["revision"] += 1
            session["updated_at"] = time.monotonic()


def _new_analysis_progress_session(request_id: str, user_id: int, chat_id: int) -> None:
    with _analysis_progress_lock:
        _prune_analysis_progress()
        _analysis_progress_sessions[request_id] = {
            "request_id": request_id,
            "user_id": user_id,
            "chat_id": chat_id,
            "status": "running",
            "phase": "loading_messages",
            "message": "Loading messages and checking sender status",
            "jobs": [],
            "waiting_message_id": None,
            "waiting_message_number": None,
            "revision": 0,
            "updated_at": time.monotonic(),
        }


def _update_analysis_progress(request_id: str | None, **updates) -> None:
    if not request_id:
        return
    with _analysis_progress_lock:
        session = _analysis_progress_sessions.get(request_id)
        if session is None or session["status"] == "cancelled":
            return
        session.update(updates)
        session["revision"] += 1
        session["updated_at"] = time.monotonic()


def _create_analysis_progress_job(
    request_id: str | None,
    message_id: int,
    file_path: str,
    message_number: int | None = None,
    image_path: str = "",
    pdf_path: str = "",
) -> dict | None:
    if not request_id:
        return None
    stages = analysis_stage_definitions(file_path, image_path, pdf_path)
    stages.append({"id": "report_persistence", "label": "Saving security report"})
    job = {
        "job_id": str(uuid.uuid4()),
        "message_id": message_id,
        "message_number": message_number,
        "status": "running",
        "current_stage_id": None,
        "current_stage": None,
        "stages": [dict(stage, status="pending") for stage in stages],
        **calculate_stage_progress(stages, "running"),
        "error": None,
    }
    with _analysis_progress_lock:
        session = _analysis_progress_sessions.get(request_id)
        if session is None or session["status"] == "cancelled":
            return None
        session["jobs"].append(job)
        session["phase"] = "analyzing"
        session["message"] = f"Analyzing message {message_id} from an unknown sender"
        session["waiting_message_id"] = None
        session["waiting_message_number"] = None
        session["revision"] += 1
        session["updated_at"] = time.monotonic()
    return job


def _update_analysis_progress_job(
    request_id: str | None,
    job_id: str | None,
    stage_id: str | None = None,
    stage_label: str | None = None,
    stage_status: str | None = None,
    status: str | None = None,
    error: str | None = None,
) -> None:
    if not request_id or not job_id:
        return
    with _analysis_progress_lock:
        session = _analysis_progress_sessions.get(request_id)
        if session is None or session["status"] == "cancelled":
            return
        job = next((item for item in session["jobs"] if item["job_id"] == job_id), None)
        if job is None:
            return
        if stage_id and stage_status:
            stage = next(
                (item for item in job["stages"] if item["id"] == stage_id),
                None,
            )
            if stage is None and stage_status == "pending":
                stage = {"id": stage_id, "label": stage_label or stage_id, "status": "pending"}
                job["stages"].append(stage)
                job["total_stages"] = len(job["stages"])
            if stage is not None:
                allowed_transitions = {
                    "pending": {"pending", "running", "waiting", "completed", "warning", "failed", "skipped"},
                    "running": {"running", "waiting", "completed", "warning", "failed", "skipped"},
                    "waiting": {"waiting", "running", "warning", "failed", "skipped"},
                    "completed": {"completed"},
                    "warning": {"warning"},
                    "failed": {"failed"},
                    "skipped": {"skipped"},
                }
                if stage_status in allowed_transitions.get(stage["status"], set()):
                    stage["status"] = stage_status
                    if stage_label:
                        if (
                            stage_id == "local_llm_analysis"
                            or (
                                stage_status in {"warning", "failed"}
                                and stage_label != stage.get("label")
                            )
                        ):
                            stage["detail"] = stage_label
                        else:
                            stage["label"] = stage_label
                    if stage_status in {"running", "waiting"} and job["status"] == "running":
                        job["current_stage_id"] = stage_id
                        job["current_stage"] = stage.get("detail") or stage["label"]
                    elif job["current_stage_id"] == stage_id and stage_status in {"completed", "warning", "failed", "skipped"}:
                        job["current_stage_id"] = None
                        job["current_stage"] = None
        if status:
            if job["status"] == "running" or status == job["status"]:
                job["status"] = status
                if status in TERMINAL_ANALYSIS_JOB_STATUSES - {"completed", "partial"}:
                    for stage in job["stages"]:
                        if stage.get("status") in {"pending", "running", "waiting"}:
                            stage["status"] = "skipped"
                elif status == "partial":
                    for stage in job["stages"]:
                        if stage.get("status") in {"pending", "running", "waiting"}:
                            stage["status"] = (
                                "warning" if stage.get("id") == "file_inspection" else "skipped"
                            )
        job.update(calculate_stage_progress(job["stages"], job["status"]))
        if error:
            job["error"] = error
        session["revision"] += 1
        session["updated_at"] = time.monotonic()


def _read_analysis_progress(request_id: str, user_id: int) -> dict | None:
    with _analysis_progress_lock:
        _prune_analysis_progress()
        session = _analysis_progress_sessions.get(request_id)
        if session is None or session["user_id"] != user_id:
            return None
        return {
            key: copy.deepcopy(value)
            for key, value in session.items()
            if key != "updated_at" and key != "user_id"
        }


def _analysis_job_stages(file_path: str) -> list[dict]:
    stages = analysis_stage_definitions(file_path)
    stages.append({"id": "report_persistence", "label": "Saving security report"})
    return _normalize_analysis_job_stages(
        [dict(stage, status="pending") for stage in stages],
        has_attachment=bool(file_path),
    )


def _normalize_analysis_job_stages(
    stages: object,
    *,
    has_attachment: bool,
    job_status: str = "running",
) -> list[dict]:
    """Keep the persisted UI workflow stable while retaining actual stage states."""
    stage_labels = [
        ("url_detection", "Checking message URLs"),
        ("file_inspection", "Identifying file type and extracting text safely"),
        ("evidence_extraction", "Extracting security evidence"),
        ("cross_verification", "Cross-checking evidence"),
        ("local_llm_analysis", f"Running local AI analysis ({MODEL_NAME})"),
        ("consistency_validation", "Validating the analysis"),
        ("report_persistence", "Saving security report"),
    ]
    provided = {
        stage.get("id"): dict(stage)
        for stage in stages
        if isinstance(stage, dict) and isinstance(stage.get("id"), str)
    } if isinstance(stages, list) else {}

    normalized = []
    for stage_id, label in stage_labels:
        stage = provided.get(stage_id)
        if stage is None:
            status = "skipped" if stage_id == "file_inspection" and not has_attachment else "pending"
            stage = {"id": stage_id, "status": status}
        else:
            previous_label = str(stage.get("label") or "")
            if (
                not stage.get("detail")
                and previous_label
                and previous_label != label
                and stage.get("status") in {"running", "waiting", "warning", "failed"}
            ):
                stage["detail"] = previous_label
        stage["id"] = stage_id
        stage["label"] = label
        normalized.append(stage)

    return normalize_terminal_stages(normalized, job_status)


def _prepare_refresh_analysis_job(message_data: dict, recipient_id: int) -> str:
    """Persist an explicit retry, or join an already active job for this message."""
    connection = get_connection()
    job_id = str(uuid.uuid4())
    stages = _analysis_job_stages(message_data.get("attachment_path") or "")
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute(
            "SELECT job_id, status, worker_token FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
            (message_data["message_id"], recipient_id),
        ).fetchone()
        if existing and existing["status"] in {"queued", "running"}:
            if existing["status"] == "queued" and not existing["worker_token"]:
                connection.execute(
                    """
                    UPDATE analysis_jobs
                    SET progress_json = ?, progress_percent = 0, error = NULL,
                        force_refresh = 1, worker_token = ?, updated_at = ?
                    WHERE job_id = ? AND status = 'queued' AND worker_token IS NULL
                    """,
                    (
                        json.dumps(stages, ensure_ascii=False),
                        f"{_analysis_job_worker_id}:{uuid.uuid4()}",
                        get_ist_time(),
                        existing["job_id"],
                    ),
                )
            connection.commit()
            return existing["job_id"]
        if existing:
            job_id = existing["job_id"]
            connection.execute(
                """
                UPDATE analysis_jobs
                SET status = 'queued', progress_json = ?, progress_percent = 0,
                    error = NULL, force_refresh = 1, worker_token = ?,
                    started_at = NULL, finished_at = NULL, updated_at = ?
                WHERE job_id = ?
                """,
                (
                    json.dumps(stages, ensure_ascii=False),
                    f"{_analysis_job_worker_id}:{uuid.uuid4()}",
                    get_ist_time(),
                    job_id,
                ),
            )
        else:
            connection.execute(
                """
                INSERT INTO analysis_jobs
                    (job_id, message_id, recipient_id, status, progress_json,
                     force_refresh, worker_token)
                VALUES (?, ?, ?, 'queued', ?, 1, ?)
                """,
                (
                    job_id,
                    message_data["message_id"],
                    recipient_id,
                    json.dumps(stages, ensure_ascii=False),
                    f"{_analysis_job_worker_id}:{uuid.uuid4()}",
                ),
            )
        connection.commit()
        return job_id
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _queue_received_message_analysis(
    connection,
    message_id: int,
    recipient_id: int,
    sender_id: int,
) -> str | None:
    """Persist one idempotent receiver job in the message transaction."""
    if not _automatic_analysis_enabled(connection, recipient_id):
        return None
    saved_contact = connection.execute(
        "SELECT 1 FROM contacts WHERE user_id = ? AND contact_user_id = ?",
        (recipient_id, sender_id),
    ).fetchone()
    if saved_contact:
        return None

    message = connection.execute(
        """
        SELECT messages.attachment_path
        FROM messages
        WHERE messages.message_id = ? AND messages.sender_id = ?
        """,
        (message_id, sender_id),
    ).fetchone()
    if message is None:
        return None

    job_id = str(uuid.uuid4())
    stages = _analysis_job_stages(message["attachment_path"] or "")
    connection.execute(
        """
        INSERT OR IGNORE INTO analysis_jobs
            (job_id, message_id, recipient_id, status, progress_json)
        VALUES (?, ?, ?, 'queued', ?)
        """,
        (job_id, message_id, recipient_id, json.dumps(stages)),
    )
    existing = connection.execute(
        """
        SELECT job_id, status
        FROM analysis_jobs
        WHERE message_id = ? AND recipient_id = ?
        """,
        (message_id, recipient_id),
    ).fetchone()
    return existing["job_id"] if existing and existing["status"] == "queued" else None


def _schedule_pending_message_analysis(message_id: int, recipient_id: int) -> None:
    connection = get_connection()
    try:
        row = connection.execute(
            """
            SELECT job_id
            FROM analysis_jobs
            WHERE message_id = ? AND recipient_id = ? AND status = 'queued'
            """,
            (message_id, recipient_id),
        ).fetchone()
    finally:
        connection.close()
    if row:
        _schedule_analysis_job(row["job_id"])


def _schedule_analysis_job(job_id: str | None) -> None:
    if not job_id or not _analysis_worker_ready:
        return
    with _analysis_job_futures_lock:
        existing = _analysis_job_futures.get(job_id)
        if existing is not None and not existing.done():
            return
        connection = get_connection()
        try:
            row = connection.execute(
                "SELECT status, worker_token FROM analysis_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        finally:
            connection.close()
        if row is None or row["status"] != "queued" or row["worker_token"]:
            return
        future = _analysis_job_executor.submit(_execute_persistent_analysis_job, job_id)
        _analysis_job_futures[job_id] = future

    def forget_finished(completed_future):
        with _analysis_job_futures_lock:
            if _analysis_job_futures.get(job_id) is completed_future:
                _analysis_job_futures.pop(job_id, None)

    future.add_done_callback(forget_finished)


def _update_persistent_analysis_job(
    job_id: str,
    *,
    status: str | None = None,
    stage_id: str | None = None,
    stage_label: str | None = None,
    stage_status: str | None = None,
    error: str | None = None,
    worker_token: str | None = None,
    clear_worker: bool = False,
) -> None:
    connection = get_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            """SELECT analysis_jobs.status, progress_json, error, analysis_jobs.message_id,
                      analysis_jobs.recipient_id, messages.chat_id
               FROM analysis_jobs JOIN messages ON messages.message_id = analysis_jobs.message_id
               WHERE job_id = ?""",
            (job_id,),
        ).fetchone()
        if row is None:
            connection.rollback()
            return

        current_status = row["status"]
        if current_status == "deleted":
            connection.rollback()
            return
        try:
            stages = json.loads(row["progress_json"] or "[]")
        except (TypeError, json.JSONDecodeError):
            stages = []
        if not isinstance(stages, list):
            stages = []

        if stage_id and stage_status:
            stage = next(
                (item for item in stages if isinstance(item, dict) and item.get("id") == stage_id),
                None,
            )
            if stage is None and stage_status == "pending":
                stage = {"id": stage_id, "label": stage_label or stage_id, "status": "pending"}
                stages.append(stage)
            allowed = {
                "pending": {"pending", "running", "waiting", "completed", "warning", "failed", "skipped"},
                "running": {"running", "waiting", "completed", "warning", "failed", "skipped"},
                "waiting": {"waiting", "running", "warning", "failed", "skipped"},
                "completed": {"completed"},
                "warning": {"warning"},
                "failed": {"failed"},
                "skipped": {"skipped"},
            }
            if stage is not None and stage_status in allowed.get(stage.get("status", "pending"), set()):
                stage["status"] = stage_status
                if stage_label:
                    if (
                        stage_id == "local_llm_analysis"
                        or (
                            stage_status in {"warning", "failed"}
                            and stage_label != stage.get("label")
                        )
                    ):
                        stage["detail"] = stage_label
                    else:
                        stage["label"] = stage_label

        next_status = current_status
        if status:
            allowed_statuses = {
                "queued": {"queued", "running", "completed", "partial", "unsupported", "timeout", "failed", "cancelled", "deleted"},
                "running": {"running", "completed", "partial", "unsupported", "timeout", "failed", "cancelled", "deleted"},
                "completed": {"completed"},
                "partial": {"partial"},
                "unsupported": {"unsupported"},
                "timeout": {"timeout"},
                "failed": {"failed"},
                "cancelled": {"cancelled"},
                "deleted": {"deleted"},
            }
            if status in allowed_statuses.get(current_status, set()):
                next_status = status
        if next_status in TERMINAL_ANALYSIS_JOB_STATUSES - {"completed", "partial"}:
            for stage in stages:
                if isinstance(stage, dict) and stage.get("status") in {"pending", "running", "waiting"}:
                    stage["status"] = "skipped"
        elif next_status == "partial":
            for stage in stages:
                if isinstance(stage, dict) and stage.get("status") in {"pending", "running", "waiting"}:
                    stage["status"] = (
                        "warning" if stage.get("id") == "file_inspection" else "skipped"
                    )
        stage_metrics = calculate_stage_progress(stages, next_status)

        now = get_ist_time()
        finished_at = now if next_status in TERMINAL_ANALYSIS_JOB_STATUSES else None
        started_at = now if current_status == "queued" and next_status == "running" else None
        assignments = [
            "status = ?",
            "progress_json = ?",
            "progress_percent = ?",
            "error = ?",
            "updated_at = ?",
        ]
        values: list[object] = [
            next_status,
            json.dumps(stages, ensure_ascii=False),
            stage_metrics["progress_percent"],
            error if error is not None else (
                None if status in {"running", "completed"} else row["error"]
            ),
            now,
        ]
        if started_at:
            assignments.append("started_at = COALESCE(started_at, ?)")
            values.append(started_at)
            assignments.append("attempt_count = attempt_count + 1")
        if finished_at:
            assignments.append("finished_at = ?")
            values.append(finished_at)
        if worker_token is not None:
            assignments.append("worker_token = ?")
            values.append(worker_token)
        elif clear_worker:
            assignments.append("worker_token = NULL")
        values.append(job_id)
        connection.execute(
            f"UPDATE analysis_jobs SET {', '.join(assignments)} WHERE job_id = ?",
            values,
        )
        connection.commit()
        realtime_hub.publish((row["recipient_id"],), {
            "type": "analysis.updated", "chat_id": row["chat_id"],
            "message_id": row["message_id"], "status": next_status,
        })
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _load_persistent_analysis_job(job_id: str) -> dict | None:
    connection = get_connection()
    try:
        row = connection.execute(
            "SELECT * FROM analysis_jobs WHERE job_id = ?",
            (job_id,),
        ).fetchone()
    finally:
        connection.close()
    if row is None:
        return None
    try:
        stages = json.loads(row["progress_json"] or "[]")
    except (TypeError, json.JSONDecodeError):
        stages = []
    if not isinstance(stages, list):
        stages = []
    stages = normalize_terminal_stages(stages, row["status"])
    running_stage = next(
        (stage for stage in stages if isinstance(stage, dict) and stage.get("status") in {"running", "waiting"}),
        None,
    )
    return {
        "job_id": row["job_id"],
        "message_id": row["message_id"],
        "status": row["status"],
        "current_stage_id": running_stage.get("id") if running_stage else None,
        "current_stage": (running_stage.get("detail") or running_stage.get("label")) if running_stage else None,
        "stages": stages,
        **calculate_stage_progress(stages, row["status"]),
        "error": row["error"],
    }


def _recover_and_schedule_analysis_jobs() -> None:
    """Requeue work abandoned by the previous backend process, then resume it."""
    global _analysis_worker_ready
    connection = get_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        interrupted = connection.execute(
            "SELECT job_id, progress_json FROM analysis_jobs WHERE status = 'running'"
        ).fetchall()
        for row in interrupted:
            try:
                stages = json.loads(row["progress_json"] or "[]")
            except (TypeError, json.JSONDecodeError):
                stages = []
            if not isinstance(stages, list):
                stages = []
            for stage in stages:
                if isinstance(stage, dict):
                    stage["status"] = "pending"
            connection.execute(
                """
                UPDATE analysis_jobs
                SET status = 'queued', progress_json = ?, progress_percent = 0,
                    error = 'Analysis was interrupted by a backend restart and has been requeued.',
                    worker_token = NULL, started_at = NULL, finished_at = NULL,
                    updated_at = ?
                WHERE job_id = ? AND status = 'running'
                """,
                (json.dumps(stages, ensure_ascii=False), get_ist_time(), row["job_id"]),
            )
        connection.execute(
            "UPDATE analysis_jobs SET worker_token = NULL WHERE status = 'queued'"
        )
        queued_ids = [
            row["job_id"]
            for row in connection.execute(
                "SELECT job_id FROM analysis_jobs WHERE status = 'queued' ORDER BY created_at, job_id"
            ).fetchall()
        ]
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    _analysis_worker_ready = True
    for job_id in queued_ids:
        _schedule_analysis_job(job_id)


def _execute_persistent_analysis_job(job_id: str) -> None:
    token = f"{_analysis_job_worker_id}:{uuid.uuid4()}"
    connection = get_connection()
    message_data = None
    recipient_id = None
    sender_status = "unknown_sender"
    try:
        connection.execute("BEGIN IMMEDIATE")
        job = connection.execute(
            "SELECT * FROM analysis_jobs WHERE job_id = ?",
            (job_id,),
        ).fetchone()
        if job is None or job["status"] != "queued" or job["worker_token"]:
            connection.rollback()
            return
        claim = connection.execute(
            """
            UPDATE analysis_jobs
            SET worker_token = ?, updated_at = ?
            WHERE job_id = ? AND status = 'queued' AND worker_token IS NULL
            """,
            (token, get_ist_time(), job_id),
        )
        if claim.rowcount != 1:
            connection.rollback()
            return
        message = connection.execute(
            """
            SELECT messages.message_id, messages.message_number, messages.chat_id,
                   messages.sender_id, messages.message_text, messages.attachment_type,
                   messages.attachment_path, messages.attachment_name, messages.url,
                   messages.sent_at, chats.user1_id, chats.user2_id,
                   COALESCE(user_chat_state.message_number_offset, 0) AS message_number_offset
            FROM messages
            JOIN chats ON chats.chat_id = messages.chat_id
            LEFT JOIN user_chat_state
              ON user_chat_state.user_id = ?
             AND user_chat_state.chat_id = messages.chat_id
            WHERE messages.message_id = ?
            """,
            (job["recipient_id"], job["message_id"]),
        ).fetchone()
        if message is None or job["recipient_id"] not in (message["user1_id"], message["user2_id"]):
            connection.execute(
                "UPDATE analysis_jobs SET status = 'failed', error = ?, finished_at = ?, worker_token = NULL, updated_at = ? WHERE job_id = ?",
                ("The source message is no longer available for analysis.", get_ist_time(), get_ist_time(), job_id),
            )
            connection.commit()
            return
        saved_contact = connection.execute(
            "SELECT 1 FROM contacts WHERE user_id = ? AND contact_user_id = ?",
            (job["recipient_id"], message["sender_id"]),
        ).fetchone()
        if saved_contact or (not job["force_refresh"] and not _automatic_analysis_enabled(connection, job["recipient_id"])):
            connection.execute(
                "UPDATE analysis_jobs SET status = 'cancelled', error = ?, finished_at = ?, worker_token = NULL, updated_at = ? WHERE job_id = ?",
                (
                    "Automatic analysis was cancelled because this sender is now a saved contact."
                    if saved_contact else "Automatic analysis was cancelled because account protection preferences are disabled.",
                    get_ist_time(), get_ist_time(), job_id,
                ),
            )
            connection.commit()
            return
        recipient_id = job["recipient_id"]
        message_data = dict(message)
        message_data["message_number"] = max(
            1,
            int(message_data.get("message_number") or message_data["message_id"])
            - int(message_data.pop("message_number_offset", 0) or 0),
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

    if message_data is None or recipient_id is None:
        return

    try:
        with _lock_message_analysis(message_data["message_id"], recipient_id):
            saved_result, saved_time = _latest_saved_ai_analysis(message_data["message_id"], recipient_id)
            if (
                saved_result is not None
                and not job["force_refresh"]
                and not _analysis_retry_is_due(saved_result, saved_time)
            ):
                llm = saved_result.get("llm_analysis") or {}
                saved_file_analysis = saved_result.get("file_analysis") or {}
                saved_file_security = saved_file_analysis.get("security_analysis") or {}
                saved_file_status = saved_file_analysis.get("analysis_status")
                saved_explanation = str(llm.get("explanation") or "")
                if saved_file_status in {"unsupported", "unsupported_or_corrupt"}:
                    saved_job_status = "unsupported"
                elif saved_file_status == "failed":
                    saved_job_status = "failed"
                elif llm.get("analysis_status") in {"incomplete", "failed"}:
                    saved_job_status = _incomplete_model_job_status(llm)
                elif saved_file_status == "partial":
                    saved_job_status = "partial"
                else:
                    saved_job_status = "completed"
                saved_file_error = (
                    saved_file_analysis.get("error")
                    or saved_file_security.get("message")
                )
                if saved_job_status == "partial":
                    saved_job_error = saved_file_error or (
                        "File inspection was partial. Do not treat this attachment as cleared or safe."
                    )
                elif saved_job_status == "unsupported":
                    saved_job_error = saved_file_error or (
                        "This file format could not be fully inspected. Do not treat it as safe."
                    )
                elif saved_file_status == "failed":
                    saved_job_error = saved_file_error or (
                        "Supported file processing failed. Do not treat this attachment as cleared or safe."
                    )
                elif saved_job_status in {"timeout", "failed"}:
                    saved_job_error = saved_explanation or (
                        "The local AI could not complete this security analysis."
                    )
                else:
                    saved_job_error = None
                _update_persistent_analysis_job(
                    job_id,
                    status=saved_job_status,
                    error=saved_job_error,
                    clear_worker=True,
                )
                return
            _run_receiver_analysis(
                message_data,
                recipient_id,
                sender_status,
                progress_request_id=None,
                force_refresh=bool(job["force_refresh"]),
                persistent_job_id=job_id,
            )
    except Exception:
        logger.exception("Persistent receiver analysis worker failed for job %s", job_id)
        _update_persistent_analysis_job(
            job_id,
            status="failed",
            error="Security analysis could not be completed. Retry the analysis before opening this content.",
            clear_worker=True,
        )
    finally:
        connection = get_connection()
        try:
            connection.execute(
                "UPDATE analysis_jobs SET worker_token = NULL, updated_at = ? WHERE job_id = ? AND worker_token = ?",
                (get_ist_time(), job_id, token),
            )
            connection.commit()
        finally:
            connection.close()


# ============================================================
# PROJECT PATHS
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

UPLOAD_DIR = os.path.join(
    BASE_DIR,
    "uploads"
)

FILES_DIR = os.path.join(
    UPLOAD_DIR,
    "files"
)

IMAGES_DIR = os.path.join(
    UPLOAD_DIR,
    "images"
)

DOCUMENTS_DIR = os.path.join(
    UPLOAD_DIR,
    "documents"
)

REPORTS_DIR = os.path.join(
    BASE_DIR,
    "reports"
)


os.makedirs(FILES_DIR, exist_ok=True)
os.makedirs(IMAGES_DIR, exist_ok=True)
os.makedirs(DOCUMENTS_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)


# ============================================================
# REPORT RETENTION CLEANUP
# ============================================================

def cleanup_expired_reports():
    """
    Permanently delete reports whose 30-day retention period
    has expired.
    """
    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")
        now = get_ist_time()
        affected_recipients = [
            row["recipient_id"]
            for row in connection.execute(
                "SELECT DISTINCT recipient_id FROM reports WHERE expires_at <= ? AND recipient_id IS NOT NULL",
                (now,),
            ).fetchall()
        ]
        cursor = connection.execute(
            """
            DELETE FROM reports
            WHERE expires_at <= ?
            """,
            (now,)
        )

        deleted_count = cursor.rowcount
        for recipient_id in affected_recipients:
            renumber_reports_for_user(connection, recipient_id)
        connection.commit()

        return deleted_count

    finally:
        connection.close()


def _is_retryable_incomplete_analysis(value) -> bool:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return True
    if not isinstance(value, dict):
        return False

    llm_result = value.get("llm_analysis")
    if not isinstance(llm_result, dict):
        return value.get("analysis_status") == "incomplete"
    if llm_result.get("analysis_status") != "incomplete":
        return False
    if "retryable" in llm_result:
        return bool(llm_result["retryable"])

    # Recognize retryable failures saved by older app versions that predate
    # the explicit retryable flag, including the timed-out report currently
    # shown by the UI.
    explanation = str(llm_result.get("explanation", "")).lower()
    return any(
        marker in explanation
        for marker in ("timed out", "unavailable", "connection", "could not be completed")
    )


def _analysis_retry_is_due(analysis_result, analysis_time) -> bool:
    if not _is_retryable_incomplete_analysis(analysis_result):
        return False
    try:
        last_attempt = datetime.strptime(str(analysis_time), "%Y-%m-%d %H:%M:%S")
        current_time = datetime.strptime(get_ist_time(), "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return True
    return (current_time - last_attempt).total_seconds() >= ANALYSIS_RETRY_COOLDOWN_SECONDS


def save_ai_analysis(
    message_id: int,
    sender_id: int,
    recipient_id: int,
    sender_status: str,
    analysis_result: dict,
    connection=None,
    force_refresh: bool = False,
):
    """Save at most one receiver analysis/report per message transactionally."""
    owns_connection = connection is None
    if owns_connection:
        connection = get_connection()

    try:
        # Serialize competing message fetches across threads and processes.
        # They may both finish analysis, but only the first may create a report.
        if not connection.in_transaction:
            connection.execute("BEGIN IMMEDIATE")

        source_message = connection.execute(
            """
            SELECT messages.chat_id
            FROM messages
            WHERE messages.message_id = ? AND messages.sender_id = ?
            """,
            (message_id, sender_id),
        ).fetchone()
        if source_message is not None:
            chat_state = connection.execute(
                """
                SELECT cleared_through_message_id, deleted_through_message_id
                FROM user_chat_state
                WHERE user_id = ? AND chat_id = ?
                """,
                (recipient_id, source_message["chat_id"]),
            ).fetchone()
            cutoff = max(
                chat_state["cleared_through_message_id"] if chat_state else 0,
                (chat_state["deleted_through_message_id"] or 0) if chat_state else 0,
            )
            if message_id <= cutoff:
                if owns_connection:
                    connection.commit()
                return {
                    "message_id": message_id,
                    "sender_id": sender_id,
                    "discarded": True,
                    "reason": "message_hidden_for_recipient",
                }

        existing = connection.execute(
            """
            SELECT analysis_id, analysis_time, analysis_result
            FROM ai_analysis
            WHERE message_id = ? AND recipient_id = ?
            ORDER BY analysis_id DESC
            LIMIT 1
            """,
            (message_id, recipient_id),
        ).fetchone()

        if (
            not force_refresh
            and existing
            and existing["analysis_result"]
            and not _is_retryable_incomplete_analysis(existing["analysis_result"])
        ):
            stored_result = json.loads(existing["analysis_result"])
            stored_result = _normalize_saved_analysis_for_response(stored_result)
            saved_report = connection.execute(
                """
                SELECT report_id
                FROM reports
                WHERE analysis_id = ?
                  AND recipient_id = ?
                  AND sender_status = 'unknown_sender'
                  AND expires_at > ?
                ORDER BY report_id DESC
                LIMIT 1
                """,
                (existing["analysis_id"], recipient_id, get_ist_time()),
            ).fetchone()
            if owns_connection:
                connection.commit()
            return {
                "analysis_id": existing["analysis_id"],
                "report_id": saved_report["report_id"] if saved_report else None,
                "message_id": message_id,
                "sender_id": sender_id,
                "sender_status": sender_status,
                "analysis_time": existing["analysis_time"],
                "already_analyzed": True,
                "confidence_assessment": stored_result["confidence_assessment"],
                **{field: stored_result[field] for field in (
                    "confidence_score", "confidence_method", "confidence_explanation",
                    "confidence_calibration_status", "confidence_components",
                )},
            }

        result = _persist_ai_analysis(
            message_id=message_id,
            sender_id=sender_id,
            recipient_id=recipient_id,
            sender_status=sender_status,
            analysis_result=analysis_result,
            connection=connection,
            existing_analysis_id=(
                existing["analysis_id"] if existing else None
            ),
        )
        if result.get("report_id") is not None:
            ensure_report_summaries(connection, recipient_id, result["report_id"])
        if owns_connection:
            connection.commit()
            realtime_hub.publish((recipient_id,), {
                "type": "report.changed", "message_id": message_id,
                "chat_id": source_message["chat_id"] if source_message else None,
                "report_id": result.get("report_id"), "status": analysis_result.get("analysis_status"),
            })
        return result
    except Exception:
        if owns_connection:
            connection.rollback()
        raise
    finally:
        if owns_connection:
            connection.close()


def _persist_ai_analysis(
    message_id: int,
    sender_id: int,
    recipient_id: int,
    sender_status: str,
    analysis_result: dict,
    connection,
    existing_analysis_id: int | None = None,
):
    llm_result = analysis_result.get("llm_analysis")
    if not isinstance(llm_result, dict):
        llm_result = {}
        analysis_result["llm_analysis"] = llm_result

    assessed_category = (
        llm_result.get("model_threat_category")
        or llm_result.get("threat_category")
    )
    assessed_risk = (
        llm_result.get("model_risk_level")
        or llm_result.get("risk_level")
    )
    pipeline_status = analysis_result.get("analysis_status")
    if not pipeline_status:
        model_status = str(llm_result.get("analysis_status") or "").lower()
        pipeline_status = (
            "completed" if model_status == "complete"
            else "failed" if model_status == "failed"
            else "partial"
        )
        analysis_result["analysis_status"] = pipeline_status

    threat_assessment = create_threat_assessment(
        assessed_category,
        assessed_risk,
        pipeline_status,
        log_analysis=(analysis_result.get("file_analysis") or {}).get("log_analysis"),
        normalized_evidence=(analysis_result.get("cross_verification") or {}).get("normalized_evidence"),
        file_analysis=analysis_result.get("file_analysis"),
    )
    align_model_result_with_assessment(llm_result, threat_assessment)
    model_verification_status = llm_result.get("model_verification_status")
    if model_verification_status not in {"verified", "unavailable", "timed_out", "incomplete"}:
        model_verification_status = (
            "verified" if llm_result.get("analysis_status") == "complete" else "incomplete"
        )
        llm_result["model_verification_status"] = model_verification_status
    analysis_result["threat_assessment"] = threat_assessment
    analysis_result["model_verification_status"] = model_verification_status
    ensure_result_confidence(analysis_result)
    confidence_assessment = analysis_result["confidence_assessment"]
    validate_confidence_assessment(confidence_assessment)
    llm_result["threat_assessment"] = threat_assessment
    llm_result["recommended_action"] = threat_assessment["recommended_action"]
    # Never persist or present a model self-reported confidence value.
    llm_result["confidence"] = None
    llm_result["confidence_status"] = "not_calibrated"

    threat_category = llm_result["threat_category"]
    risk_level = threat_assessment["risk_level"]
    confidence = confidence_assessment["score"]

    explanation = llm_result.get(
        "explanation",
        ""
    )

    evidence_data = analysis_result.get(
        "evidence",
        {}
    )
    if isinstance(evidence_data, dict) and "file_analysis" in evidence_data:
        # The full authoritative file tree is already stored once at the
        # analysis_result top level. Keeping a second copy inside source
        # evidence made reports render the archive narrative twice.
        evidence_data = dict(evidence_data)
        evidence_data.pop("file_analysis", None)
        analysis_result["evidence"] = evidence_data

    analysis_time = get_ist_time()
    message_record = connection.execute(
        """
        SELECT attachment_name, attachment_type, chat_id, message_number
        FROM messages
        WHERE message_id = ? AND sender_id = ?
        """,
        (message_id, sender_id),
    ).fetchone()
    message_number_offset = 0
    if message_record:
        message_state = connection.execute(
            """
            SELECT message_number_offset FROM user_chat_state
            WHERE user_id = ? AND chat_id = ?
            """,
            (recipient_id, message_record["chat_id"]),
        ).fetchone()
        message_number_offset = message_state["message_number_offset"] if message_state else 0
    file_analysis = analysis_result.get("file_analysis") or {}
    file_info = file_analysis.get("file_info") or {}
    _annotate_recursive_file_tree(
        file_analysis,
        message_id,
        message_record["attachment_name"] if message_record else file_info.get("filename"),
    )
    security_details = file_analysis.get("security_analysis") or {}
    processing_stages = list(analysis_result.get("processing_stages") or [])
    persistence_stage = {
        "id": "report_persistence",
        "label": "Persisting the receiver security report",
        "status": "completed",
    }
    existing_persistence_stage = next(
        (stage for stage in processing_stages if stage.get("id") == "report_persistence"),
        None,
    )
    if existing_persistence_stage is None:
        processing_stages.append(persistence_stage)
    else:
        existing_persistence_stage.update(persistence_stage)
    analysis_result["processing_stages"] = processing_stages
    analysis_result["stages_completed"] = list(dict.fromkeys(
        (analysis_result.get("stages_completed") or []) + ["report_persistence"]
    ))
    analysis_result["stages_skipped"] = analysis_result.get("stages_skipped", [])
    active_budget = current_analysis_budget()
    if active_budget is not None:
        analysis_result["analysis_budget"] = active_budget.snapshot()
        analysis_result["analysis_budget"]["scope"] = "complete_receiver_analysis"
    analysis_result["report_metadata"] = {
        "message_id": message_id,
        "message_number": max(
            1,
            (message_record["message_number"] - message_number_offset)
            if message_record else 1,
        ),
        "analysis_id": existing_analysis_id,
        "sender_id": sender_id,
        "receiver_id": recipient_id,
        "analysis_time": analysis_time,
        "sender_status": sender_status,
        "attachment_message_id": message_id if message_record and message_record["attachment_name"] else None,
        "filename": message_record["attachment_name"] if message_record else file_info.get("filename"),
        "declared_mime_type": message_record["attachment_type"] if message_record else file_info.get("declared_mime_type"),
        "effective_mime_type": file_info.get("mime_type"),
        "signature_mime_type": file_info.get("detected_mime_type"),
        "mime_normalization": file_info.get("mime_normalization"),
        "mime_mismatch": file_info.get("mime_mismatch", False),
        "declared_mime_mismatch": file_info.get("declared_mime_mismatch", False),
        "detected_file_type": file_info.get("detected_type"),
        "file_size_bytes": file_info.get("size_bytes"),
        "sha256": file_info.get("sha256"),
        "processing_status": analysis_result.get("analysis_status", "partial"),
        "model_name": MODEL_NAME,
        "model_verification_status": model_verification_status,
        "threat_category": threat_category,
        "threat_category_scope": "final_assessment",
        "model_threat_category": llm_result.get("model_threat_category"),
        "model_risk_level": llm_result.get("model_risk_level"),
        "risk_level": risk_level,
        "confidence": confidence,
        "confidence_status": confidence_assessment["status"],
        "confidence_calibration_status": confidence_assessment["calibration_status"],
        "confidence_display": confidence_assessment["display"],
        "confidence_method": confidence_assessment["method"],
        "confidence_explanation": confidence_assessment["explanation"],
        "confidence_assessment": confidence_assessment,
        "threat_assessment": threat_assessment,
        "analysis_budget": analysis_result.get("analysis_budget"),
        "persistence_status": "completed",
        "extracted_urls": analysis_result.get("evidence", {}).get("detected_urls", []),
        "deterministic_findings": analysis_result.get("deterministic_findings", []),
        "finding_count": (analysis_result.get("cross_verification") or {}).get("finding_count"),
        "finding_count_definition": (analysis_result.get("cross_verification") or {}).get("finding_count_definition"),
        "llm_findings": llm_result.get("evidence", []),
        "cross_verification": analysis_result.get("cross_verification", {}),
        "processing_errors": analysis_result.get("processing_errors", []),
        "processing_warnings": analysis_result.get("processing_warnings", []),
        "analysis_limitations": analysis_result.get("analysis_limitations", []),
        "recommended_action": llm_result.get("recommended_action", ""),
        "stages": processing_stages,
        "stages_completed": analysis_result["stages_completed"],
        "stages_skipped": analysis_result["stages_skipped"],
        "extension_mismatch": file_info.get("extension_mismatch", False),
        "mime_mismatch": file_info.get("mime_mismatch", False),
        "security_indicators": security_details.get("suspicious_indicators", []),
    }

    ensure_result_confidence(analysis_result)
    validate_confidence_assessment(analysis_result["confidence_assessment"])
    confidence_assessment = analysis_result["confidence_assessment"]
    confidence = confidence_assessment["score"]
    confidence_fields = (
        analysis_result["confidence_score"], analysis_result["confidence_method"],
        analysis_result["confidence_explanation"], analysis_result["confidence_calibration_status"],
        json.dumps(analysis_result["confidence_components"], ensure_ascii=False, allow_nan=False),
    )
    evidence = json.dumps(
        evidence_data,
        ensure_ascii=False
    )
    complete_analysis = json.dumps(
        analysis_result,
        ensure_ascii=False
    )

    if existing_analysis_id is not None:
        analysis_id = existing_analysis_id
        connection.execute(
            """
            UPDATE ai_analysis
            SET analysis_time = ?, threat_category = ?, risk_level = ?,
                confidence = ?, explanation = ?, analysis_result = ?,
                confidence_score = ?, confidence_method = ?, confidence_explanation = ?,
                confidence_calibration_status = ?, confidence_components = ?
            WHERE analysis_id = ? AND message_id = ? AND recipient_id = ?
            """,
            (
                analysis_time,
                threat_category,
                risk_level,
                confidence,
                explanation,
                complete_analysis,
                *confidence_fields,
                analysis_id,
                message_id,
                recipient_id,
            ),
        )
    else:
        cursor = connection.execute(
            """
            INSERT INTO ai_analysis
            (
                message_id,
                recipient_id,
                analysis_time,
                threat_category,
                risk_level,
                confidence,
                explanation,
                analysis_result,
                confidence_score, confidence_method, confidence_explanation,
                confidence_calibration_status, confidence_components
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                message_id,
                recipient_id,
                analysis_time,
                threat_category,
                risk_level,
                confidence,
                explanation,
                complete_analysis,
                *confidence_fields,
            )
        )
        analysis_id = cursor.lastrowid

    analysis_result["report_metadata"]["analysis_id"] = analysis_id
    complete_analysis = json.dumps(analysis_result, ensure_ascii=False)
    connection.execute(
        "UPDATE ai_analysis SET analysis_result = ? WHERE analysis_id = ? AND recipient_id = ?",
        (complete_analysis, analysis_id, recipient_id),
    )

    # --------------------------------------------------------
    # Save report information
    # --------------------------------------------------------

    analysis_datetime = datetime.strptime(
        analysis_time,
        "%Y-%m-%d %H:%M:%S"
    )

    analysis_date = analysis_datetime.strftime("%Y-%m-%d")
    analysis_time_text = analysis_datetime.strftime("%H:%M:%S")

    # Collect the content that was actually analyzed.
    content_analyzed = analysis_result.get(
        "content_analyzed",
        ""
    )

    if not content_analyzed:
        content_parts = []

        if evidence_data.get("message_text"):
            content_parts.append(
                evidence_data.get("message_text")
            )

        if evidence_data.get("image_text"):
            content_parts.append(
                evidence_data.get("image_text")
            )

        if evidence_data.get("pdf_text"):
            content_parts.append(
                evidence_data.get("pdf_text")
            )

        if evidence_data.get("document_text"):
            content_parts.append(
                evidence_data.get("document_text")
            )

        if evidence_data.get("spreadsheet_text"):
            content_parts.append(
                evidence_data.get("spreadsheet_text")
            )

        if evidence_data.get("presentation_text"):
            content_parts.append(
                evidence_data.get("presentation_text")
            )

        content_analyzed = "\n\n".join(
            str(part)
            for part in content_parts
            if part
        )

    # Reports are retained for 30 days from the analysis time.
    expires_at = (
        analysis_datetime + timedelta(days=REPORT_RETENTION_DAYS)
    ).strftime("%Y-%m-%d %H:%M:%S")

    if existing_analysis_id is not None:
        # Refresh legacy analysis rows in place without recreating a report the
        # recipient may have explicitly deleted.
        connection.execute(
            """
            UPDATE reports
            SET sender_id = ?, sender_status = ?, analysis_date = ?,
                analysis_time = ?, content_analyzed = ?, threat_category = ?,
                risk_level = ?, evidence = ?, explanation = ?, analysis_result = ?,
                confidence_score = ?, confidence_method = ?, confidence_explanation = ?,
                confidence_calibration_status = ?, confidence_components = ?
            WHERE analysis_id = ? AND recipient_id = ?
            """,
            (
                sender_id,
                sender_status,
                analysis_date,
                analysis_time_text,
                content_analyzed,
                threat_category,
                risk_level,
                evidence,
                explanation,
                complete_analysis,
                *confidence_fields,
                analysis_id,
                recipient_id,
            ),
        )
    else:
        connection.execute(
            "DELETE FROM reports WHERE recipient_id = ? AND expires_at <= ?",
            (recipient_id, get_ist_time()),
        )
        renumber_reports_for_user(connection, recipient_id)
        next_report_number = connection.execute(
            "SELECT COALESCE(MAX(report_number), 0) + 1 AS next_number FROM reports WHERE recipient_id = ?",
            (recipient_id,),
        ).fetchone()["next_number"]
        connection.execute(
            """
            INSERT INTO reports
            (
                report_number,
                analysis_id,
                sender_id,
                recipient_id,
                sender_status,
                analysis_date,
                analysis_time,
                content_analyzed,
                threat_category,
                risk_level,
                evidence,
                explanation,
                expires_at,
                analysis_result,
                confidence_score, confidence_method, confidence_explanation,
                confidence_calibration_status, confidence_components
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_report_number,
                analysis_id,
                sender_id,
                recipient_id,
                sender_status,
                analysis_date,
                analysis_time_text,
                content_analyzed,
                threat_category,
                risk_level,
                evidence,
                explanation,
                expires_at,
                complete_analysis,
                *confidence_fields,
            )
        )

    saved_report = connection.execute(
        """
        SELECT report_id
        FROM reports
        WHERE analysis_id = ?
          AND recipient_id = ?
          AND sender_status = 'unknown_sender'
          AND expires_at > ?
        ORDER BY report_id DESC
        LIMIT 1
        """,
        (analysis_id, recipient_id, get_ist_time()),
    ).fetchone()

    return {
        "analysis_id": analysis_id,
        "report_id": saved_report["report_id"] if saved_report else None,
        "message_id": message_id,
        "sender_id": sender_id,
        "sender_status": sender_status,
        "analysis_time": analysis_time,
        "threat_category": threat_category,
        "risk_level": risk_level,
        "confidence": confidence,
        "confidence_score": confidence,
        "confidence_method": analysis_result["confidence_method"],
        "confidence_explanation": analysis_result["confidence_explanation"],
        "confidence_calibration_status": analysis_result["confidence_calibration_status"],
        "confidence_components": analysis_result["confidence_components"],
        "confidence_assessment": confidence_assessment,
        "evidence": evidence,
        "explanation": explanation
    }


def _latest_saved_ai_analysis(message_id: int, recipient_id: int):
    connection = get_connection()
    try:
        row = connection.execute(
            """
            SELECT analysis_id, analysis_time, analysis_result
            FROM ai_analysis
            WHERE message_id = ? AND recipient_id = ?
            ORDER BY analysis_id DESC
            LIMIT 1
            """,
            (message_id, recipient_id),
        ).fetchone()
        if row is None or not row["analysis_result"]:
            return None, None
        try:
            analysis_result = json.loads(row["analysis_result"])
        except (TypeError, json.JSONDecodeError):
            return None, row["analysis_time"]

        if isinstance(analysis_result, dict):
            saved_report = connection.execute(
                """
                SELECT report_id
                FROM reports
                WHERE analysis_id = ?
                  AND recipient_id = ?
                  AND sender_status = 'unknown_sender'
                  AND expires_at > ?
                ORDER BY report_id DESC
                LIMIT 1
                """,
                (row["analysis_id"], recipient_id, get_ist_time()),
            ).fetchone()
            analysis_result["analysis_id"] = row["analysis_id"]
            analysis_result["report_id"] = saved_report["report_id"] if saved_report else None
        return analysis_result, row["analysis_time"]
    finally:
        connection.close()


def _incomplete_model_job_status(llm_result: dict) -> str:
    """Use structured failure state before interpreting legacy explanation text."""
    verification = llm_result.get("model_verification_status")
    failure_reason = llm_result.get("model_failure_reason")
    if verification == "timed_out" or failure_reason in {"timed_out", "analysis_deadline"}:
        return "timeout"
    if verification in {"verified", "unavailable"} or failure_reason:
        return "failed"
    explanation = str(llm_result.get("explanation") or "").lower()
    return "timeout" if "timed out" in explanation or "timeout" in explanation else "failed"


def _saved_analysis_processing_status(value) -> str:
    """Read completeness from a saved snapshot independently of its verdict."""
    if not isinstance(value, dict):
        return "failed"
    file_analysis = value.get("file_analysis")
    file_analysis = file_analysis if isinstance(file_analysis, dict) else {}
    llm = value.get("llm_analysis")
    llm = llm if isinstance(llm, dict) else {}
    raw_status = value.get("analysis_status")
    raw_status = raw_status if isinstance(raw_status, str) else None
    file_status = file_analysis.get("analysis_status")
    file_status = file_status if isinstance(file_status, str) else None
    llm_status = llm.get("analysis_status")
    llm_status = llm_status if isinstance(llm_status, str) else None
    if file_status in {"unsupported", "unsupported_or_corrupt"} or raw_status == "unsupported":
        return "unsupported"
    if raw_status in {"failed", "incomplete", "timeout"} or file_status == "failed" or llm_status in {"failed", "incomplete"}:
        return "failed"
    if raw_status == "completed_with_warnings" and is_completed_document_inspection(value):
        return "completed"
    if raw_status in {"partial", "completed_with_warnings"} or file_status == "partial":
        return "partial"
    return "completed" if raw_status in {"complete", "completed"} else "failed"


def _normalize_saved_analysis_for_response(value):
    """Normalize legacy verdicts and confidence without rewriting stored history."""
    if not isinstance(value, dict):
        return value
    assessment = value.get("threat_assessment")
    if (
        isinstance(assessment, dict)
        and assessment.get("outcome") == "No Threat Detected"
        and _saved_analysis_processing_status(value) != "completed"
    ):
        # Preserve the stored history, but never expose an incomplete legacy
        # snapshot as cleared. Confirmed threat verdicts remain unchanged.
        assessment = create_threat_assessment("Unknown", "Undetermined", "incomplete")
        value["threat_assessment"] = assessment
    llm_result = value.get("llm_analysis")
    # Startup migrations cannot cover every historic confidence method or
    # records imported after startup. Apply the current confidence policy to
    # every response, including settled safe/threat verdicts below.
    metadata = value.get("report_metadata")
    if not isinstance(metadata, dict):
        metadata = {}
        value["report_metadata"] = metadata
    historical = is_historical_confidence(value)
    ensure_result_confidence(value, historical=historical)
    confidence = value["confidence_assessment"]
    validate_confidence_assessment(confidence)
    if isinstance(llm_result, dict):
        llm_result["confidence"] = None
        llm_result["confidence_status"] = "not_calibrated"
    metadata.update({
        "confidence": confidence["score"],
        "confidence_score": confidence["score"],
        "confidence_status": confidence["status"],
        "confidence_calibration_status": confidence["calibration_status"],
        "confidence_display": confidence["display"],
        "confidence_method": confidence["method"],
        "confidence_explanation": confidence["explanation"],
        "confidence_assessment": confidence,
    })
    value["report_metadata"] = metadata
    if (
        not isinstance(assessment, dict)
        or assessment.get("outcome") != "Unable to Determine"
        or not isinstance(llm_result, dict)
    ):
        return value

    model_category, model_risk = align_model_result_with_assessment(
        llm_result,
        assessment,
    )
    llm_result["threat_assessment"] = assessment
    llm_result["recommended_action"] = assessment.get(
        "recommended_action",
        "Cannot Determine Safely",
    )
    metadata.update({
        "threat_category": llm_result["threat_category"],
        "risk_level": assessment.get("risk_level", "Undetermined"),
        "recommended_action": llm_result["recommended_action"],
        "threat_category_scope": "final_assessment",
    })
    if model_category != llm_result["threat_category"]:
        metadata["model_threat_category"] = model_category
    if model_risk != assessment.get("risk_level"):
        metadata["model_risk_level"] = model_risk
    value["report_metadata"] = metadata
    return value


def _annotate_recursive_file_tree(file_analysis: dict | None, original_upload_id: int, filename: str | None):
    """Attach stable parent/child IDs and safe display names to archive records."""
    if not isinstance(file_analysis, dict):
        return

    upload_key = str(original_upload_id)

    def stable_id(parent_id: str, relative_path: str, digest: str | None) -> str:
        material = f"securechat-file-item-v1|{upload_key}|{parent_id}|{relative_path}|{digest or ''}"
        return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:32]

    def display_name(value: object) -> str:
        raw = str(value or "").replace("\\", "/")
        basename = PurePosixPath(raw).name
        cleaned = "".join(character for character in basename if ord(character) >= 32 and ord(character) != 127)
        return cleaned.strip() or "Unknown file"

    root_info = file_analysis.get("file_info")
    root_info = root_info if isinstance(root_info, dict) else {}
    root_name = filename or root_info.get("filename") or "Uploaded file"
    root_digest = root_info.get("sha256")
    root_id = stable_id("upload", "", str(root_digest or ""))
    file_analysis.update({
        "original_upload_id": original_upload_id,
        "item_id": root_id,
        "parent_item_id": None,
        "original_filename": str(root_name),
        "display_filename": display_name(root_name),
        "relative_archive_path": "",
        "detected_type": root_info.get("detected_type"),
        "analyzer_used": (file_analysis.get("security_analysis") or {}).get("analysis_type"),
        "processing_status": file_analysis.get("analysis_status"),
    })

    def annotate_members(parent: dict, parent_id: str, parent_path: str) -> None:
        parent_security = parent.get("security_analysis")
        if not isinstance(parent_security, dict):
            return
        members = parent_security.get("members_analyzed")
        if not isinstance(members, list):
            return
        path_occurrences: dict[str, int] = {}
        for record in members:
            if not isinstance(record, dict) or record.get("analysis_status") == "directory":
                continue
            original_name = str(record.get("filename") or "Unknown file")
            relative_piece = original_name.replace("\\", "/").lstrip("/")
            relative_path = "/".join(part for part in (parent_path, relative_piece) if part)
            info = record.get("file_info")
            info = info if isinstance(info, dict) else {}
            digest = info.get("sha256")
            path_occurrences[relative_path] = path_occurrences.get(relative_path, 0) + 1
            occurrence = path_occurrences[relative_path]
            identity_path = f"{relative_path}#occurrence={occurrence}"
            item_id = stable_id(parent_id, identity_path, str(digest or ""))
            nested_security = record.get("security_analysis")
            nested_security = nested_security if isinstance(nested_security, dict) else {}
            indicators = nested_security.get("suspicious_indicators")
            indicators = indicators if isinstance(indicators, list) else []
            evidence_references = []
            for indicator in indicators:
                text = str(indicator.get("indicator") or "") if isinstance(indicator, dict) else str(indicator)
                if not text:
                    continue
                evidence_references.append({
                    "evidence_id": hashlib.sha256(
                        f"{item_id}|{text}".encode("utf-8", errors="replace")
                    ).hexdigest()[:32],
                    "type": "static_file_indicator",
                    "indicator": text,
                })
            record.update({
                "original_upload_id": original_upload_id,
                "item_id": item_id,
                "parent_item_id": parent_id,
                "original_filename": original_name,
                "display_filename": display_name(original_name),
                "relative_archive_path": relative_path,
                "duplicate_occurrence": occurrence,
                "detected_type": info.get("detected_type"),
                "analyzer_used": nested_security.get("analysis_type"),
                "processing_status": record.get("analysis_status"),
                "evidence_references": evidence_references,
            })
            annotate_members(record, item_id, relative_path)

    annotate_members(file_analysis, root_id, "")


def _receiver_analysis_budget(function):
    @wraps(function)
    def wrapped(message_data: dict, *args, **kwargs):
        filename = message_data.get("attachment_name") or message_data.get("attachment_path") or ""
        with use_analysis_budget(filename):
            return function(message_data, *args, **kwargs)
    return wrapped


@_receiver_analysis_budget
def _run_receiver_analysis(
    message_data: dict,
    recipient_id: int,
    sender_status: str,
    progress_request_id: str | None,
    force_refresh: bool = False,
    persistent_job_id: str | None = None,
) -> dict:
    message_id = message_data["message_id"]
    file_path = message_data.get("attachment_path") or ""
    progress_job = _create_analysis_progress_job(
        progress_request_id,
        message_id,
        file_path,
        message_number=message_data.get("message_number"),
    ) or (
        _load_persistent_analysis_job(persistent_job_id)
        if persistent_job_id
        else None
    )
    active_stage_id: str | None = None
    analysis_job_acquired = False

    def report_stage(stage_id: str, label: str, stage_status: str) -> None:
        nonlocal active_stage_id
        if stage_status in {"running", "waiting"}:
            active_stage_id = stage_id
        elif stage_status in {"completed", "warning", "failed", "skipped"} and active_stage_id == stage_id:
            active_stage_id = None
        _update_analysis_progress_job(
            progress_request_id,
            progress_job["job_id"] if progress_job else None,
            stage_id=stage_id,
            stage_label=label,
            stage_status=stage_status,
        )
        if persistent_job_id:
            _update_persistent_analysis_job(
                persistent_job_id,
                stage_id=stage_id,
                stage_label=label,
                stage_status=stage_status,
            )

    try:
        remaining = remaining_analysis_seconds()
        queue_timeout = 30 if remaining is None else min(30, remaining)
        analysis_job_acquired = (
            queue_timeout > 0
            and _analysis_job_semaphore.acquire(timeout=queue_timeout)
        )
        if not analysis_job_acquired:
            raise AnalysisBudgetExceeded(
                "Analysis could not acquire a worker slot before its bounded wait expired."
            )
        # Eligibility can change while this job waits for a worker/model slot.
        # Recheck immediately before inspecting any sender content.
        eligibility_connection = get_connection()
        try:
            contact_now = eligibility_connection.execute(
                "SELECT 1 FROM contacts WHERE user_id = ? AND contact_user_id = ?",
                (recipient_id, message_data["sender_id"]),
            ).fetchone()
            persistent_state = eligibility_connection.execute(
                "SELECT status FROM analysis_jobs WHERE job_id = ?", (persistent_job_id,),
            ).fetchone() if persistent_job_id else None
            analysis_cancelled = bool(
                contact_now
                or (persistent_state and persistent_state["status"] in {"cancelled", "deleted"})
                or (not force_refresh and not _automatic_analysis_enabled(eligibility_connection, recipient_id))
            )
        finally:
            eligibility_connection.close()
        if analysis_cancelled:
            detail = "Analysis cancelled because sender eligibility or account protection preferences changed."
            if persistent_job_id:
                _update_persistent_analysis_job(persistent_job_id, status="cancelled", error=detail, clear_worker=True)
            _update_analysis_progress(progress_request_id, status="cancelled", phase="cancelled", message=detail)
            return {"analysis_status": "cancelled", "llm_analysis": {"analysis_status": "incomplete", "explanation": detail}}
        if persistent_job_id:
            _update_persistent_analysis_job(
                persistent_job_id,
                status="running",
            )

        ai_result = run_security_analysis(
            message_text=message_data.get("message_text") or "",
            file_path=file_path,
            url=message_data.get("url") or "",
            progress_callback=report_stage if progress_job else None,
            display_filename=message_data.get("attachment_name"),
        )

        file_status = (ai_result.get("file_analysis") or {}).get("analysis_status")
        llm_result = ai_result.get("llm_analysis", {})
        unsupported_file = file_status in {"unsupported", "unsupported_or_corrupt"}
        failed_file = file_status == "failed"
        partial_file = file_status == "partial"
        validation_result = ai_result.get("consistency_check")
        validation_failed = (
            isinstance(validation_result, dict)
            and validation_result.get("is_consistent") is False
        ) or "Analysis validation failed:" in str(
            llm_result.get("explanation", "") if isinstance(llm_result, dict) else ""
        )
        llm_stage_failed = (
            isinstance(llm_result, dict)
            and llm_result.get("analysis_status") == "incomplete"
            and not validation_failed
        )
        if unsupported_file or failed_file or partial_file:
            if not isinstance(llm_result, dict):
                llm_result = {}
                ai_result["llm_analysis"] = llm_result
            # Keep the local-model status independent from file inspection.
            # The persisted pipeline status and file details carry this limitation.
        incomplete_result = llm_result.get("analysis_status") == "incomplete"

        # A successful pipeline return is the completion boundary for
        # implementations that do not emit progress hooks.
        if progress_job:
            for stage in progress_job["stages"]:
                if stage["id"] == "report_persistence":
                    # Persistence has its own completion boundary below; a
                    # successful pipeline return has not saved a report yet.
                    continue
                if stage["status"] == "pending":
                    if (unsupported_file or failed_file or partial_file) and stage["id"] == "file_inspection":
                        report_stage(
                            stage["id"],
                            stage["label"],
                            "warning" if partial_file else "failed",
                        )
                    elif llm_stage_failed and stage["id"] == "local_llm_analysis":
                        report_stage(stage["id"], stage["label"], "failed")
                    elif validation_failed and stage["id"] == "consistency_validation":
                        report_stage(stage["id"], stage["label"], "failed")
                    else:
                        report_stage(stage["id"], stage["label"], "completed")

        report_stage("report_persistence", "Saving security report", "running")

        save_result = save_ai_analysis(
            message_id=message_id,
            sender_id=message_data["sender_id"],
            recipient_id=recipient_id,
            sender_status=sender_status,
            analysis_result=ai_result,
            force_refresh=force_refresh,
        )
        if save_result.get("analysis_id") is not None:
            ai_result["analysis_id"] = save_result["analysis_id"]
            ai_result["report_id"] = save_result.get("report_id")

        job_status = "completed"
        progress_error = None
        if save_result.get("discarded"):
            job_status = "cancelled"
            progress_error = "Analysis was cancelled because this message was cleared from the conversation."
        elif unsupported_file:
            job_status = "unsupported"
            progress_error = "This file format could not be fully inspected. Do not treat it as safe."
        elif failed_file:
            job_status = "failed"
            file_analysis = ai_result.get("file_analysis") or {}
            file_security = file_analysis.get("security_analysis") or {}
            progress_error = (
                file_analysis.get("error")
                or file_security.get("message")
                or "Supported file processing failed. Do not treat this attachment as cleared or safe."
            )
        elif incomplete_result:
            explanation = llm_result.get("explanation") or "The local AI could not complete this security analysis."
            progress_error = explanation
            job_status = _incomplete_model_job_status(llm_result)
        elif partial_file:
            file_message = (ai_result.get("file_analysis") or {}).get("error")
            progress_error = file_message or "File inspection was partial. Do not treat this attachment as cleared or safe."
            job_status = "partial"

        if progress_job:
            _update_analysis_progress_job(
                progress_request_id,
                progress_job["job_id"],
                stage_id="report_persistence",
                stage_label="Saving security report",
                stage_status="failed" if save_result.get("discarded") else "completed",
                status=job_status,
                error=progress_error,
            )
        if persistent_job_id:
            _update_persistent_analysis_job(
                persistent_job_id,
                stage_id="report_persistence",
                stage_label="Saving security report",
                stage_status="failed" if save_result.get("discarded") else "completed",
                status=job_status,
                error=progress_error,
                clear_worker=True,
            )
        if save_result.get("already_analyzed"):
            saved_result, _ = _latest_saved_ai_analysis(message_id, recipient_id)
            if saved_result is not None:
                saved_result["analysis_id"] = save_result.get("analysis_id")
                saved_result["report_id"] = save_result.get("report_id")
                return saved_result
        return ai_result
    except Exception as analysis_error:
        failed_stage = active_stage_id or "report_persistence"
        failed_label = next(
            (stage["label"] for stage in (progress_job or {}).get("stages", []) if stage["id"] == failed_stage),
            "Analysis stage",
        )
        if progress_job:
            _update_analysis_progress_job(
                progress_request_id,
                progress_job["job_id"],
                stage_id=failed_stage,
                stage_label=failed_label,
                stage_status="failed",
                status="failed",
                error="Security analysis could not be completed. Retry the analysis before opening this attachment.",
            )
        if persistent_job_id:
            _update_persistent_analysis_job(
                persistent_job_id,
                stage_id=failed_stage,
                stage_label=failed_label,
                stage_status="failed",
                status="failed",
                error="Security analysis could not be completed. Retry the analysis before opening this attachment.",
                clear_worker=True,
            )
        logger.exception("Receiver-side message analysis failed for message %s", message_id)
        if progress_job:
            failure_stages = [dict(stage) for stage in progress_job["stages"]]
        else:
            failure_stages = analysis_stage_definitions(file_path)
            failure_stages.append({
                "id": "report_persistence",
                "label": "Saving security report",
                "status": "pending",
            })
        for stage in failure_stages:
            if stage["id"] == failed_stage:
                stage["status"] = "failed"
            elif stage.get("status", "pending") in {"pending", "running"}:
                stage["status"] = "skipped"
        completed_stage_ids = [
            stage["id"] for stage in failure_stages if stage.get("status") == "completed"
        ]
        skipped_stage_ids = [
            stage["id"] for stage in failure_stages if stage.get("status") == "skipped"
        ]
        failure_result = {
            "analysis_status": "failed",
            "processing_stages": failure_stages,
            "stages_completed": completed_stage_ids,
            "stages_skipped": skipped_stage_ids,
            "processing_errors": [
                "The analysis pipeline raised an unexpected error; see server logs."
            ],
            "processing_warnings": [],
            "analysis_limitations": [
                "The analysis stopped before a complete assessment was available."
            ],
            "deterministic_findings": [],
            "file_analysis": None,
            "evidence": {
                "message_text": message_data.get("message_text") or "",
                "detected_urls": [],
                "url_analysis": [],
            },
            "cross_verification": {},
            "llm_analysis": {
                "threat_category": "Unknown",
                "risk_level": "Unknown",
                "confidence": None,
                "confidence_status": "not_calibrated",
                "analysis_status": "incomplete",
                "retryable": True,
                "evidence": [],
                "explanation": (
                    "Security analysis failed before a complete assessment was available. "
                    "Do not treat this message or attachment as cleared or safe."
                ),
                "recommended_action": (
                    "Retry the security analysis. Do not open or execute an unverified attachment."
                ),
                "technical_error": (
                    f"{type(analysis_error).__name__}: {analysis_error}"[:500]
                ),
            },
            "consistency_check": {
                "is_consistent": False,
                "warnings": ["The analysis pipeline did not complete."],
                "checks": [],
            },
        }
        failure_result["threat_assessment"] = create_threat_assessment("Unknown", "Undetermined", "failed")
        ensure_result_confidence(failure_result)
        if force_refresh:
            # A failed retry must not replace previously saved rule findings or
            # completed model chunks with the empty failure placeholder above.
            # The failed job/progress state already records this attempt; retain
            # the previous report snapshot and its ID/retention deadline exactly.
            try:
                previous_result, _ = _latest_saved_ai_analysis(message_id, recipient_id)
            except Exception:
                previous_result = None
                logger.exception("Could not load the saved analysis after a failed retry for message %s", message_id)
            if previous_result is not None:
                preserved_result = copy.deepcopy(previous_result)
                preserved_result["refresh_attempt"] = {
                    "status": "failed",
                    "failed_stage": failed_stage,
                    "error": "The retry could not complete. The previously saved analysis has been preserved.",
                    "error_type": type(analysis_error).__name__,
                    "attempted_at": get_ist_time(),
                    "preserved_previous_result": True,
                }
                return preserved_result
        try:
            save_ai_analysis(
                message_id=message_id,
                sender_id=message_data["sender_id"],
                recipient_id=recipient_id,
                sender_status=sender_status,
                analysis_result=failure_result,
                force_refresh=force_refresh,
            )
        except Exception:
            logger.exception(
                "Failed to persist incomplete receiver analysis for message %s",
                message_id,
            )
            failure_result["analysis_status"] = "failed"
            failure_result["processing_errors"].append(
                "The security report could not be persisted."
            )
            failure_result["analysis_limitations"].append(
                "Report persistence failed; this result is available only for the current response."
            )
            failure_result["processing_stages"].append({
                "id": "report_persistence",
                "label": "Persisting the receiver security report",
                "status": "failed",
            })
            failure_result["report_metadata"] = {
                "message_id": message_id,
                "sender_id": message_data["sender_id"],
                "receiver_id": recipient_id,
                "processing_status": "failed",
                "persistence_status": "failed",
                "error": "The security report could not be persisted.",
                "confidence_assessment": failure_result["confidence_assessment"],
                "confidence_display": failure_result["confidence_assessment"]["display"],
                "confidence_explanation": failure_result["confidence_assessment"]["explanation"],
            }
        ensure_result_confidence(failure_result)
        return failure_result
    finally:
        if analysis_job_acquired:
            _analysis_job_semaphore.release()


# ============================================================
# FASTAPI APPLICATION
# ============================================================

app = FastAPI(
    title="Multimodal AI-LLM Secure Messaging",
    description=(
        "AI-powered secure messaging backend "
        "with unknown-sender threat detection."
    ),
    version="1.0.0"
)


# ============================================================
# CORS CONFIGURATION
# ============================================================
# Allow the local React/Vite frontend to communicate with the
# FastAPI backend during development.
#
# Frontend:
#   http://localhost:5173
#   http://127.0.0.1:5173
#
# Backend:
#   http://127.0.0.1:8000
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.websocket("/ws/messages")
async def websocket_messages(websocket: WebSocket):
    await messaging_socket(websocket)


# ============================================================
# ANALYSIS JOB RECOVERY ON STARTUP
# ============================================================

@app.on_event("startup")
async def recover_persistent_analysis_jobs_on_startup():
    # Initialize only after the app's configured database path is selected.
    # Importing this module in tests or tooling must not migrate the live DB.
    await asyncio.to_thread(initialize_database)
    await asyncio.to_thread(_recover_and_schedule_analysis_jobs)


@app.on_event("shutdown")
async def pause_analysis_job_submissions_on_shutdown():
    global _analysis_worker_ready
    _analysis_worker_ready = False


# ============================================================
# REPORT RETENTION CLEANUP ON STARTUP
# ============================================================

@app.on_event("startup")
async def cleanup_expired_reports_on_startup():
    """
    Remove expired reports at startup and keep retention cleanup running.
    """
    global _report_retention_cleanup_task
    await asyncio.to_thread(cleanup_expired_reports)
    if (
        _report_retention_cleanup_task is None
        or _report_retention_cleanup_task.done()
    ):
        _report_retention_cleanup_task = asyncio.create_task(
            _run_periodic_report_retention_cleanup(),
            name="securechat-report-retention-cleanup",
        )


async def _run_periodic_report_retention_cleanup():
    while True:
        await asyncio.sleep(REPORT_RETENTION_CLEANUP_INTERVAL_SECONDS)
        try:
            await asyncio.to_thread(cleanup_expired_reports)
        except Exception:
            logger.exception("Scheduled report retention cleanup failed")


@app.on_event("shutdown")
async def stop_report_retention_cleanup():
    global _report_retention_cleanup_task
    task = _report_retention_cleanup_task
    _report_retention_cleanup_task = None
    if task is None:
        return
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


# ============================================================
# REQUEST MODELS
# ============================================================

# Python integers can exceed SQLite's signed 64-bit IDs. Reject such input
# before opening a connection rather than returning a database overflow/500.
MAX_SQLITE_ID = 9223372036854775807
DatabaseId = Annotated[int, Field(gt=0, le=MAX_SQLITE_ID)]

class RegisterRequest(BaseModel):

    name: str = ""
    username: str
    password: str = Field(min_length=8)

    @field_validator("password")
    @classmethod
    def password_must_fit_bcrypt(cls, value: str) -> str:
        try:
            encoded_length = len(value.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise ValueError("Password must be valid UTF-8 text") from error
        if encoded_length > 72:
            raise ValueError("Password must be at most 72 UTF-8 bytes")
        return value


class LoginRequest(BaseModel):

    username: str
    password: str


class ContactRequest(BaseModel):

    user_id: DatabaseId
    contact_user_id: DatabaseId


class ChatRequest(BaseModel):

    user1_id: DatabaseId
    user2_id: DatabaseId


class MessageRequest(BaseModel):

    chat_id: DatabaseId
    sender_id: DatabaseId
    recipient_id: DatabaseId
    message_text: str
    client_message_id: str | None = None

    @field_validator("client_message_id")
    @classmethod
    def normalize_client_message_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(uuid.UUID(value))
        except (ValueError, AttributeError) as error:
            raise ValueError("client_message_id must be a UUID") from error


class ChatReadRequest(BaseModel):

    through_message_id: int | None = Field(default=None, le=MAX_SQLITE_ID)


class DeleteAccountRequest(BaseModel):

    password: str


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def is_saved_contact(
    recipient_id: int,
    sender_id: int
):

    connection = get_connection()

    contact = connection.execute(
        """
        SELECT contact_id
        FROM contacts
        WHERE user_id = ?
        AND contact_user_id = ?
        """,
        (
            recipient_id,
            sender_id
        )
    ).fetchone()

    connection.close()

    return contact is not None


def get_sender_status(
    recipient_id: int,
    sender_id: int
):

    if is_saved_contact(
        recipient_id,
        sender_id
    ):
        return "saved_contact"

    return "unknown_sender"


def require_user_id(current_user: dict, claimed_user_id: int):
    """Reject requests that try to act as another user."""
    if claimed_user_id != current_user["user_id"]:
        raise HTTPException(
            status_code=403,
            detail="Authenticated user does not match request user"
        )


def normalize_client_message_id(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError) as error:
        raise HTTPException(
            status_code=400,
            detail="Invalid client message ID",
        ) from error


def find_idempotent_message(
    connection,
    *,
    chat_id: int,
    sender_id: int,
    recipient_id: int,
    client_message_id: str | None,
    message_text: str,
    attachment_name: str | None = None,
    attachment_type: str | None = None,
):
    """Return an already persisted request result or reject key reuse."""
    if client_message_id is None:
        return None

    existing = connection.execute(
        """
        SELECT messages.message_id, messages.chat_id, messages.sender_id,
               messages.message_text, messages.attachment_name,
               messages.attachment_type, messages.attachment_path,
               messages.sent_at, chats.user1_id, chats.user2_id
        FROM messages
        JOIN chats ON chats.chat_id = messages.chat_id
        WHERE messages.sender_id = ?
          AND messages.client_message_id = ?
        LIMIT 1
        """,
        (sender_id, client_message_id),
    ).fetchone()
    if existing is None:
        return None

    other_participant_id = (
        existing["user2_id"]
        if existing["user1_id"] == sender_id
        else existing["user1_id"]
    )
    same_request = (
        existing["chat_id"] == chat_id
        and other_participant_id == recipient_id
        and (existing["message_text"] or "") == (message_text or "")
        and existing["attachment_name"] == attachment_name
        and existing["attachment_type"] == attachment_type
    )
    if not same_request:
        raise HTTPException(
            status_code=409,
            detail="This client message ID was already used for a different message.",
        )
    return existing


def generate_safe_filename(
    original_filename: str
):

    extension = os.path.splitext(
        original_filename
    )[1]

    if not re.fullmatch(r"\.[A-Za-z0-9]{1,10}", extension):
        extension = ""

    return (
        str(uuid.uuid4())
        + extension
    )


async def save_upload_with_limit(file: UploadFile, file_path: str) -> int:
    """Keep the async utility compatible while moving disk IO off the loop."""
    return await asyncio.to_thread(_save_upload_with_limit_sync, file, file_path)


def _save_upload_with_limit_sync(file: UploadFile, file_path: str) -> int:
    """Stream an upload to disk with the same cap used by file analysis."""
    if not file.filename or not file.filename.strip():
        raise HTTPException(status_code=400, detail="Filename is required")
    if re.search(r"[\x00-\x1f\x7f]", file.filename):
        raise HTTPException(status_code=400, detail="Filename contains unsupported control characters.")
    media_type = (file.content_type or "").split(";", 1)[0].strip()
    if media_type and not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+/[!#$%&'*+.^_`|~0-9A-Za-z-]+", media_type):
        raise HTTPException(status_code=400, detail="Attachment file type is invalid.")
    # All file formats remain accepted for static inspection. A declared MIME
    # type is metadata, not proof of its format or safety; the engine verifies it.
    declared_size = getattr(file, "size", None)
    if declared_size is not None and declared_size > MAX_PRIMARY_FILE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {MAX_PRIMARY_FILE_BYTES // (1024 * 1024)} MB upload limit.",
        )

    written = 0
    try:
        with open(file_path, "wb") as output:
            while True:
                chunk = file.file.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_PRIMARY_FILE_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"File exceeds the {MAX_PRIMARY_FILE_BYTES // (1024 * 1024)} MB upload limit.",
                    )
                output.write(chunk)
        return written
    except Exception:
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
        except OSError:
            logger.exception("Failed to remove a rejected or incomplete upload")
        raise


def public_attachment_reference(file_path: str | None) -> str | None:
    """Return only an app generated stored name, never a server filesystem path."""
    if not file_path:
        return None

    root = os.path.realpath(FILES_DIR)
    path = os.path.realpath(file_path)
    try:
        if os.path.commonpath((root, path)) != root:
            return None
    except ValueError:
        return None

    stored_filename = os.path.basename(path)
    if not re.fullmatch(
        r"[A-Fa-f0-9-]{36}(?:\.[A-Za-z0-9]{1,10})?",
        stored_filename,
    ):
        return None
    return stored_filename


def attachment_message_response(
    *,
    message: str,
    message_id: int,
    filename: str,
    file_path: str | None,
    attachment_type: str | None,
    sent_at: str,
) -> dict:
    stored_filename = public_attachment_reference(file_path)
    return {
        "message": message,
        "message_id": message_id,
        "filename": filename,
        "stored_filename": stored_filename,
        "attachment_type": attachment_type,
        "attachment_path": stored_filename,
        "attachment_url": f"/attachments/{stored_filename}" if stored_filename else None,
        "sent_at": sent_at,
    }


def mark_chat_visible_on_send(connection, user_id: int, chat_id: int):
    """A new outgoing message reopens a chat hidden by Delete Chat."""
    connection.execute(
        """
        INSERT INTO user_chat_state
            (user_id, chat_id, cleared_through_message_id,
             deleted_through_message_id, updated_at)
        VALUES (?, ?, 0, NULL, CURRENT_TIMESTAMP)
        ON CONFLICT(user_id, chat_id) DO UPDATE SET
            updated_at = CURRENT_TIMESTAMP
        """,
        (user_id, chat_id),
    )


# ============================================================
# HOME
# ============================================================

@app.get("/")
def home():

    return {
        "message": "Secure Messaging Backend is running",
        "project": "Multimodal AI-LLM for Secure Messaging and Threat Detection",
        "ai_engine": "connected"
    }


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/health")
def health_check():
    database_status = "connected"
    try:
        connection = get_connection()
        try:
            connection.execute("SELECT 1").fetchone()
        finally:
            connection.close()
    except Exception:
        database_status = "unavailable"
        logger.exception("Security Center database health check failed")

    ollama_status = check_local_model_availability()
    ai_engine_status = (
        "model_available"
        if ollama_status == "available"
        else "model_missing"
        if ollama_status == "model_missing"
        else "unavailable"
    )
    return {
        "status": (
            "unhealthy"
            if database_status != "connected"
            else "healthy"
            if ollama_status == "available"
            else "degraded"
        ),
        "database": database_status,
        "ai_engine": ai_engine_status,
        "ollama_status": ollama_status,
        "ollama_service_status": "unavailable" if ollama_status == "unavailable" else "connected",
        "model_status": "available" if ollama_status == "available" else "missing" if ollama_status == "model_missing" else "unavailable",
        "model": MODEL_NAME,
        # Listing an installed model is not an inference test. Avoid triggering
        # model loading or consuming resources on the periodic dashboard poll.
        "inference_status": "not_checked",
    }


# ============================================================
# REPORTS
# ============================================================

class SecuritySettingsUpdate(BaseModel):
    model_config = {"extra": "forbid", "strict": True}
    ai_protection_enabled: bool | None = None
    unknown_sender_scanning_enabled: bool | None = None
    saved_contact_analysis_enabled: bool | None = None
    security_notifications_enabled: bool | None = None
    dark_mode_enabled: bool | None = None

    @field_validator("saved_contact_analysis_enabled")
    @classmethod
    def preserve_saved_contact_privacy(cls, value):
        if value is True:
            raise ValueError("Saved-contact analysis is disabled by the server privacy policy.")
        return value


def _read_security_settings(connection, user_id: int) -> dict:
    row = connection.execute(
        "SELECT * FROM user_security_settings WHERE user_id = ?", (user_id,),
    ).fetchone()
    return {
        "ai_protection_enabled": bool(row["ai_protection_enabled"]) if row else True,
        "unknown_sender_scanning_enabled": bool(row["unknown_sender_scanning_enabled"]) if row else True,
        "saved_contact_analysis_enabled": False,
        "saved_contact_analysis_supported": False,
        "security_notifications_enabled": bool(row["security_notifications_enabled"]) if row else True,
        "dark_mode_enabled": bool(row["dark_mode_enabled"]) if row else True,
        "updated_at": row["updated_at"] if row else None,
    }


def _automatic_analysis_enabled(connection, user_id: int) -> bool:
    settings = _read_security_settings(connection, user_id)
    return settings["ai_protection_enabled"] and settings["unknown_sender_scanning_enabled"]


@app.get("/settings/application")
def get_application_settings(current_user: dict = Depends(get_current_user)):
    """Expose public product/configuration labels without probing or loading the model."""
    return {
        "application": "SecureChat AI",
        "project": app.title,
        "version": app.version,
        "model": MODEL_NAME,
        "runtime": "Ollama",
        "ai_type": "Local / Open-Source",
        "project_type": "B.Tech CSE (AIML) Research",
        "max_upload_bytes": MAX_PRIMARY_FILE_BYTES,
        # Queue waits are already included in the shared receiver budget. Allow
        # the client a small response/persistence margin beyond its maximum.
        "analysis_request_timeout_seconds": max(PRIORITY_BUDGET_SECONDS, NON_PRIORITY_BUDGET_SECONDS) + 30,
    }


@app.get("/settings/security")
def get_security_settings(current_user: dict = Depends(get_current_user)):
    connection = get_connection()
    try:
        return _read_security_settings(connection, current_user["user_id"])
    finally:
        connection.close()


@app.patch("/settings/security")
def update_security_settings(settings: SecuritySettingsUpdate, current_user: dict = Depends(get_current_user)):
    user_id = current_user["user_id"]
    connection = get_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        current = _read_security_settings(connection, user_id)
        for key, value in settings.model_dump(exclude_unset=True).items():
            if key != "saved_contact_analysis_enabled" and value is not None:
                current[key] = value
        now = get_ist_time()
        connection.execute(
            """
            INSERT INTO user_security_settings
                (user_id, ai_protection_enabled, unknown_sender_scanning_enabled,
                 security_notifications_enabled, dark_mode_enabled, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                ai_protection_enabled = excluded.ai_protection_enabled,
                unknown_sender_scanning_enabled = excluded.unknown_sender_scanning_enabled,
                security_notifications_enabled = excluded.security_notifications_enabled,
                dark_mode_enabled = excluded.dark_mode_enabled,
                updated_at = excluded.updated_at
            """,
            (user_id, int(current["ai_protection_enabled"]), int(current["unknown_sender_scanning_enabled"]),
             int(current["security_notifications_enabled"]), int(current["dark_mode_enabled"]), now),
        )
        if not current["ai_protection_enabled"] or not current["unknown_sender_scanning_enabled"]:
            # In-flight analysis is allowed to finish; queued automatic work
            # and future messages honor the changed account preferences.
            connection.execute(
                """
                UPDATE analysis_jobs SET status = 'cancelled', worker_token = NULL,
                    error = ?, finished_at = ?, updated_at = ?
                WHERE recipient_id = ? AND status = 'queued' AND force_refresh = 0
                """,
                ("Automatic analysis cancelled because account protection preferences are disabled.", now, now, user_id),
            )
        result = _read_security_settings(connection, user_id)
        connection.commit()
        realtime_hub.publish((user_id,), {"type": "settings.changed"})
        return result
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

def _report_response(row):
    report = dict(row)

    try:
        report["evidence"] = json.loads(
            report["evidence"]
        )
    except (TypeError, json.JSONDecodeError):
        report["evidence"] = {}

    try:
        report["analysis_result"] = json.loads(report.pop("analysis_result"))
    except (TypeError, json.JSONDecodeError):
        report["analysis_result"] = None
    if not isinstance(report["analysis_result"], dict):
        report["analysis_result"] = None
    saved_analysis = report["analysis_result"]
    if isinstance(saved_analysis, dict):
        saved_llm = saved_analysis.get("llm_analysis")
        saved_assessment = saved_analysis.get("threat_assessment")
        if (
            isinstance(saved_llm, dict)
            and isinstance(saved_assessment, dict)
            and saved_assessment.get("outcome") == "Unable to Determine"
        ):
            saved_llm.setdefault("threat_category", report.get("threat_category"))
            saved_llm.setdefault("risk_level", report.get("risk_level"))
    report["analysis_result"] = _normalize_saved_analysis_for_response(
        saved_analysis if isinstance(saved_analysis, dict) else {}
    )
    report["analysis_status"] = (
        report["analysis_result"].get("analysis_status")
        if isinstance(report["analysis_result"], dict)
        else "failed"
    )
    if not isinstance(report["analysis_status"], str):
        report["analysis_status"] = "failed"
    report["report_metadata"] = (
        report["analysis_result"].get("report_metadata", {})
        if isinstance(report["analysis_result"], dict)
        else {}
    )
    if not isinstance(report["report_metadata"], dict):
        report["report_metadata"] = {}
    analysis_result = report["analysis_result"]
    if isinstance(analysis_result, dict):
        report["threat_assessment"] = analysis_result.get("threat_assessment")
        if not isinstance(report["threat_assessment"], dict):
            report["threat_assessment"] = None
        report["confidence_assessment"] = analysis_result.get(
            "confidence_assessment",
            report["report_metadata"].get("confidence_assessment"),
        )
        assessment = report["threat_assessment"]
        llm_result = analysis_result.get("llm_analysis") or {}
        if not isinstance(llm_result, dict):
            llm_result = {}
        if (
            isinstance(assessment, dict)
            and assessment.get("outcome") == "Unable to Determine"
        ):
            report["threat_category"] = llm_result.get("threat_category", "Unknown")
            report["risk_level"] = assessment.get("risk_level", "Undetermined")
            report["threat_category_scope"] = "final_assessment"
            if llm_result.get("model_threat_category"):
                report["model_threat_category"] = llm_result["model_threat_category"]
            if llm_result.get("model_risk_level"):
                report["model_risk_level"] = llm_result["model_risk_level"]
        report["recommended_action"] = (
            assessment.get("recommended_action")
            if isinstance(assessment, dict)
            else llm_result.get("recommended_action")
        )
        report["processing_warnings"] = analysis_result.get("processing_warnings", [])
        report["analysis_limitations"] = analysis_result.get("analysis_limitations", [])
        report["deterministic_findings"] = analysis_result.get("deterministic_findings", [])

    for field in ("confidence_score", "confidence_method", "confidence_explanation", "confidence_calibration_status", "confidence_components"):
        report[field] = report["analysis_result"][field]
    report["confidence"] = report["confidence_score"]
    return report


@app.get("/reports")
def get_reports(
    current_user: dict = Depends(get_current_user),
    view: str = "full",
    limit: int = Query(40, ge=1, le=200),
    offset: int = Query(0, ge=0, le=9223372036854775807),
    search: str = Query("", max_length=1000),
    filter: str = "all",
    cursor: str | None = Query(None, max_length=300),
):
    """Read saved reports only; summary pages never load evidence trees."""
    from backend.report_summary import REPORT_FILTERS, list_report_summaries
    if view not in {"full", "summary"}:
        raise HTTPException(status_code=422, detail="Unknown reports view")
    if filter not in REPORT_FILTERS:
        raise HTTPException(status_code=422, detail="Unknown report filter")
    connection = get_connection()
    try:
        now = get_ist_time()
        prune_expired_reports_for_user(connection, current_user["user_id"], now)
        if view == "summary":
            try:
                return list_report_summaries(connection, current_user["user_id"], now,
                    limit=limit, offset=offset, search=search, filter=filter, cursor=cursor)
            except ValueError as error:
                raise HTTPException(status_code=422, detail=str(error)) from error
        rows = connection.execute("""
            SELECT reports.*, ai_analysis.message_id AS message_id
            FROM reports LEFT JOIN ai_analysis ON ai_analysis.analysis_id = reports.analysis_id
            WHERE reports.expires_at > ? AND reports.recipient_id = ?
            ORDER BY reports.created_at DESC, reports.report_id DESC
        """, (now, current_user["user_id"])).fetchall()
        reports = [_report_response(row) for row in rows]
        return {"count": len(reports), "reports": reports}
    finally:
        connection.close()


@app.get("/reports/ids")
def get_report_ids(current_user: dict = Depends(get_current_user)):
    """Small notification cursor feed; no saved JSON parsing or inference."""
    connection = get_connection()
    try:
        rows = connection.execute("SELECT report_id FROM reports WHERE recipient_id = ? AND expires_at > ? ORDER BY report_id",
            (current_user["user_id"], get_ist_time())).fetchall()
        return {"report_ids": [row["report_id"] for row in rows]}
    finally:
        connection.close()


@app.get("/reports/{report_id}")
def get_report(report_id: DatabaseId, current_user: dict = Depends(get_current_user)):
    """Return the full retained snapshot only to its authenticated recipient."""
    if not 0 < report_id <= 9223372036854775807:
        raise HTTPException(status_code=422, detail="Invalid report ID")
    connection = get_connection()
    try:
        now = get_ist_time()
        prune_expired_reports_for_user(connection, current_user["user_id"], now)
        row = connection.execute("""SELECT reports.*, ai_analysis.message_id AS message_id
            FROM reports LEFT JOIN ai_analysis ON ai_analysis.analysis_id = reports.analysis_id
            WHERE reports.report_id = ? AND reports.recipient_id = ? AND reports.expires_at > ?""",
            (report_id, current_user["user_id"], now)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Report not found")
        return _report_response(row)
    finally:
        connection.close()


# Every dashboard report query uses the persisted report snapshot. The linked
# analysis may be updated on refresh, or removed with the source conversation.
_SECURITY_REPORT_SCOPE = """
    WITH scoped_reports AS (
        SELECT reports.*, ai_analysis.message_id AS live_message_id,
               reports.analysis_result AS raw_result
        FROM reports
        LEFT JOIN ai_analysis ON ai_analysis.analysis_id = reports.analysis_id
        WHERE reports.expires_at > ? AND reports.recipient_id = ?
    ), normalized_reports AS (
        SELECT scoped_reports.*,
               CASE WHEN json_valid(raw_result) THEN
                   CASE WHEN json_type(raw_result) = 'object' THEN raw_result ELSE '{}' END
                   ELSE '{}' END AS saved_result
        FROM scoped_reports
    ), classified_reports AS (
        SELECT normalized_reports.*,
               COALESCE(json_extract(saved_result, '$.report_metadata.message_id'), live_message_id) AS message_id,
               CASE WHEN json_extract(saved_result, '$.threat_assessment.outcome')
                    IN ('No Threat Detected', 'Threat Detected', 'Unable to Determine')
                    THEN json_extract(saved_result, '$.threat_assessment.outcome')
                    ELSE 'Unable to Determine' END AS final_outcome,
               json_extract(saved_result, '$.threat_assessment.risk_level') AS assessment_risk_level
        FROM normalized_reports
    )
"""


def _dashboard_active_job(row) -> dict:
    try:
        stages = json.loads(row["progress_json"] or "[]")
    except (TypeError, json.JSONDecodeError):
        stages = []
    supported_stage_ids = {
        "url_detection", "file_inspection", "evidence_extraction", "cross_verification",
        "local_llm_analysis", "consistency_validation", "report_persistence",
    }
    stages = [stage for stage in stages if isinstance(stage, dict)
              and isinstance(stage.get("id"), str) and stage["id"] in supported_stage_ids
              and isinstance(stage.get("status"), str) and stage["status"] in ANALYSIS_STAGE_STATUSES] if isinstance(stages, list) else []
    stages = _normalize_analysis_job_stages(
        stages,
        has_attachment=bool(row["attachment_path"]),
        job_status=row["status"],
    ) if stages else []
    current_stage = next((stage for stage in stages if stage.get("status") in {"running", "waiting"}), None)
    metrics = calculate_stage_progress(stages, row["status"])
    # Queue admission and model-token progress are not measured percentages.
    if row["status"] == "queued" or not stages or any(stage.get("status") == "waiting" for stage in stages):
        metrics["progress_percent"] = None
    elapsed_seconds = None
    if row["started_at"]:
        try:
            elapsed_seconds = max(0, int((datetime.strptime(get_ist_time(), "%Y-%m-%d %H:%M:%S")
                - datetime.strptime(row["started_at"], "%Y-%m-%d %H:%M:%S")).total_seconds()))
        except (TypeError, ValueError):
            pass
    return {
        "job_id": row["job_id"], "message_id": row["message_id"], "chat_id": row["chat_id"],
        "message_number": max(1, int(row["message_number"] or row["message_id"]) - int(row["message_number_offset"] or 0)),
        "status": row["status"], "current_stage_id": current_stage.get("id") if current_stage else None,
        "current_stage": (current_stage.get("detail") or current_stage.get("label")) if current_stage else None,
        "stages": stages, **metrics, "elapsed_seconds": elapsed_seconds,
        "error": str(row["error"])[:300] if row["error"] else None,
    }


def _dashboard_report_activity(row) -> dict:
    try:
        saved = json.loads(row["saved_result"])
    except (TypeError, json.JSONDecodeError):
        saved = {}
    if not isinstance(saved, dict):
        saved = {}
    saved = _normalize_saved_analysis_for_response(saved)
    metadata = saved.get("report_metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    llm = saved.get("llm_analysis")
    llm = llm if isinstance(llm, dict) else {}
    # Processing completeness is independent of the security outcome. Missing
    # or malformed historic snapshots cannot become successful analyses.
    status = _saved_analysis_processing_status(saved)
    assessment = saved.get("threat_assessment")
    outcome = assessment.get("outcome") if isinstance(assessment, dict) else None
    if not isinstance(outcome, str) or outcome not in {"No Threat Detected", "Threat Detected", "Unable to Determine"}:
        outcome = "Unable to Determine"
    risk = row["assessment_risk_level"] if outcome != "Unable to Determine" else "Undetermined"
    risk = risk or ("Low" if outcome == "No Threat Detected" else "Undetermined")
    if risk not in {"Low", "Medium", "High", "Critical", "Undetermined"}:
        risk = "Undetermined"
    category = row["threat_category"] or "Unknown"
    if outcome == "Threat Detected":
        summary = f"{category} - Threat Detected - {risk}"
    elif not saved.get("threat_assessment") and row["threat_category"]:
        summary = f"Saved category: {category} - final assessment unavailable"
    else:
        summary = outcome
    warnings = []
    for key in ("processing_warnings", "analysis_limitations", "processing_errors"):
        values = saved.get(key, [])
        if isinstance(values, list):
            for value in values:
                if isinstance(value, str) and value and value[:1000] not in warnings:
                    warnings.append(value[:1000])
    filename = metadata.get("filename")
    filename = filename if isinstance(filename, str) else row["attachment_name"]
    content_type = next((value for value in (metadata.get("effective_mime_type"), metadata.get("declared_mime_type"), row["attachment_type"]) if isinstance(value, str) and value), None)
    return {
        "activity_id": f"report:{row['report_id']}", "report_id": row["report_id"],
        "analysis_id": row["analysis_id"], "message_id": row["message_id"], "chat_id": row["chat_id"],
        "status": status, "analysis_status": status,
        "occurred_at": f"{row['analysis_date'] or ''} {row['analysis_time'] or ''}".strip(),
        "content_analyzed": row["content_analyzed"], "filename": filename,
        "content_type": content_type,
        "threat_category": category, "risk_level": risk, "outcome": outcome, "threat_outcome": outcome,
        "summary": summary, "explanation": str(row["explanation"] or "")[:600],
        "confidence_assessment": saved["confidence_assessment"],
        **{field: saved[field] for field in (
            "confidence_score", "confidence_method", "confidence_explanation",
            "confidence_calibration_status", "confidence_components",
        )},
        "warnings": warnings[:20],
        "error": (str(llm.get("explanation") or "The persisted analysis is incomplete or unavailable.")[:300]) if status == "failed" else None,
    }


@app.get("/security-center/summary")
def get_security_center_summary(current_user: dict = Depends(get_current_user)):
    """Bounded account dashboard with one read snapshot and no inference or jobs created."""
    user_id = current_user["user_id"]
    now = get_ist_time()
    current_date = datetime.strptime(now[:10], "%Y-%m-%d").date()
    trend_start = (current_date - timedelta(days=6)).isoformat()
    connection = get_connection()
    try:
        connection.execute("BEGIN")
        unknown_sender_count = connection.execute(
            """
            WITH visible_chats AS (
                SELECT chats.chat_id,
                       CASE WHEN chats.user1_id = ? THEN chats.user2_id ELSE chats.user1_id END AS participant_id
                FROM chats
                JOIN users AS user1 ON user1.user_id = chats.user1_id
                JOIN users AS user2 ON user2.user_id = chats.user2_id
                LEFT JOIN user_chat_state ON user_chat_state.chat_id = chats.chat_id AND user_chat_state.user_id = ?
                WHERE (chats.user1_id = ? OR chats.user2_id = ?)
                  AND NOT (user_chat_state.deleted_through_message_id IS NOT NULL AND NOT EXISTS (
                      SELECT 1 FROM messages AS new_message WHERE new_message.chat_id = chats.chat_id
                        AND new_message.message_id > user_chat_state.deleted_through_message_id))
            )
            SELECT COUNT(DISTINCT participant_id) AS unknown_senders FROM visible_chats
            WHERE NOT EXISTS (SELECT 1 FROM contacts WHERE contacts.user_id = ? AND contacts.contact_user_id = participant_id)
            """, (user_id, user_id, user_id, user_id, user_id),
        ).fetchone()["unknown_senders"]
        report_metrics = connection.execute(_SECURITY_REPORT_SCOPE + """
            SELECT COUNT(*) AS reports, COUNT(DISTINCT analysis_id) AS unknown_sender_analyses,
                COALESCE(SUM(final_outcome = 'Threat Detected'), 0) AS threat_reports,
                COUNT(DISTINCT CASE WHEN final_outcome = 'Threat Detected'
                    THEN COALESCE('message:' || message_id, 'analysis:' || analysis_id) END) AS threat_messages,
                COALESCE(SUM(final_outcome = 'Threat Detected' AND LOWER(TRIM(COALESCE(assessment_risk_level, ''))) IN ('high','critical')), 0) AS high_risk_reports,
                COUNT(DISTINCT CASE WHEN final_outcome = 'Threat Detected' AND LOWER(TRIM(COALESCE(assessment_risk_level, ''))) IN ('high','critical')
                    THEN COALESCE('message:' || message_id, 'analysis:' || analysis_id) END) AS high_risk_messages
            FROM classified_reports
            """, (now, user_id)).fetchone()
        recent_rows = connection.execute(_SECURITY_REPORT_SCOPE + """
            SELECT classified_reports.*, messages.chat_id, messages.attachment_name, messages.attachment_type
            FROM classified_reports LEFT JOIN messages ON messages.message_id = classified_reports.message_id
            ORDER BY classified_reports.analysis_date DESC, classified_reports.analysis_time DESC, classified_reports.report_id DESC
            LIMIT 5
            """, (now, user_id)).fetchall()
        successful_result = connection.execute(_SECURITY_REPORT_SCOPE + """
            SELECT MAX(TRIM(COALESCE(analysis_date, '') || ' ' || COALESCE(analysis_time, ''))) AS last_successful_ai_analysis
            FROM classified_reports
            WHERE json_extract(saved_result, '$.analysis_status') IN ('complete', 'completed')
              AND json_extract(saved_result, '$.llm_analysis.analysis_status') = 'complete'
              AND NOT EXISTS (SELECT 1 FROM json_each(saved_result, '$.processing_stages') AS stage
                  WHERE CASE WHEN json_valid(stage.value) THEN
                      json_extract(stage.value, '$.id') = 'local_llm_analysis'
                      AND json_extract(stage.value, '$.status') != 'completed'
                      ELSE 1 END)
            """, (now, user_id)).fetchone()
        trend_rows = connection.execute(_SECURITY_REPORT_SCOPE + """
            SELECT analysis_date AS date, COUNT(*) AS reports, COUNT(DISTINCT sender_id) AS unknown_senders,
                COUNT(DISTINCT CASE WHEN final_outcome = 'Threat Detected'
                    THEN COALESCE('message:' || message_id, 'analysis:' || analysis_id) END) AS threat_messages,
                COUNT(DISTINCT CASE WHEN final_outcome = 'Threat Detected' AND LOWER(TRIM(COALESCE(assessment_risk_level, ''))) IN ('high','critical')
                    THEN COALESCE('message:' || message_id, 'analysis:' || analysis_id) END) AS high_risk_messages
            FROM classified_reports WHERE analysis_date >= ? AND analysis_date <= ? GROUP BY analysis_date
            """, (now, user_id, trend_start, current_date.isoformat())).fetchall()
        active_rows = connection.execute("""
            SELECT analysis_jobs.*, messages.chat_id, messages.message_number, messages.attachment_path,
                   COALESCE(user_chat_state.message_number_offset, 0) AS message_number_offset,
                   COUNT(*) OVER () AS active_job_count
            FROM analysis_jobs
            JOIN messages ON messages.message_id = analysis_jobs.message_id
            JOIN chats ON chats.chat_id = messages.chat_id
            LEFT JOIN user_chat_state ON user_chat_state.user_id = analysis_jobs.recipient_id AND user_chat_state.chat_id = messages.chat_id
            WHERE analysis_jobs.recipient_id = ? AND analysis_jobs.status IN ('queued', 'running')
              AND (chats.user1_id = analysis_jobs.recipient_id OR chats.user2_id = analysis_jobs.recipient_id)
              AND messages.sender_id != analysis_jobs.recipient_id
              AND messages.message_id > MAX(COALESCE(user_chat_state.cleared_through_message_id, 0), COALESCE(user_chat_state.deleted_through_message_id, 0))
              AND NOT EXISTS (SELECT 1 FROM contacts WHERE contacts.user_id = analysis_jobs.recipient_id AND contacts.contact_user_id = messages.sender_id)
            ORDER BY CASE analysis_jobs.status WHEN 'running' THEN 0 ELSE 1 END, analysis_jobs.created_at, analysis_jobs.job_id
            LIMIT 12
            """, (user_id,)).fetchall()
    finally:
        connection.close()
    trend_by_date = {row["date"]: dict(row) for row in trend_rows}
    trend_buckets = []
    for offset in range(6, -1, -1):
        date = (current_date - timedelta(days=offset)).isoformat()
        bucket = trend_by_date.get(date, {"date": date, "reports": 0, "unknown_senders": 0, "threat_messages": 0, "high_risk_messages": 0})
        bucket["threats"] = bucket["threat_messages"]
        trend_buckets.append(bucket)
    return {
        "unknown_senders": int(unknown_sender_count),
        **{key: int(report_metrics[key] or 0) for key in ("threat_reports", "threat_messages", "high_risk_reports", "high_risk_messages", "reports", "unknown_sender_analyses")},
        "report_retention_days": REPORT_RETENTION_DAYS,
        "recent_activity": [_dashboard_report_activity(row) for row in recent_rows],
        "last_successful_ai_analysis": successful_result["last_successful_ai_analysis"],
        "active_jobs": [_dashboard_active_job(row) for row in active_rows],
        "active_job_count": int(active_rows[0]["active_job_count"]) if active_rows else 0,
        "trend_buckets": trend_buckets,
        "metric_rules": {
            "threats": "Distinct source messages with a retained report whose final assessment is Threat Detected; orphan history falls back to its stable analysis ID.",
            "high_risk_messages": "Distinct threat source messages assessed High or Critical; orphan history falls back to its stable analysis ID.",
            "reports": "All retained account report records, including history after a sender becomes a saved contact.",
            "trend_unknown_senders": "Distinct sender identities with retained reports per day; not a historical snapshot of the Unknown section.",
        },
    }


# ============================================================
# REGISTER
# ============================================================

@app.post("/register")
def register_user(
    user: RegisterRequest
):

    password_hash = hash_password(user.password)
    connection = get_connection()
    try:
        with connection:
            connection.execute(
                "INSERT INTO users (name, username, password_hash) VALUES (?, ?, ?)",
                (user.name.strip() or user.username, user.username, password_hash),
            )
    except sqlite3.IntegrityError as error:
        # The unique constraint arbitrates simultaneous registrations. A
        # pre-insert lookup alone lets concurrent requests fail with a 500.
        if connection.execute(
            "SELECT 1 FROM users WHERE username = ?", (user.username,)
        ).fetchone():
            raise HTTPException(status_code=400, detail="Username already exists") from error
        raise
    finally:
        connection.close()

    return {
        "message": "User registered successfully",
        "username": user.username,
    }


# ============================================================
# LOGIN
# ============================================================

@app.post("/login")
def login_user(
    user: LoginRequest
):

    connection = get_connection()

    existing_user = connection.execute(
        """
        SELECT
            user_id,
            username,
            password_hash
        FROM users
        WHERE username = ? AND is_active = 1
        """,
        (user.username,)
    ).fetchone()

    connection.close()

    if not existing_user:

        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    if not verify_password(
        user.password,
        existing_user["password_hash"]
    ):

        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    access_token = create_access_token(
        existing_user["user_id"]
    )

    return {
        "message": "Login successful",
        "user_id": existing_user["user_id"],
        "username": existing_user["username"],
        "access_token": access_token,
        "token_type": "bearer"
    }


# ============================================================
# ADD CONTACT
# ============================================================

@app.post("/contacts/add")
def add_contact(
    contact: ContactRequest,
    current_user: dict = Depends(get_current_user)
):

    require_user_id(current_user, contact.user_id)

    connection = get_connection()

    try:
        # Serialize the check and insert so concurrent Add Contact requests
        # return the same useful duplicate error instead of an integrity 500.
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            user = connection.execute(
                "SELECT user_id FROM users WHERE user_id = ? AND is_active = 1",
                (contact.user_id,),
            ).fetchone()
            contact_user = connection.execute(
                "SELECT user_id FROM users WHERE user_id = ? AND is_active = 1",
                (contact.contact_user_id,),
            ).fetchone()
            if not user or not contact_user:
                raise HTTPException(status_code=404, detail="User or contact not found")
            if contact.user_id == contact.contact_user_id:
                raise HTTPException(status_code=400, detail="You cannot add yourself as a contact")
            existing_contact = connection.execute(
                "SELECT contact_id FROM contacts WHERE user_id = ? AND contact_user_id = ?",
                (contact.user_id, contact.contact_user_id),
            ).fetchone()
            if existing_contact:
                raise HTTPException(status_code=400, detail="Contact already exists")
            connection.execute(
                "INSERT INTO contacts (user_id, contact_user_id) VALUES (?, ?)",
                (contact.user_id, contact.contact_user_id),
            )
    finally:
        connection.close()

    realtime_hub.publish((contact.user_id,), {"type": "chat.changed", "contact_user_id": contact.contact_user_id})
    return {
        "message": "Contact added successfully"
    }


# ============================================================
# GET CONTACTS
# ============================================================

@app.get("/contacts/{user_id}")
def get_contacts(
    user_id: DatabaseId,
    current_user: dict = Depends(get_current_user)
):

    require_user_id(current_user, user_id)

    connection = get_connection()

    contacts = connection.execute(
        """
        SELECT
            users.user_id,
            users.name,
            users.username,
            contacts.saved_at
        FROM contacts
        JOIN users
        ON contacts.contact_user_id = users.user_id
        WHERE contacts.user_id = ?
        ORDER BY contacts.saved_at DESC, contacts.contact_id DESC
        """,
        (user_id,)
    ).fetchall()

    connection.close()

    return {
        "user_id": user_id,
        "contacts": [
            dict(contact)
            for contact in contacts
        ]
    }


# ============================================================
# REMOVE CONTACT
# ============================================================

@app.delete("/contacts/remove")
def remove_contact(
    contact: ContactRequest,
    current_user: dict = Depends(get_current_user)
):

    require_user_id(current_user, contact.user_id)

    connection = get_connection()

    result = connection.execute(
        """
        DELETE FROM contacts
        WHERE
            user_id = ?
            AND contact_user_id = ?
        """,
        (
            contact.user_id,
            contact.contact_user_id
        )
    )

    connection.commit()
    connection.close()

    if result.rowcount == 0:

        raise HTTPException(
            status_code=404,
            detail="Contact not found"
        )

    realtime_hub.publish((contact.user_id,), {"type": "chat.changed", "contact_user_id": contact.contact_user_id})
    return {
        "message": "Contact removed successfully"
    }


# ============================================================
# LIST CHATS
# ============================================================

def _get_user_chats(user_id: int):
    """Return the full, contact-aware conversation dataset for one user."""
    connection = get_connection()

    try:
        # Preview lookups need timestamp order. The message-ID cursor index is
        # useful for deltas, but selecting it here would sort the full history.
        rows = connection.execute(
            """
            SELECT
                chats.chat_id,
                CASE WHEN chats.user1_id = ? THEN chats.user2_id
                     ELSE chats.user1_id END AS participant_id,
                CASE WHEN chats.user1_id = ? THEN
                         CASE WHEN user2.is_active = 1 THEN user2.name ELSE 'Deleted Account' END
                     ELSE CASE WHEN user1.is_active = 1 THEN user1.name ELSE 'Deleted Account' END
                END AS participant_name,
                CASE WHEN chats.user1_id = ? THEN
                     CASE WHEN user2.is_active = 1 THEN user2.username ELSE NULL END
                 ELSE CASE WHEN user1.is_active = 1 THEN user1.username ELSE NULL END
                END AS participant_username,
                CASE WHEN chats.user1_id = ? THEN user2.is_active
                     ELSE user1.is_active END AS participant_active,
                CASE WHEN saved_contact.contact_id IS NULL
                     THEN 'unknown_sender' ELSE 'saved_contact' END AS classification,
                (
                    SELECT COALESCE(
                        NULLIF(messages.message_text, ''),
                        messages.attachment_name,
                        '[Attachment]'
                    )
                    FROM messages INDEXED BY idx_messages_chat_sent
                    WHERE messages.chat_id = chats.chat_id
                      AND messages.message_id > MAX(
                          COALESCE(user_chat_state.cleared_through_message_id, 0),
                          COALESCE(user_chat_state.deleted_through_message_id, 0)
                      )
                    ORDER BY messages.sent_at DESC, messages.message_id DESC
                    LIMIT 1
                ) AS last_message,
                (
                    SELECT messages.sent_at
                    FROM messages INDEXED BY idx_messages_chat_sent
                    WHERE messages.chat_id = chats.chat_id
                      AND messages.message_id > MAX(
                          COALESCE(user_chat_state.cleared_through_message_id, 0),
                          COALESCE(user_chat_state.deleted_through_message_id, 0)
                      )
                    ORDER BY messages.sent_at DESC, messages.message_id DESC
                    LIMIT 1
                ) AS last_message_time
                ,(
                    SELECT COUNT(*)
                    FROM messages AS unread_message
                    WHERE unread_message.chat_id = chats.chat_id
                      AND unread_message.sender_id != ?
                      AND unread_message.message_id > MAX(
                          COALESCE(user_chat_state.last_read_message_id, 0),
                          COALESCE(user_chat_state.cleared_through_message_id, 0),
                          COALESCE(user_chat_state.deleted_through_message_id, 0)
                      )
                ) AS unread_count,
                latest_incoming.message_id AS incoming_message_id,
                SUBSTR(latest_incoming.message_text, 1, 500) AS incoming_message_text,
                LENGTH(latest_incoming.message_text) > 500 AS incoming_preview_truncated,
                latest_incoming.attachment_name AS incoming_attachment_name,
                latest_incoming.attachment_type AS incoming_attachment_type,
                latest_incoming.sent_at AS incoming_sent_at
            FROM chats
            JOIN users AS user1 ON user1.user_id = chats.user1_id
            JOIN users AS user2 ON user2.user_id = chats.user2_id
            LEFT JOIN contacts AS saved_contact
                ON saved_contact.user_id = ?
                AND saved_contact.contact_user_id = CASE
                    WHEN chats.user1_id = ? THEN chats.user2_id
                    ELSE chats.user1_id
                END
            LEFT JOIN user_chat_state
                ON user_chat_state.chat_id = chats.chat_id
                AND user_chat_state.user_id = ?
            LEFT JOIN messages AS latest_incoming
                ON latest_incoming.message_id = (
                    SELECT incoming.message_id
                    FROM messages AS incoming INDEXED BY idx_messages_chat_sent
                    WHERE incoming.chat_id = chats.chat_id
                      AND incoming.sender_id != ?
                      AND incoming.message_id > MAX(
                          COALESCE(user_chat_state.cleared_through_message_id, 0),
                          COALESCE(user_chat_state.deleted_through_message_id, 0)
                      )
                    ORDER BY incoming.sent_at DESC, incoming.message_id DESC
                    LIMIT 1
                )
            WHERE (chats.user1_id = ? OR chats.user2_id = ?)
              AND NOT (
                  user_chat_state.deleted_through_message_id IS NOT NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM messages AS new_message
                      WHERE new_message.chat_id = chats.chat_id
                        AND new_message.message_id > user_chat_state.deleted_through_message_id
                  )
              )
            ORDER BY COALESCE(
                (
                    SELECT messages.sent_at
                    FROM messages INDEXED BY idx_messages_chat_sent
                    WHERE messages.chat_id = chats.chat_id
                      AND messages.message_id > MAX(
                          COALESCE(user_chat_state.cleared_through_message_id, 0),
                          COALESCE(user_chat_state.deleted_through_message_id, 0)
                      )
                    ORDER BY messages.sent_at DESC, messages.message_id DESC
                    LIMIT 1
                ),
                chats.created_at
            ) DESC, chats.chat_id DESC
            """,
            (
                user_id, user_id, user_id, user_id, user_id,
                user_id, user_id, user_id, user_id, user_id, user_id
            ),
        ).fetchall()

        chat_rows = []
        for row in rows:
            chat_row = dict(row)
            incoming = {
                "message_id": chat_row.pop("incoming_message_id"),
                "message_text": chat_row.pop("incoming_message_text"),
                "preview_truncated": bool(chat_row.pop("incoming_preview_truncated")),
                "attachment_name": chat_row.pop("incoming_attachment_name"),
                "attachment_type": chat_row.pop("incoming_attachment_type"),
                "sent_at": chat_row.pop("incoming_sent_at"),
            }
            chat_row["latest_incoming"] = incoming if incoming["message_id"] is not None else None
            if chat_row["classification"] == "unknown_sender":
                # Unknown users are identified by their stable account ID;
                # do not present their profile name or username as trusted.
                chat_row["participant_name"] = None
                chat_row["participant_username"] = None
            chat_rows.append(chat_row)

        return {
            "user_id": user_id,
            "chats": chat_rows,
        }
    finally:
        connection.close()


@app.get("/chats")
def get_chats(current_user: dict = Depends(get_current_user)):
    """Return the authenticated user's conversations from SQLite."""
    return _get_user_chats(current_user["user_id"])


# ============================================================
# CREATE CHAT
# ============================================================

@app.post("/chats/create")
def create_chat(
    chat: ChatRequest,
    current_user: dict = Depends(get_current_user)
):

    require_user_id(current_user, chat.user1_id)

    connection = get_connection()
    try:
        # Serialize the lookup/insert so repeated or simultaneous requests in
        # either direction return the same conversation instead of duplicates.
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            users = connection.execute(
                "SELECT user_id FROM users WHERE user_id IN (?, ?) AND is_active = 1",
                (chat.user1_id, chat.user2_id),
            ).fetchall()
            if chat.user1_id == chat.user2_id:
                if not users:
                    raise HTTPException(status_code=404, detail="One or both users not found")
                raise HTTPException(status_code=400, detail="You cannot create a chat with yourself")
            if len(users) != 2:
                raise HTTPException(status_code=404, detail="One or both users not found")

            existing_chat = connection.execute(
                """SELECT chat_id FROM chats
                   WHERE (user1_id = ? AND user2_id = ?)
                      OR (user1_id = ? AND user2_id = ?)
                   ORDER BY chat_id LIMIT 1""",
                (chat.user1_id, chat.user2_id, chat.user2_id, chat.user1_id),
            ).fetchone()
            if existing_chat:
                return {"message": "Chat already exists", "chat_id": existing_chat["chat_id"]}
            cursor = connection.execute(
                "INSERT INTO chats (user1_id, user2_id) VALUES (?, ?)",
                (chat.user1_id, chat.user2_id),
            )
            chat_id = cursor.lastrowid
    finally:
        connection.close()

    realtime_hub.publish((chat.user1_id, chat.user2_id), {"type": "chat.changed", "chat_id": chat_id})
    return {"message": "Chat created successfully", "chat_id": chat_id}


# ============================================================
# GET CHAT DETAILS
# ============================================================

@app.get("/chats/{chat_id}")
def get_chat_details(
    chat_id: DatabaseId,
    user_id: DatabaseId,
    current_user: dict = Depends(get_current_user)
):
    """
    Return the real participant metadata for a chat.

    Message history cannot identify the other participant in an
    empty chat, so route recovery must use the chats table.
    """
    require_user_id(current_user, user_id)
    connection = get_connection()

    try:
        chat = connection.execute(
            """
            SELECT
                chats.chat_id,
                chats.user1_id,
                chats.user2_id,
                user1.name AS user1_name,
                user1.username AS user1_username,
                user1.is_active AS user1_active,
                user2.name AS user2_name,
                user2.username AS user2_username,
                user2.is_active AS user2_active
            FROM chats
            JOIN users AS user1
                ON user1.user_id = chats.user1_id
            JOIN users AS user2
                ON user2.user_id = chats.user2_id
            WHERE chats.chat_id = ?
            """,
            (chat_id,)
        ).fetchone()

        if not chat:
            raise HTTPException(
                status_code=404,
                detail="Chat not found"
            )

        if user_id not in (chat["user1_id"], chat["user2_id"]):
            raise HTTPException(
                status_code=403,
                detail="User is not a participant in this chat"
            )

        if user_id == chat["user1_id"]:
            participant_id = chat["user2_id"]
            participant_name = chat["user2_name"] if chat["user2_active"] else "Deleted Account"
            participant_username = chat["user2_username"] if chat["user2_active"] else None
            participant_active = bool(chat["user2_active"])
        else:
            participant_id = chat["user1_id"]
            participant_name = chat["user1_name"] if chat["user1_active"] else "Deleted Account"
            participant_username = chat["user1_username"] if chat["user1_active"] else None
            participant_active = bool(chat["user1_active"])

        contact_is_saved = is_saved_contact(user_id, participant_id)

        return {
            "chat_id": chat["chat_id"],
            "participant_id": participant_id,
            "participant_name": (
                participant_name
                if contact_is_saved
                else None
            ),
            "participant_username": (
                participant_username
                if contact_is_saved
                else None
            ),
            "participant_active": participant_active,
            "classification": (
                "saved_contact"
                if contact_is_saved
                else "unknown_sender"
            ),
        }
    finally:
        connection.close()


@app.delete("/reports/{report_id}")
def delete_report(
    report_id: DatabaseId,
    current_user: dict = Depends(get_current_user),
):
    """Permanently delete one report belonging to the authenticated user."""
    connection = get_connection()
    try:
        try:
            deleted_count = delete_report_for_user(
                connection,
                current_user["user_id"],
                report_id,
            )
        except ReportNotFoundError:
            raise HTTPException(
                status_code=404,
                detail="Report not found",
            )
        realtime_hub.publish((current_user["user_id"],), {"type": "report.changed", "report_id": report_id})
        return {
            "message": "Report deleted successfully",
            "deleted_count": deleted_count,
        }
    finally:
        connection.close()


@app.delete("/reports")
def delete_all_reports(
    current_user: dict = Depends(get_current_user),
):
    """Permanently delete all reports belonging to the authenticated user."""
    connection = get_connection()
    try:
        deleted_count = delete_all_reports_for_user(
            connection,
            current_user["user_id"],
        )
        realtime_hub.publish((current_user["user_id"],), {"type": "report.changed"})
        return {
            "message": "Reports deleted successfully",
            "deleted_count": deleted_count,
        }
    finally:
        connection.close()


@app.post("/chats/{chat_id}/read")
def mark_chat_read(
    chat_id: DatabaseId,
    request: ChatReadRequest | None = None,
    current_user: dict = Depends(get_current_user),
):
    """Advance this user's independent read watermark after viewing a chat."""
    user_id = current_user["user_id"]
    connection = get_connection()
    try:
        chat = connection.execute(
            "SELECT chat_id, user1_id, user2_id FROM chats WHERE chat_id = ?",
            (chat_id,),
        ).fetchone()
        if chat is None:
            raise HTTPException(status_code=404, detail="Chat not found")
        if user_id not in (chat["user1_id"], chat["user2_id"]):
            raise HTTPException(
                status_code=403,
                detail="User is not a participant in this chat",
            )

        state = connection.execute(
            """
            SELECT cleared_through_message_id, deleted_through_message_id,
                   last_read_message_id
            FROM user_chat_state WHERE user_id = ? AND chat_id = ?
            """,
            (user_id, chat_id),
        ).fetchone()
        cutoff = max(
            state["cleared_through_message_id"] if state else 0,
            (state["deleted_through_message_id"] or 0) if state else 0,
        )
        through_message_id = (
            request.through_message_id
            if request is not None
            else None
        )
        if through_message_id is not None and through_message_id < 0:
            raise HTTPException(
                status_code=400,
                detail="Read watermark cannot be negative",
            )
        if through_message_id is not None and through_message_id > 0:
            belongs_to_chat = connection.execute(
                "SELECT 1 FROM messages WHERE chat_id = ? AND message_id = ?",
                (chat_id, through_message_id),
            ).fetchone()
            if belongs_to_chat is None:
                raise HTTPException(
                    status_code=400,
                    detail="Read watermark must refer to a message in this chat",
                )

        message_limit = (
            through_message_id
            if through_message_id is not None
            else None
        )
        latest_visible = connection.execute(
            """
            SELECT COALESCE(MAX(message_id), 0) AS message_id
            FROM messages
            WHERE chat_id = ? AND message_id > ?
              AND (? IS NULL OR message_id <= ?)
            """,
            (chat_id, cutoff, message_limit, message_limit),
        ).fetchone()["message_id"]

        current_read = state["last_read_message_id"] if state else 0
        if latest_visible > current_read:
            connection.execute(
                """
                INSERT INTO user_chat_state
                    (user_id, chat_id, cleared_through_message_id,
                     deleted_through_message_id, last_read_message_id,
                     updated_at)
                VALUES (?, ?, 0, NULL, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(user_id, chat_id) DO UPDATE SET
                    last_read_message_id = MAX(
                        user_chat_state.last_read_message_id,
                        excluded.last_read_message_id
                    ),
                    updated_at = CURRENT_TIMESTAMP
                """,
                (user_id, chat_id, latest_visible),
            )
            connection.commit()
            realtime_hub.publish((user_id,), {
                "type": "chat.read", "chat_id": chat_id, "message_id": latest_visible,
            })

        return {
            "chat_id": chat_id,
            "last_read_message_id": max(current_read, latest_visible),
        }
    finally:
        connection.close()


@app.delete("/chats/{chat_id}/messages")
def clear_chat_history(
    chat_id: DatabaseId,
    current_user: dict = Depends(get_current_user),
):
    connection = get_connection()
    try:
        with connection:
            result = clear_chat_for_user(
                connection,
                current_user["user_id"],
                chat_id,
            )
        _cancel_analysis_progress_for_chat(current_user["user_id"], chat_id)
        realtime_hub.publish((current_user["user_id"],), {"type": "chat.changed", "chat_id": chat_id})
        return {"message": "Chat history cleared", **result}
    except ChatNotFoundError:
        raise HTTPException(status_code=404, detail="Chat not found")
    except NotChatParticipantError:
        raise HTTPException(status_code=403, detail="User is not a participant in this chat")
    finally:
        connection.close()


@app.delete("/chats/{chat_id}")
def hide_chat(
    chat_id: DatabaseId,
    current_user: dict = Depends(get_current_user),
):
    connection = get_connection()
    try:
        with connection:
            result = delete_chat_for_user(
                connection,
                current_user["user_id"],
                chat_id,
            )
        _cancel_analysis_progress_for_chat(current_user["user_id"], chat_id)
        realtime_hub.publish((current_user["user_id"],), {"type": "chat.changed", "chat_id": chat_id})
        return {"message": "Chat deleted from your chat list", **result}
    except ChatNotFoundError:
        raise HTTPException(status_code=404, detail="Chat not found")
    except NotChatParticipantError:
        raise HTTPException(status_code=403, detail="User is not a participant in this chat")
    finally:
        connection.close()


@app.delete("/account")
def delete_account(
    request: DeleteAccountRequest,
    current_user: dict = Depends(get_current_user),
):
    connection = get_connection()
    try:
        account = connection.execute(
            "SELECT password_hash FROM users WHERE user_id = ? AND is_active = 1",
            (current_user["user_id"],),
        ).fetchone()
        if account is None or not verify_password(request.password, account["password_hash"]):
            raise HTTPException(status_code=403, detail="Password confirmation failed")

        try:
            paths = delete_account_for_user(
                connection,
                current_user["user_id"],
                f"deleted-{uuid.uuid4()}",
                hash_password(secrets.token_urlsafe(48)),
            )
        except (AccountNotFoundError, AccountAlreadyDeletedError):
            raise HTTPException(status_code=404, detail="Account not found")

        files_removed = remove_unreferenced_files(
            connection,
            paths,
            FILES_DIR,
        )
        files_pending = len(
            unreferenced_file_paths(connection, paths, FILES_DIR)
        )
        return {
            "message": (
                "Account deleted successfully"
                if files_pending == 0
                else "Account deleted; some unreferenced files could not be removed"
            ),
            "files_removed": len(files_removed),
            "files_removal_pending": files_pending,
        }
    finally:
        connection.close()


# ============================================================
# SEND TEXT MESSAGE
# ============================================================

# Persist the message and its receiver-scoped analysis job atomically.
@app.post("/messages/send")
def send_message(
    message: MessageRequest,
    current_user: dict = Depends(get_current_user)
):

    require_user_id(current_user, message.sender_id)

    connection = get_connection()

    # --------------------------------------------------------
    # Check chat
    # --------------------------------------------------------

    chat = connection.execute(
        """
        SELECT
            chat_id,
            user1_id,
            user2_id
        FROM chats
        WHERE chat_id = ?
        """,
        (message.chat_id,)
    ).fetchone()

    if not chat:

        connection.close()

        raise HTTPException(
            status_code=404,
            detail="Chat not found"
        )

    # --------------------------------------------------------
    # Check sender
    # --------------------------------------------------------

    sender = connection.execute(
        """
        SELECT user_id
        FROM users
        WHERE user_id = ?
        """,
        (message.sender_id,)
    ).fetchone()

    if not sender:

        connection.close()

        raise HTTPException(
            status_code=404,
            detail="Sender not found"
        )

    # --------------------------------------------------------
    # Check recipient
    # --------------------------------------------------------

    recipient = connection.execute(
        """
        SELECT user_id, is_active
        FROM users
        WHERE user_id = ?
        """,
        (message.recipient_id,)
    ).fetchone()

    if not recipient:

        connection.close()

        raise HTTPException(
            status_code=404,
            detail="Recipient not found"
        )

    if not recipient["is_active"]:
        connection.close()
        raise HTTPException(
            status_code=404,
            detail="Recipient not found"
        )

    # --------------------------------------------------------
    # Check that sender and recipient belong to chat
    # --------------------------------------------------------

    valid_participants = (
        (
            chat["user1_id"]
            == message.sender_id
            and
            chat["user2_id"]
            == message.recipient_id
        )
        or
        (
            chat["user2_id"]
            == message.sender_id
            and
            chat["user1_id"]
            == message.recipient_id
        )
    )

    if not valid_participants:

        connection.close()

        raise HTTPException(
            status_code=400,
            detail="Sender and recipient do not belong to this chat"
        )

    existing_message = find_idempotent_message(
        connection,
        chat_id=message.chat_id,
        sender_id=message.sender_id,
        recipient_id=message.recipient_id,
        client_message_id=message.client_message_id,
        message_text=message.message_text,
    )
    if existing_message is not None:
        connection.close()
        _schedule_pending_message_analysis(
            existing_message["message_id"],
            message.recipient_id,
        )
        return {
            "message": "Message already sent",
            "message_id": existing_message["message_id"],
            "sent_at": existing_message["sent_at"],
        }

    # --------------------------------------------------------
    # Store message
    # --------------------------------------------------------

    connection.execute("BEGIN IMMEDIATE")
    next_message_number = connection.execute(
        "SELECT COALESCE(MAX(message_number), 0) + 1 AS next_number FROM messages WHERE chat_id = ? AND message_number > 0",
        (message.chat_id,),
    ).fetchone()["next_number"]
    sent_at = get_ist_time()
    analysis_job_id = None
    try:
        cursor = connection.execute(
            """
            INSERT INTO messages
            (
                chat_id,
                message_number,
                sender_id,
                message_text,
                client_message_id,
                sent_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                message.chat_id,
                next_message_number,
                message.sender_id,
                message.message_text,
                message.client_message_id,
                sent_at
            )
        )
    except sqlite3.IntegrityError as error:
        try:
            duplicate = find_idempotent_message(
                connection,
                chat_id=message.chat_id,
                sender_id=message.sender_id,
                recipient_id=message.recipient_id,
                client_message_id=message.client_message_id,
                message_text=message.message_text,
            )
        finally:
            connection.close()
        if duplicate is not None:
            _schedule_pending_message_analysis(
                duplicate["message_id"],
                message.recipient_id,
            )
            return {
                "message": "Message already sent",
                "message_id": duplicate["message_id"],
                "sent_at": duplicate["sent_at"],
            }
        raise error

    message_id = cursor.lastrowid
    mark_chat_visible_on_send(
        connection,
        current_user["user_id"],
        message.chat_id,
    )
    analysis_job_id = _queue_received_message_analysis(
        connection,
        message_id,
        message.recipient_id,
        message.sender_id,
    )

    connection.commit()
    connection.close()
    realtime_hub.publish((message.sender_id, message.recipient_id), {
        "type": "message.created", "chat_id": message.chat_id,
        "message_id": message_id, "sender_id": message.sender_id,
        "recipient_id": message.recipient_id,
    })
    _schedule_analysis_job(analysis_job_id)

    return {
        "message": "Message sent successfully",
        "message_id": message_id,
        "sent_at": sent_at
    }

# ============================================================
# GET MESSAGES
# ============================================================

# Chat reads are snapshots. Automatic analysis starts when an eligible
# incoming message is persisted, never because a conversation was opened.
@app.get("/messages/{chat_id}")
def get_messages(
    chat_id: DatabaseId,
    current_user: dict = Depends(get_current_user),
    limit: Annotated[int | None, Query(ge=1, le=200)] = None,
    before_message_id: DatabaseId | None = None,
    after_message_id: Annotated[int | None, Query(ge=0, le=MAX_SQLITE_ID)] = None,
    search: Annotated[str | None, Query(max_length=500)] = None,
):
    """Read a recent/older/delta page; legacy callers may still request history.

    Message IDs are durable delivery cursors. Older pages use the existing
    chronological index so equal timestamps and imported history remain stable.
    No GET schedules analysis or changes message/read state.
    """
    if before_message_id is not None and after_message_id is not None:
        raise HTTPException(status_code=400, detail="Choose an older or a newer message cursor, not both")
    connection = get_connection()
    try:
        chat = connection.execute(
            "SELECT chat_id, user1_id, user2_id FROM chats WHERE chat_id = ?", (chat_id,)
        ).fetchone()
        if chat is None:
            raise HTTPException(status_code=404, detail="Chat not found")
        user_id = current_user["user_id"]
        if user_id not in (chat["user1_id"], chat["user2_id"]):
            raise HTTPException(status_code=403, detail="User is not a participant in this chat")
        state = connection.execute(
            """SELECT cleared_through_message_id, deleted_through_message_id
               FROM user_chat_state WHERE user_id = ? AND chat_id = ?""", (user_id, chat_id)
        ).fetchone()
        cutoff = max(state["cleared_through_message_id"] if state else 0,
                     (state["deleted_through_message_id"] or 0) if state else 0)
        parameters = [user_id, get_ist_time(), user_id, user_id, user_id, user_id, chat_id, cutoff]
        cursor_clause = ""
        if before_message_id is not None:
            anchor = connection.execute(
                "SELECT sent_at, message_id FROM messages WHERE chat_id = ? AND message_id = ?",
                (chat_id, before_message_id),
            ).fetchone()
            if anchor is None:
                raise HTTPException(status_code=400, detail="Message cursor must belong to this chat")
            cursor_clause = " AND (messages.sent_at, messages.message_id) < (?, ?)"
            parameters.extend((anchor["sent_at"], anchor["message_id"]))
        elif after_message_id is not None:
            cursor_clause = " AND messages.message_id > ?"
            parameters.append(after_message_id)
        if search and search.strip():
            # INSTR treats %, _ and backslashes literally. Search scans only
            # this chat's source columns and loads analysis for matched rows.
            # SQLite's built-in LOWER handles ASCII only; keep the browser's
            # previous Unicode lowercase search behavior for older messages.
            connection.create_function("securechat_lower", 1,
                                       lambda value: (value or "").lower(), deterministic=True)
            cursor_clause += " AND (INSTR(securechat_lower(messages.message_text), ?) > 0 OR INSTR(securechat_lower(messages.attachment_name), ?) > 0)"
            parameters.extend((search.strip().lower(), search.strip().lower()))
        if limit is None:
            order_clause = "messages.sent_at ASC, messages.message_id ASC"
        elif after_message_id is not None:
            order_clause = "messages.message_id ASC"
        else:
            order_clause = "messages.sent_at DESC, messages.message_id DESC"
        limit_clause = " LIMIT ?" if limit is not None else ""
        if limit is not None:
            parameters.append(limit + 1)
        messages = connection.execute(
            """
            SELECT messages.message_id, messages.message_number, messages.chat_id,
                   messages.sender_id,
                   CASE WHEN users.is_active = 1 THEN users.username ELSE 'Deleted Account' END AS sender_username,
                   messages.message_text, messages.attachment_type,
                   messages.attachment_path, messages.attachment_name, messages.url, messages.sent_at,
                   COALESCE(user_chat_state.message_number_offset, 0) AS message_number_offset,
                   ai_analysis.analysis_result AS ai_analysis,
                   ai_analysis.analysis_time AS ai_analysis_time,
                   ai_analysis.analysis_id AS ai_analysis_id,
                   CASE WHEN saved_sender.contact_id IS NULL THEN 'unknown_sender'
                        ELSE 'saved_contact' END AS receiver_sender_status,
                   (SELECT reports.report_id FROM reports
                    WHERE reports.analysis_id = ai_analysis.analysis_id
                      AND reports.recipient_id = ? AND reports.sender_id = messages.sender_id
                      AND reports.sender_status = 'unknown_sender' AND reports.expires_at > ?
                      AND NOT EXISTS (SELECT 1 FROM contacts
                                      WHERE contacts.user_id = ? AND contacts.contact_user_id = messages.sender_id)
                    ORDER BY reports.report_id DESC LIMIT 1) AS saved_report_id
            FROM messages
            JOIN users ON messages.sender_id = users.user_id
            LEFT JOIN ai_analysis ON ai_analysis.analysis_id = (
                SELECT candidate.analysis_id FROM ai_analysis AS candidate
                WHERE candidate.message_id = messages.message_id AND candidate.recipient_id = ?
                ORDER BY candidate.analysis_id DESC LIMIT 1)
            LEFT JOIN user_chat_state ON user_chat_state.user_id = ?
                AND user_chat_state.chat_id = messages.chat_id
            LEFT JOIN contacts AS saved_sender ON saved_sender.user_id = ?
                AND saved_sender.contact_user_id = messages.sender_id
            WHERE messages.chat_id = ? AND messages.message_id > ?
            """ + cursor_clause + " ORDER BY " + order_clause + limit_clause,
            parameters,
        ).fetchall()
        has_more = limit is not None and len(messages) > limit
        if limit is not None:
            messages = messages[:limit]
        messages = sorted(messages, key=lambda item: (item["sent_at"], item["message_id"]))
    finally:
        connection.close()

    message_rows = []
    for message in messages:
        message_data = dict(message)
        message_data["message_number"] = max(
            1,
            int(message_data.get("message_number") or message_data["message_id"])
            - int(message_data.pop("message_number_offset", 0) or 0),
        )
        stored_attachment_path = message_data.get("attachment_path")
        try:
            message_data["ai_analysis"] = json.loads(
                message_data["ai_analysis"]
            ) if message_data["ai_analysis"] else None
        except (TypeError, json.JSONDecodeError):
            message_data["ai_analysis"] = None
        message_data["ai_analysis"] = _normalize_saved_analysis_for_response(
            message_data["ai_analysis"]
        )
        analysis_id = message_data.pop("ai_analysis_id", None)
        saved_report_id = message_data.pop("saved_report_id", None)
        if isinstance(message_data["ai_analysis"], dict):
            message_data["ai_analysis"]["analysis_id"] = analysis_id
            message_data["ai_analysis"]["report_id"] = saved_report_id
        message_data.pop("ai_analysis_time", None)

        if message_data["sender_id"] != current_user["user_id"]:
            sender_status = message_data.pop("receiver_sender_status")
            message_data["sender_status"] = sender_status

            if sender_status == "saved_contact":
                # Contact status is directional and may have changed since a
                # previous fetch. Saved contacts receive a normal message view
                # without a cached security result.
                message_data["ai_analysis"] = None
            elif sender_status == "unknown_sender":
                message_data["sender_username"] = None
        else:
            message_data.pop("receiver_sender_status", None)
            # The recipient runs and sees incoming-content analysis.
            # Do not expose that analysis in the sender's own chat view.
            message_data["ai_analysis"] = None

        # The storage path is used internally for analysis, but clients only
        # need the generated opaque name for the authenticated download route.
        message_data["attachment_path"] = public_attachment_reference(
            stored_attachment_path
        )

        message_rows.append(message_data)

    # A concurrent clear/hide cannot resurrect an older fetched page. Only the
    # tiny visibility watermark is needed; rereading every message ID is O(N).
    connection = get_connection()
    try:
        state = connection.execute(
            """SELECT cleared_through_message_id, deleted_through_message_id
               FROM user_chat_state WHERE user_id = ? AND chat_id = ?""", (user_id, chat_id)
        ).fetchone()
        latest_cutoff = max(state["cleared_through_message_id"] if state else 0,
                            (state["deleted_through_message_id"] or 0) if state else 0)
    finally:
        connection.close()
    message_rows = [message for message in message_rows if message["message_id"] > latest_cutoff]
    return {
        "chat_id": chat_id,
        "messages": message_rows,
        "has_more": has_more,
        "next_before_message_id": message_rows[0]["message_id"] if message_rows else None,
        "latest_message_id": max((message["message_id"] for message in message_rows), default=None),
        "cleared_before_message_id": latest_cutoff,
    }


@app.post("/messages/{message_id}/analysis/refresh")
def refresh_message_analysis(
    message_id: DatabaseId,
    current_user: dict = Depends(get_current_user),
    analysis_request_id: str | None = Header(default=None, alias="X-Analysis-Request-ID"),
):
    """Re-run one unknown-sender analysis for its authenticated recipient."""
    if analysis_request_id is not None:
        try:
            analysis_request_id = str(uuid.UUID(analysis_request_id))
        except (ValueError, AttributeError):
            raise HTTPException(status_code=400, detail="Invalid analysis request ID")

    connection = get_connection()
    try:
        message = connection.execute(
            """
            SELECT messages.message_id, messages.message_number, messages.chat_id, messages.sender_id,
                   messages.message_text, messages.attachment_type,
                   messages.attachment_path, messages.attachment_name,
                   messages.url, messages.sent_at,
                   chats.user1_id, chats.user2_id,
                   COALESCE(user_chat_state.cleared_through_message_id, 0) AS cleared_through_message_id,
                   COALESCE(user_chat_state.deleted_through_message_id, 0) AS deleted_through_message_id
                   ,COALESCE(user_chat_state.message_number_offset, 0) AS message_number_offset
            FROM messages
            JOIN chats ON chats.chat_id = messages.chat_id
            LEFT JOIN user_chat_state
              ON user_chat_state.chat_id = chats.chat_id
             AND user_chat_state.user_id = ?
            WHERE messages.message_id = ?
            """,
            (current_user["user_id"], message_id),
        ).fetchone()
    finally:
        connection.close()

    if message is None:
        raise HTTPException(status_code=404, detail="Message not found")

    user_id = current_user["user_id"]
    if user_id not in (message["user1_id"], message["user2_id"]):
        raise HTTPException(status_code=403, detail="User is not a participant in this chat")
    if message_id <= max(
        message["cleared_through_message_id"],
        message["deleted_through_message_id"],
    ):
        raise HTTPException(status_code=404, detail="Message not found")
    if user_id == message["sender_id"]:
        raise HTTPException(status_code=403, detail="Only the receiving participant can refresh this analysis")

    sender_status = get_sender_status(user_id, message["sender_id"])
    if sender_status != "unknown_sender":
        raise HTTPException(status_code=409, detail="Analysis refresh is available only for unknown senders")

    stored_path = message["attachment_path"] or ""
    analysis_path = stored_path
    has_attachment = bool(message["attachment_type"] or stored_path)
    if has_attachment:
        root = os.path.realpath(FILES_DIR)
        if stored_path:
            analysis_path = os.path.realpath(stored_path)
            try:
                path_is_managed = os.path.commonpath((root, analysis_path)) == root
            except ValueError:
                path_is_managed = False
        else:
            path_is_managed = False

        if not path_is_managed or not os.path.isfile(analysis_path):
            extension = os.path.splitext(message["attachment_name"] or "")[1]
            if not re.fullmatch(r"\.[A-Za-z0-9]{1,10}", extension):
                extension = ".bin"
            analysis_path = os.path.join(root, f"missing-attachment-{message_id}{extension}")

    message_data = {
        "message_id": message["message_id"],
        "chat_id": message["chat_id"],
        "sender_id": message["sender_id"],
        "message_text": message["message_text"] or "",
        "attachment_type": message["attachment_type"],
        "attachment_path": analysis_path,
        "attachment_name": message["attachment_name"],
        "url": message["url"] or "",
        "sent_at": message["sent_at"],
        "message_number": max(
            1,
            message["message_number"] - message["message_number_offset"],
        ),
    }

    persistent_job_id = _prepare_refresh_analysis_job(
        message_data,
        user_id,
    )

    if analysis_request_id:
        _new_analysis_progress_session(
            analysis_request_id,
            user_id,
            message["chat_id"],
        )

    def mark_waiting() -> None:
        _update_analysis_progress(
            analysis_request_id,
            phase="analyzing",
            message="Waiting for the active security analysis of this message.",
            waiting_message_id=message_id,
            waiting_message_number=message_data["message_number"],
        )

    with _lock_message_analysis(
        message_id,
        user_id,
        on_wait=mark_waiting,
    ) as waited_for_analysis:
        if waited_for_analysis:
            latest_result, _ = _latest_saved_ai_analysis(message_id, user_id)
        else:
            latest_result = None

        if latest_result is None:
            analysis_result = _run_receiver_analysis(
                message_data,
                user_id,
                sender_status,
                analysis_request_id,
                force_refresh=True,
                persistent_job_id=persistent_job_id,
            )
        else:
            analysis_result = latest_result

    incomplete = (
        not isinstance(analysis_result, dict)
        or (analysis_result.get("refresh_attempt") or {}).get("status") == "failed"
        or (analysis_result.get("llm_analysis") or {}).get("analysis_status") in {"incomplete", "failed"}
        or (analysis_result.get("file_analysis") or {}).get("analysis_status")
        in {"partial", "unsupported", "unsupported_or_corrupt"}
    )
    if analysis_request_id:
        _update_analysis_progress(
            analysis_request_id,
            status="failed" if incomplete else "completed",
            phase="failed" if incomplete else "completed",
            message=(
                "The refreshed analysis is incomplete. Do not treat this content as cleared or safe."
                if incomplete
                else "The security analysis was refreshed successfully."
            ),
            waiting_message_id=None,
            waiting_message_number=None,
        )

    return {
        "message_id": message["message_id"],
        "chat_id": message["chat_id"],
        "sender_id": message["sender_id"],
        "sender_username": None,
        "message_text": message["message_text"] or "",
        "attachment_type": message["attachment_type"],
        "attachment_path": public_attachment_reference(stored_path),
        "attachment_name": message["attachment_name"],
        "url": message["url"],
        "sent_at": message["sent_at"],
        "sender_status": sender_status,
        "ai_analysis": analysis_result,
    }


@app.get("/analysis-progress/{request_id}")
def get_analysis_progress(
    request_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Return progress for a message-fetch request owned by this user."""
    try:
        canonical_request_id = str(uuid.UUID(request_id))
    except (ValueError, AttributeError):
        raise HTTPException(status_code=404, detail="Analysis progress not found")

    snapshot = _read_analysis_progress(canonical_request_id, current_user["user_id"])
    if snapshot is None:
        # Do not reveal whether another user's request ID exists.
        raise HTTPException(status_code=404, detail="Analysis progress not found")
    return snapshot


@app.get("/chats/{chat_id}/analysis-jobs")
def get_chat_analysis_jobs(
    chat_id: DatabaseId,
    current_user: dict = Depends(get_current_user),
    limit: Annotated[int | None, Query(ge=1, le=500)] = None,
):
    """Return persisted receiver jobs for visible unknown-sender messages."""
    user_id = current_user["user_id"]
    connection = get_connection()
    try:
        chat = connection.execute(
            "SELECT chat_id, user1_id, user2_id FROM chats WHERE chat_id = ?",
            (chat_id,),
        ).fetchone()
        if chat is None:
            raise HTTPException(status_code=404, detail="Chat not found")
        if user_id not in (chat["user1_id"], chat["user2_id"]):
            raise HTTPException(status_code=403, detail="User is not a participant in this chat")

        state = connection.execute(
            """
            SELECT cleared_through_message_id, deleted_through_message_id
            FROM user_chat_state
            WHERE user_id = ? AND chat_id = ?
            """,
            (user_id, chat_id),
        ).fetchone()
        cutoff = max(
            state["cleared_through_message_id"] if state else 0,
            (state["deleted_through_message_id"] or 0) if state else 0,
        )
        job_window = ""
        job_parameters = [user_id, chat_id, user_id, cutoff]
        if limit is not None:
            # Preserve every active job, including work on older loaded pages;
            # only historical terminal progress is bounded in modern clients.
            job_window = """ AND (analysis_jobs.status IN ('queued','running') OR analysis_jobs.job_id IN (
                SELECT recent.job_id FROM analysis_jobs AS recent
                JOIN messages AS recent_message ON recent_message.message_id = recent.message_id
                WHERE recent.recipient_id = ? AND recent_message.chat_id = ?
                  AND recent_message.message_id > ?
                ORDER BY recent_message.message_id DESC LIMIT ?)) """
            job_parameters.extend((user_id, chat_id, cutoff, limit))
        rows = connection.execute(
            """
            SELECT analysis_jobs.*, messages.message_number, messages.attachment_path,
                   COALESCE(user_chat_state.message_number_offset, 0) AS message_number_offset
            FROM analysis_jobs
            JOIN messages ON messages.message_id = analysis_jobs.message_id
            LEFT JOIN user_chat_state
              ON user_chat_state.user_id = analysis_jobs.recipient_id
             AND user_chat_state.chat_id = messages.chat_id
            WHERE analysis_jobs.recipient_id = ?
              AND messages.chat_id = ?
              AND messages.sender_id <> ?
              AND messages.message_id > ?
              AND NOT EXISTS (
                    SELECT 1 FROM contacts
                    WHERE contacts.user_id = analysis_jobs.recipient_id
                      AND contacts.contact_user_id = messages.sender_id
              )
            """ + job_window + " ORDER BY messages.message_id ASC",
            job_parameters,
        ).fetchall()
    finally:
        connection.close()

    jobs = []
    for row in rows:
        try:
            stages = json.loads(row["progress_json"] or "[]")
        except (TypeError, json.JSONDecodeError):
            stages = []
        if not isinstance(stages, list):
            stages = []
        if stages:
            stages = _normalize_analysis_job_stages(
                stages,
                has_attachment=bool(row["attachment_path"]),
                job_status=row["status"],
            )
        elapsed_seconds = None
        if row["started_at"]:
            try:
                started_at = datetime.strptime(row["started_at"], "%Y-%m-%d %H:%M:%S")
                ended_at = datetime.strptime(
                    row["finished_at"] or get_ist_time(),
                    "%Y-%m-%d %H:%M:%S",
                )
                elapsed_seconds = max(0, int((ended_at - started_at).total_seconds()))
            except (TypeError, ValueError):
                elapsed_seconds = None
        current_stage = next(
            (stage for stage in stages if isinstance(stage, dict) and stage.get("status") in {"running", "waiting"}),
            None,
        )
        jobs.append({
            "job_id": row["job_id"],
            "message_id": row["message_id"],
            "message_number": max(
                1,
                int(row["message_number"] or row["message_id"])
                - int(row["message_number_offset"] or 0),
            ),
            "status": row["status"],
            "current_stage_id": current_stage.get("id") if current_stage else None,
            "current_stage": (current_stage.get("detail") or current_stage.get("label")) if current_stage else None,
            "stages": stages,
            **calculate_stage_progress(stages, row["status"]),
            "error": row["error"],
            "elapsed_seconds": elapsed_seconds,
        })

    active = any(job["status"] in {"queued", "running"} for job in jobs)
    failed = any(job["status"] in {"failed", "timeout"} for job in jobs)
    limited = any(job["status"] in {"partial", "unsupported"} for job in jobs)
    cancelled = any(job["status"] in {"cancelled", "deleted"} for job in jobs)
    if active:
        status, phase = "running", "analyzing"
        queued = any(job["status"] == "queued" for job in jobs)
        message = (
            "One or more analyses are queued for an analysis worker."
            if queued
            else "Receiver security analysis is running."
        )
    elif failed:
        status, phase = "failed", "failed"
        message = "One or more security analyses failed or timed out. Do not treat them as cleared or safe."
    elif limited:
        status, phase = "completed_with_warnings", "completed_with_warnings"
        message = "Analysis completed with limitations. Do not treat affected content as cleared or safe."
    elif cancelled:
        status, phase = "cancelled", "cancelled"
        message = "One or more security analyses were cancelled."
    else:
        status, phase = "completed", "completed"
        message = "No security analysis is active."

    return {
        "request_id": f"chat-{chat_id}",
        "chat_id": chat_id,
        "waiting_message_id": None,
        "waiting_message_number": None,
        "status": status,
        "phase": phase,
        "message": message,
        "jobs": jobs,
    }


@app.get("/attachments/{stored_filename}")
def get_attachment(
    stored_filename: str,
    current_user: dict = Depends(get_current_user)
):
    """Serve an attachment only to a participant in its chat."""
    if (
        os.path.basename(stored_filename) != stored_filename
        or not re.fullmatch(
            r"[A-Fa-f0-9-]{36}(?:\.[A-Za-z0-9]{1,10})?",
            stored_filename
        )
    ):
        raise HTTPException(status_code=404, detail="Attachment not found")

    root = os.path.realpath(FILES_DIR)
    path = os.path.realpath(os.path.join(root, stored_filename))
    if os.path.commonpath((root, path)) != root:
        raise HTTPException(status_code=404, detail="Attachment not found")

    connection = get_connection()
    try:
        attachment = connection.execute(
            """
            SELECT messages.attachment_type, messages.attachment_name
            FROM messages
            JOIN chats ON chats.chat_id = messages.chat_id
            WHERE messages.attachment_path = ?
              AND ? IN (chats.user1_id, chats.user2_id)
            LIMIT 1
            """,
            (path, current_user["user_id"])
        ).fetchone()
    finally:
        connection.close()

    if attachment is None or not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Attachment not found")

    inline_image_types = {
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "image/bmp",
    }
    content_type = (attachment["attachment_type"] or "").lower()
    if content_type in inline_image_types:
        return FileResponse(path, media_type=content_type)

    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=attachment["attachment_name"] or stored_filename
    )


# ============================================================
# UPLOAD FILE
# ============================================================

@app.post("/upload")
def upload_file(
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user)
):

    if not file.filename:

        raise HTTPException(
            status_code=400,
            detail="Filename is required"
        )

    safe_filename = generate_safe_filename(
        file.filename
    )

    file_path = os.path.join(
        FILES_DIR,
        safe_filename
    )

    _save_upload_with_limit_sync(file, file_path)

    connection = get_connection()
    try:
        connection.execute(
            "INSERT INTO uploaded_files (owner_id, file_path) VALUES (?, ?)",
            (current_user["user_id"], os.path.realpath(file_path)),
        )
        connection.commit()
    except Exception:
        if os.path.exists(file_path):
            os.remove(file_path)
        raise
    finally:
        connection.close()

    return {
        "message": "File uploaded successfully",
        "filename": file.filename,
        "stored_filename": safe_filename
    }


# ============================================================
# SEND ATTACHMENT MESSAGE
# ============================================================

# Store the uploaded message and its receiver-scoped analysis job atomically.
@app.post("/messages/send-attachment")
def send_attachment_message(
    chat_id: int = Form(..., gt=0, le=MAX_SQLITE_ID),
    sender_id: int = Form(..., gt=0, le=MAX_SQLITE_ID),
    recipient_id: int = Form(..., gt=0, le=MAX_SQLITE_ID),
    message_text: str = Form(""),
    client_message_id: str | None = Form(None),
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user)
):

    require_user_id(current_user, sender_id)
    client_message_id = normalize_client_message_id(client_message_id)

    connection = get_connection()

    # --------------------------------------------------------
    # Check chat
    # --------------------------------------------------------

    chat = connection.execute(
        """
        SELECT
            chat_id,
            user1_id,
            user2_id
        FROM chats
        WHERE chat_id = ?
        """,
        (chat_id,)
    ).fetchone()

    if not chat:

        connection.close()

        raise HTTPException(
            status_code=404,
            detail="Chat not found"
        )

    # --------------------------------------------------------
    # Check sender
    # --------------------------------------------------------

    sender = connection.execute(
        """
        SELECT user_id
        FROM users
        WHERE user_id = ?
        """,
        (sender_id,)
    ).fetchone()

    if not sender:

        connection.close()

        raise HTTPException(
            status_code=404,
            detail="Sender not found"
        )

    # --------------------------------------------------------
    # Check recipient
    # --------------------------------------------------------

    recipient = connection.execute(
        """
        SELECT user_id, is_active
        FROM users
        WHERE user_id = ?
        """,
        (recipient_id,)
    ).fetchone()

    if not recipient:

        connection.close()

        raise HTTPException(
            status_code=404,
            detail="Recipient not found"
        )

    if not recipient["is_active"]:
        connection.close()
        raise HTTPException(
            status_code=404,
            detail="Recipient not found"
        )

    # --------------------------------------------------------
    # Check chat participants
    # --------------------------------------------------------

    valid_participants = (
        (
            chat["user1_id"]
            == sender_id
            and
            chat["user2_id"]
            == recipient_id
        )
        or
        (
            chat["user2_id"]
            == sender_id
            and
            chat["user1_id"]
            == recipient_id
        )
    )

    if not valid_participants:

        connection.close()

        raise HTTPException(
            status_code=400,
            detail="Sender and recipient do not belong to this chat"
        )

    # --------------------------------------------------------
    # Save attachment
    # --------------------------------------------------------

    if not file.filename:

        connection.close()

        raise HTTPException(
            status_code=400,
            detail="Filename is required"
        )

    existing_message = find_idempotent_message(
        connection,
        chat_id=chat_id,
        sender_id=sender_id,
        recipient_id=recipient_id,
        client_message_id=client_message_id,
        message_text=message_text,
        attachment_name=file.filename,
        attachment_type=file.content_type,
    )
    if existing_message is not None:
        connection.close()
        _schedule_pending_message_analysis(
            existing_message["message_id"],
            recipient_id,
        )
        return attachment_message_response(
            message="Message already sent",
            message_id=existing_message["message_id"],
            filename=existing_message["attachment_name"],
            file_path=existing_message["attachment_path"],
            attachment_type=existing_message["attachment_type"],
            sent_at=existing_message["sent_at"],
        )

    connection.close()

    safe_filename = generate_safe_filename(
        file.filename
    )

    file_path = os.path.join(
        FILES_DIR,
        safe_filename
    )

    _save_upload_with_limit_sync(file, file_path)

    # --------------------------------------------------------
    # Save message
    # --------------------------------------------------------

    connection = get_connection()
    sent_at = get_ist_time()
    try:
        connection.execute("BEGIN IMMEDIATE")
        next_message_number = connection.execute(
            "SELECT COALESCE(MAX(message_number), 0) + 1 AS next_number FROM messages WHERE chat_id = ? AND message_number > 0",
            (chat_id,),
        ).fetchone()["next_number"]
        cursor = connection.execute(
            """
            INSERT INTO messages
            (
                chat_id,
                message_number,
                sender_id,
                message_text,
                attachment_type,
                attachment_path,
                attachment_name,
                client_message_id,
                sent_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                chat_id,
                next_message_number,
                sender_id,
                message_text,
                file.content_type,
                file_path,
                file.filename,
                client_message_id,
                sent_at
            )
        )

        message_id = cursor.lastrowid
        mark_chat_visible_on_send(
            connection,
            current_user["user_id"],
            chat_id,
        )
        analysis_job_id = _queue_received_message_analysis(
            connection,
            cursor.lastrowid,
            recipient_id,
            sender_id,
        )
        connection.commit()
    except sqlite3.IntegrityError as error:
        connection.rollback()
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
        except OSError:
            logger.exception("Failed to remove duplicate attachment upload")
        existing_message = find_idempotent_message(
            connection,
            chat_id=chat_id,
            sender_id=sender_id,
            recipient_id=recipient_id,
            client_message_id=client_message_id,
            message_text=message_text,
            attachment_name=file.filename,
            attachment_type=file.content_type,
        )
        if existing_message is not None:
            _schedule_pending_message_analysis(
                existing_message["message_id"],
                recipient_id,
            )
            return attachment_message_response(
                message="Message already sent",
                message_id=existing_message["message_id"],
                filename=existing_message["attachment_name"],
                file_path=existing_message["attachment_path"],
                attachment_type=existing_message["attachment_type"],
                sent_at=existing_message["sent_at"],
            )
        raise error
    except Exception:
        connection.rollback()
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
        except OSError:
            logger.exception("Failed to remove attachment after message-save failure")
        raise
    finally:
        connection.close()

    realtime_hub.publish((sender_id, recipient_id), {
        "type": "message.created", "chat_id": chat_id,
        "message_id": message_id, "sender_id": sender_id, "recipient_id": recipient_id,
    })
    _schedule_analysis_job(analysis_job_id)

    return attachment_message_response(
        message="Attachment message sent successfully",
        message_id=message_id,
        filename=file.filename,
        file_path=file_path,
        attachment_type=file.content_type,
        sent_at=sent_at,
    )
