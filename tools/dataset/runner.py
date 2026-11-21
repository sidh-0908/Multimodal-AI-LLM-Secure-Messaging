"""Run the supplied dataset through isolated real attachment/receiver/report APIs.

Only this trusted harness is executed. Dataset bytes are opened as attachment
data and inspected by the application's static parsers. All model requests go
to the configured loopback Ollama service; nothing is sent to hosted models.

Examples (from the repository root):
    backend\\venv\\Scripts\\python.exe tools/dataset/runner.py --phase baseline --limit 2
    backend\\venv\\Scripts\\python.exe tools/dataset/runner.py --phase baseline --resume
    backend\\venv\\Scripts\\python.exe tools/dataset/runner.py --phase final --numbers 1,2,3

Each file gets a new trusted Python worker process, a bounded wall timeout and
an atomic JSON checkpoint. The isolated phase database retains the real saved
messages, durable jobs, assessments and report snapshots for inspection.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import csv
import functools
import hashlib
import ipaddress
import importlib.metadata
import json
import os
import platform
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
import traceback
from urllib.parse import urlsplit
import uuid


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ARTIFACTS = ROOT / ".validation-dataset-115"


def now():
    return datetime.now(timezone.utc).isoformat()


def serializable(value):
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes):
        return {"byte_count": len(value), "sha256": hashlib.sha256(value).hexdigest()}
    raise TypeError(type(value).__name__)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=serializable), encoding="utf-8")
    temporary.replace(path)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def within_workspace(path):
    resolved = path.resolve()
    if resolved == ROOT or ROOT not in resolved.parents:
        raise ValueError("Dataset artifacts must be in an isolated directory inside the workspace")
    return resolved


def ensure_local_model():
    host = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
    parsed = urlsplit(host)
    hostname = parsed.hostname or ""
    if hostname != "localhost":
        try:
            if not ipaddress.ip_address(hostname).is_loopback:
                raise ValueError("Ollama must use a local loopback host for this dataset")
        except ValueError:
            raise ValueError("Ollama must use a local loopback host for this dataset") from None
    if parsed.scheme not in {"http", "https"} or parsed.username or parsed.password:
        raise ValueError("Unsupported Ollama host configuration")
    return host


def entries_from_manifest(path):
    data = read_json(path)
    entries = data if isinstance(data, list) else data["files"]
    numbers = [int(entry["file_number"]) for entry in entries]
    if len(numbers) != len(set(numbers)):
        raise ValueError("Dataset manifest contains duplicate file numbers")
    return sorted(entries, key=lambda entry: int(entry["file_number"]))


def source_hashes(source_root):
    files = sorted((source_root / "ai_engine").glob("*.py")) + sorted((source_root / "backend").glob("*.py"))
    return {str(path.relative_to(source_root)).replace("\\", "/"): file_sha256(path) for path in files}


def runtime_configuration(source_root):
    """Record reproducible, non-secret settings without importing application code."""
    import re

    setting_names = set()
    for package in ("ai_engine", "backend"):
        for source in (source_root / package).glob("*.py"):
            setting_names.update(re.findall(
                r'["\']((?:OLLAMA|SECURECHAT)_[A-Z0-9_]+)["\']',
                source.read_text(encoding="utf-8"),
            ))
    # Keys and paths for authentication are irrelevant to model comparisons.
    setting_names = {name for name in setting_names if not any(
        part in name for part in ("SECRET", "TOKEN", "KEY", "PASSWORD")
    )}
    dependencies = {}
    for package in ("ollama", "httpx", "fastapi", "pydantic", "Pillow", "pytesseract",
                    "PyMuPDF", "pefile", "py7zr", "rarfile", "xlrd", "olefile"):
        try:
            dependencies[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            dependencies[package] = None
    return {
        "python": platform.python_version(), "platform": platform.platform(),
        "dependencies": dependencies,
        "environment_overrides": {name: os.environ[name] for name in sorted(setting_names) if name in os.environ},
        "forced_worker_settings": {"SECURECHAT_MAX_CONCURRENT_ANALYSIS_JOBS": "1"},
        "defaults_defined_by_source_sha256": True,
    }


class Telemetry:
    """Observe real calls without replacing parser/model results."""

    def __init__(self, destination):
        self.destination = destination
        self.started = time.perf_counter()
        self.timings = defaultdict(list)
        self.events = []
        self.model_calls = []
        self.patches = []
        self.peak_rss_bytes = None
        self.initial_rss_bytes = None
        self.sampling_available = False
        self.stop_sampling = threading.Event()
        self.sampler = None

    def elapsed(self):
        return round(time.perf_counter() - self.started, 6)

    def wrap(self, module, name, metric, *, capture_model=False):
        original = getattr(module, name, None)
        if not callable(original):
            return

        @functools.wraps(original)
        def observed(*args, **kwargs):
            start = time.perf_counter()
            record = {"function": f"{module.__name__}.{name}", "started_seconds": self.elapsed()}
            model_record = None
            if capture_model:
                model_record = {"request_number": len(self.model_calls) + 1, "function": name, "started_seconds": self.elapsed(), "status": "running"}
                self.model_calls.append(model_record)
                # Prompts/outputs stay in local ignored artifacts. The console
                # and aggregate CSV never contain source or model prompt text.
                write_json(self.destination / "inference" / f"{model_record['request_number']:02d}-request.json",
                           {"args": args, "kwargs": kwargs})
                self.save()
            try:
                result = original(*args, **kwargs)
                record["status"] = "returned"
                if model_record is not None:
                    response = result.model_dump(mode="json") if hasattr(result, "model_dump") else result
                    write_json(self.destination / "inference" / f"{model_record['request_number']:02d}-response.json", response)
                    if isinstance(response, dict):
                        for key in ("model", "done", "done_reason", "total_duration", "load_duration", "prompt_eval_count",
                                    "prompt_eval_duration", "eval_count", "eval_duration"):
                            model_record[key] = response.get(key)
                    model_record["status"] = "returned"
                return result
            except BaseException as error:
                record["status"] = "raised"
                record["error_type"] = type(error).__name__
                if model_record is not None:
                    model_record["status"] = "raised"
                    model_record["error_type"] = type(error).__name__
                    # Exception strings are stored locally, never printed.
                    model_record["error"] = str(error)
                raise
            finally:
                record["duration_seconds"] = round(time.perf_counter() - start, 6)
                self.timings[metric].append(record)
                if model_record is not None:
                    model_record["duration_seconds"] = record["duration_seconds"]
                self.save()

        self.patches.append((module, name, original))
        setattr(module, name, observed)

    def install(self, application):
        from ai_engine import ai_pipeline, confidence, evidence_extractor, file_analyzer
        from ai_engine import llm_processor, ocr_processor, pdf_processor, url_processor

        # Aliases imported by consumers are observed as well as module exports.
        for module, name, metric in (
            (application, "run_security_analysis", "complete_pipeline"),
            (application, "save_ai_analysis", "report_persistence"),
            (application, "ensure_result_confidence", "confidence_assessment"),
            (ai_pipeline, "analyze_file", "file_inspection"),
            (ai_pipeline, "extract_evidence", "evidence_extraction"),
            (ai_pipeline, "verify_evidence", "cross_verification"),
            (ai_pipeline, "analyze_with_llm", "llm_adapter"),
            (ai_pipeline, "validate_consistency", "output_validation"),
            (ai_pipeline, "ensure_result_confidence", "confidence_assessment"),
            (evidence_extractor, "analyze_urls", "url_analysis"),
            (file_analyzer, "analyze_url", "url_analysis"),
            (url_processor, "analyze_url", "url_analysis_member"),
            (file_analyzer, "get_basic_file_info", "mime_signature_identification"),
            (file_analyzer, "extract_image_text", "ocr"),
            (file_analyzer, "extract_image_text_from_image", "ocr"),
            (file_analyzer, "extract_pdf_text", "pdf_extraction"),
            (pdf_processor, "extract_image_text_from_image", "ocr"),
            (confidence, "calculate_confidence_assessment", "confidence_calculation"),
        ):
            self.wrap(module, name, metric)
        for name in (
            "extract_docx_text", "extract_xlsx_text", "extract_xls_text", "extract_pptx_text",
            "extract_legacy_ppt_text", "extract_rtf_text", "extract_open_document_text", "extract_legacy_doc_text",
            "extract_text_file", "inspect_text_file_stream", "extract_static_strings",
        ):
            self.wrap(file_analyzer, name, "text_extraction")
        for name in ("analyze_zip_archive", "analyze_tar_archive", "analyze_compressed_stream", "analyze_content_archive"):
            self.wrap(file_analyzer, name, "archive_inspection")
        for name in ("_run_chat", "_run_log_chat"):
            self.wrap(llm_processor, name, "llm_inference", capture_model=True)

        original_update = application._update_persistent_analysis_job

        @functools.wraps(original_update)
        def observed_progress(job_id, *args, **kwargs):
            self.events.append({"elapsed_seconds": self.elapsed(), "job_id": job_id, **kwargs})
            self.save()
            return original_update(job_id, *args, **kwargs)

        self.patches.append((application, "_update_persistent_analysis_job", original_update))
        application._update_persistent_analysis_job = observed_progress
        try:
            import psutil
            process = psutil.Process()
            self.initial_rss_bytes = process.memory_info().rss
            self.sampling_available = True

            def sample():
                while not self.stop_sampling.is_set():
                    try:
                        rss = process.memory_info().rss
                        for child in process.children(recursive=True):
                            try:
                                rss += child.memory_info().rss
                            except psutil.Error:
                                pass
                        self.peak_rss_bytes = max(self.peak_rss_bytes or 0, rss)
                    except psutil.Error:
                        pass
                    self.stop_sampling.wait(0.1)

            self.sampler = threading.Thread(target=sample, daemon=True)
            self.sampler.start()
        except ImportError:
            pass

    def summary(self):
        return {
            "elapsed_seconds": self.elapsed(),
            "timings_are_inclusive_not_additive": True,
            "timings": {key: {"calls": len(records), "total_seconds": round(sum(record["duration_seconds"] for record in records), 6),
                                "records": records} for key, records in self.timings.items()},
            "model_calls": self.model_calls,
            "progress_events": self.events,
            "memory": {"sampling_available": self.sampling_available, "sample_interval_seconds": 0.1,
                       "initial_worker_rss_bytes": self.initial_rss_bytes,
                       "peak_worker_and_descendants_rss_bytes": self.peak_rss_bytes,
                       "excludes_ollama_server": True},
        }

    def save(self):
        write_json(self.destination / "telemetry.json", self.summary())

    def close(self):
        self.stop_sampling.set()
        if self.sampler:
            self.sampler.join(timeout=2)
        for module, name, original in reversed(self.patches):
            setattr(module, name, original)
        self.save()


def collect_invariants(analysis, report, job, *, message_id, upload_sha256):
    file = analysis.get("file_analysis") or {}
    assessment = analysis.get("threat_assessment") or {}
    confidence = analysis.get("confidence_assessment") or {}
    file_status = file.get("analysis_status")
    incomplete = file_status in {"partial", "unsupported", "unsupported_or_corrupt", "failed", "incomplete"}
    metadata = file.get("file_info") or {}
    return {
        "report_saved": bool(report.get("report_id")),
        "report_message_identity_matches": report.get("message_id") == message_id,
        "analysis_report_identity_matches": analysis.get("report_id") == report.get("report_id"),
        "upload_sha256_matches_parser": metadata.get("sha256") == upload_sha256,
        "incomplete_file_not_cleared": not (incomplete and assessment.get("outcome") == "No Threat Detected"),
        "static_inspection_only": file.get("execution_performed") is False,
        "job_terminal": job.get("status") in {"completed", "partial", "unsupported", "failed", "timeout", "cancelled", "deleted"},
        "confidence_not_llm_probability": (analysis.get("llm_analysis") or {}).get("confidence") is None,
        "confidence_method_present": bool(confidence.get("method")),
    }


def worker(args):
    artifacts = within_workspace(args.artifacts)
    run = within_workspace(artifacts / "runs" / args.phase)
    output = run / "files" / f"{args.worker:03d}"
    output.mkdir(parents=True, exist_ok=True)
    result = {"file_number": args.worker, "started_at_utc": now(), "harness_status": "started", "errors": []}
    telemetry = None
    client = None
    started = time.perf_counter()
    try:
        ensure_local_model()
        entries = entries_from_manifest(args.manifest)
        entry = next(item for item in entries if int(item["file_number"]) == args.worker)
        specimen = (artifacts / "extracted" / entry["relative_path"]).resolve()
        if (artifacts / "extracted").resolve() not in specimen.parents or not specimen.is_file():
            raise ValueError("Specimen must be a regular file in the isolated extracted dataset")
        sha256 = file_sha256(specimen)
        if sha256 != entry["sha256"]:
            raise ValueError("Specimen SHA-256 differs from frozen manifest")
        result.update({key: entry.get(key) for key in (
            "relative_path", "original_filename", "extension", "size_bytes", "mime_type", "detected_format",
            "expected_category", "expected_basis", "sha256")})
        os.environ["SECURE_MESSAGING_SECRET_KEY"] = os.environ.get("DATASET_SIGNING_KEY", "synthetic-dataset-local-signing-key-not-for-production")
        os.environ["SECURECHAT_MAX_CONCURRENT_ANALYSIS_JOBS"] = "1"
        temp = run / "temporary"
        temp.mkdir(parents=True, exist_ok=True)
        os.environ["TEMP"] = os.environ["TMP"] = str(temp)
        sys.path.insert(0, str(ROOT))
        sys.path.insert(0, str(args.source_root))
        from backend import database
        database.DATABASE_NAME = str(run / "application.db")
        from backend import main as application
        for name, relative in {
            "UPLOAD_DIR": "uploads", "FILES_DIR": "uploads/files", "IMAGES_DIR": "uploads/images",
            "DOCUMENTS_DIR": "uploads/documents", "REPORTS_DIR": "reports",
        }.items():
            destination = run / relative
            destination.mkdir(parents=True, exist_ok=True)
            setattr(application, name, str(destination))
        database.initialize_database()
        application._analysis_worker_ready = False
        # Ordinary TestClient requests exercise the real API. Lifespan is not
        # entered: the same durable worker is driven synchronously below so
        # instrumentation stays attributable to exactly one specimen.
        from fastapi.testclient import TestClient
        client = TestClient(application.app)

        def request(method, path, *, user=None, **kwargs):
            headers = kwargs.pop("headers", {})
            if user:
                headers["Authorization"] = f"Bearer {user['access_token']}"
            response = client.request(method, path, headers=headers, **kwargs)
            if response.status_code != 200:
                write_json(output / "api-error.json", {"path": path, "status": response.status_code, "body": response.json()})
                raise RuntimeError(f"Application API returned {response.status_code} at {path}; local artifact contains details")
            return response.json()

        accounts = {}
        for role in ("sender", "recipient"):
            username = f"dataset-{role}"
            connection = database.get_connection()
            exists = connection.execute("SELECT user_id FROM users WHERE username=?", (username,)).fetchone()
            connection.close()
            if not exists:
                request("POST", "/register", json={"name": f"Dataset {role}", "username": username,
                                                      "password": "synthetic-local-dataset-password"})
            accounts[role] = request("POST", "/login", json={"username": username, "password": "synthetic-local-dataset-password"})
        sender, recipient = accounts["sender"], accounts["recipient"]
        chat = request("POST", "/chats/create", user=sender,
                       json={"user1_id": sender["user_id"], "user2_id": recipient["user_id"]})
        telemetry = Telemetry(output)
        telemetry.install(application)
        upload_started = time.perf_counter()
        with specimen.open("rb") as specimen_bytes:
            sent = request("POST", "/messages/send-attachment", user=sender,
                           data={"chat_id": chat["chat_id"], "sender_id": sender["user_id"],
                                 "recipient_id": recipient["user_id"], "message_text": "",
                                 "client_message_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{args.phase}:{args.worker}:{sha256}"))},
                           files={"file": (entry["original_filename"], specimen_bytes, entry.get("mime_type") or "application/octet-stream")})
        result["upload_seconds"] = round(time.perf_counter() - upload_started, 6)
        result["message_id"] = message_id = sent["message_id"]
        connection = database.get_connection()
        try:
            row = connection.execute("SELECT * FROM analysis_jobs WHERE message_id=? AND recipient_id=?",
                                     (message_id, recipient["user_id"])).fetchone()
            if row is None:
                raise RuntimeError("Actual attachment send failed to create an eligible unknown-sender analysis job")
            result["job_id"] = row["job_id"]
        finally:
            connection.close()
        write_json(output / "checkpoint.json", result)
        application._execute_persistent_analysis_job(result["job_id"])
        connection = database.get_connection()
        try:
            job = dict(connection.execute("SELECT * FROM analysis_jobs WHERE job_id=?", (result["job_id"],)).fetchone())
            analysis_row = connection.execute("SELECT * FROM ai_analysis WHERE message_id=? AND recipient_id=? ORDER BY analysis_id DESC LIMIT 1",
                                              (message_id, recipient["user_id"])).fetchone()
            report_row = connection.execute("SELECT r.* FROM reports r JOIN ai_analysis a USING(analysis_id) WHERE a.message_id=? AND r.recipient_id=? ORDER BY r.report_id DESC LIMIT 1",
                                            (message_id, recipient["user_id"])).fetchone()
            if analysis_row is None or report_row is None:
                write_json(output / "terminal-job.json", job)
                raise RuntimeError("Actual receiver analysis did not persist both an analysis and report")
            saved = json.loads(analysis_row["analysis_result"])
            stored_report = dict(report_row)
            result["analysis_id"] = analysis_row["analysis_id"]
            result["report_id"] = report_row["report_id"]
            result["database_integrity_check"] = connection.execute("PRAGMA integrity_check").fetchone()[0]
            result["database_foreign_key_violations"] = [list(row) for row in connection.execute("PRAGMA foreign_key_check")]
        finally:
            connection.close()
        detail = request("GET", f"/reports/{result['report_id']}", user=recipient)
        report_ids = request("GET", "/reports/ids", user=recipient)["report_ids"]
        snapshot = request("GET", f"/messages/{chat['chat_id']}", user=recipient,
                           params={"after_message_id": message_id - 1, "limit": 1})
        message = next(item for item in snapshot["messages"] if item["message_id"] == message_id)
        chat_analysis = message["ai_analysis"]
        # Every stage's actual output stays local for traceability.
        write_json(output / "analysis.json", saved)
        write_json(output / "report.json", detail)
        write_json(output / "stored-report.json", stored_report)
        write_json(output / "terminal-job.json", job)
        write_json(output / "chat-analysis.json", chat_analysis)
        file = saved.get("file_analysis") or {}
        assessment = saved.get("threat_assessment") or {}
        confidence = saved.get("confidence_assessment") or {}
        extraction = file.get("content_extraction_details") or {}
        result.update({
            "harness_status": "completed", "job_status": job["status"], "analysis_status": saved.get("analysis_status"),
            "extraction_status": file.get("content_extraction_status") or extraction.get("status"),
            "file_analysis_status": file.get("analysis_status"), "file_category": file.get("category"),
            "actual_detected_type": (file.get("file_info") or {}).get("detected_type"),
            "actual_mime_type": (file.get("file_info") or {}).get("mime_type"),
            "extracted_character_count": len(file.get("extracted_text") or ""),
            "threat_classification": assessment.get("outcome"), "risk_level": assessment.get("risk_level"),
            "threat_category": (saved.get("llm_analysis") or {}).get("threat_category"),
            "recommended_action": assessment.get("recommended_action"),
            "confidence_score": confidence.get("score"), "confidence_method": confidence.get("method"),
            "confidence_status": confidence.get("status"),
            "model_status": (saved.get("llm_analysis") or {}).get("analysis_status"),
            "model_verification_status": saved.get("model_verification_status"),
            "processing_errors": saved.get("processing_errors", []),
            "processing_warnings": saved.get("processing_warnings", []),
            "analysis_limitations": saved.get("analysis_limitations", []),
            "file_error": file.get("error"), "inspection_details": extraction,
        })
        result["invariants"] = collect_invariants(chat_analysis, detail, job, message_id=message_id, upload_sha256=sha256)
        result["invariants"].update({
            "report_visible_in_id_feed": result["report_id"] in report_ids,
            "chat_report_id_matches_database": chat_analysis.get("report_id") == result["report_id"],
            "report_row_id_matches_api": detail.get("report_id") == result["report_id"],
            "database_integrity_ok": result["database_integrity_check"] == "ok" and not result["database_foreign_key_violations"],
        })
        result["invariant_failures"] = [name for name, passed in result["invariants"].items() if not passed]
    except BaseException as error:
        result["harness_status"] = "error"
        result["errors"].append({"type": type(error).__name__, "detail": str(error)})
        (output / "exception.txt").write_text(traceback.format_exc(), encoding="utf-8")
    finally:
        if telemetry:
            telemetry.close()
            result["telemetry"] = telemetry.summary()
        if client:
            client.close()
        result["total_processing_seconds"] = round(time.perf_counter() - started, 6)
        result["completed_at_utc"] = now()
        write_json(output / "result.json", result)
    return 0 if result["harness_status"] == "completed" else 1


CSV_FIELDS = [
    "file_number", "original_filename", "relative_path", "extension", "size_bytes", "sha256", "mime_type",
    "detected_format", "actual_detected_type", "actual_mime_type", "expected_category", "expected_basis",
    "harness_status", "job_status", "analysis_status", "extraction_status", "file_analysis_status", "file_category",
    "extracted_character_count", "threat_classification", "threat_category", "risk_level", "recommended_action",
    "confidence_score", "confidence_method", "confidence_status", "model_status", "model_verification_status",
    "message_id", "analysis_id", "report_id", "upload_seconds", "total_processing_seconds", "invariant_failures",
    "processing_errors", "processing_warnings", "analysis_limitations", "file_error", "errors",
]


def aggregate(run, entries):
    records = []
    for entry in entries:
        path = run / "files" / f"{int(entry['file_number']):03d}" / "result.json"
        if path.is_file():
            records.append(read_json(path))
    write_json(run / "results.json", {"updated_at_utc": now(), "attempted": len(records), "dataset_files": len(entries), "files": records})
    csv_path = run / "results.csv"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for record in records:
            writer.writerow({key: json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value
                             for key, value in record.items() if key in CSV_FIELDS})
    return records


def supervise(args):
    artifacts = within_workspace(args.artifacts)
    if not args.phase or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for character in args.phase):
        raise ValueError("Phase must contain only letters, numbers, underscores and hyphens")
    entries = entries_from_manifest(args.manifest)
    selected = entries
    if args.numbers:
        numbers = {int(number.strip()) for number in args.numbers.split(",")}
        missing = numbers - {int(entry["file_number"]) for entry in entries}
        if missing:
            raise ValueError(f"Unknown file numbers: {sorted(missing)}")
        selected = [entry for entry in entries if int(entry["file_number"]) in numbers]
    if args.limit is not None:
        selected = selected[:args.limit]
    host = ensure_local_model()
    run = within_workspace(artifacts / "runs" / args.phase)
    run.mkdir(parents=True, exist_ok=True)
    metadata_path = run / "run.json"
    hashes = source_hashes(args.source_root)
    configuration = runtime_configuration(args.source_root)
    if metadata_path.exists():
        metadata = read_json(metadata_path)
        if not args.resume:
            raise ValueError("Phase already exists; use --resume to preserve completed results or choose a new phase")
        if metadata["manifest_sha256"] != file_sha256(args.manifest):
            raise ValueError("Manifest changed since this phase started; use a new phase")
        if metadata["source_sha256"] != hashes:
            raise ValueError("Application source changed since this phase started; use a new phase")
        if metadata.get("runtime_configuration", configuration) != configuration:
            raise ValueError("Runtime configuration changed since this phase started; use a new phase")
    else:
        metadata = {
            "phase": args.phase, "started_at_utc": now(), "dataset_files": len(entries),
            "manifest": str(args.manifest.resolve()), "manifest_sha256": file_sha256(args.manifest),
            "source_root": str(args.source_root),
            "source_sha256": hashes, "ollama_host": host, "ollama_model": os.environ.get("OLLAMA_MODEL", "qwen3:4b"),
            "runtime_configuration": configuration,
            "execution_mode": "real_API_upload_then_real_durable_receiver_worker_in_trusted_per_file_subprocess",
            "worker_timeout_seconds": args.timeout, "inference_stubbed": False, "supplied_content_executed": False,
            "production_database_touched": False,
        }
        write_json(metadata_path, metadata)
        write_json(run / "manifest.snapshot.json", read_json(args.manifest))
    environment = os.environ.copy()
    environment["DATASET_SIGNING_KEY"] = secrets.token_urlsafe(48)
    environment["PYTHONUTF8"] = "1"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    for index, entry in enumerate(selected, 1):
        number = int(entry["file_number"])
        output = run / "files" / f"{number:03d}"
        result_path = output / "result.json"
        if args.resume and result_path.is_file():
            print(json.dumps({"file_number": number, "action": "checkpoint_preserved"}), flush=True)
            continue
        output.mkdir(parents=True, exist_ok=True)
        start = time.perf_counter()
        command = [sys.executable, str(Path(__file__).resolve()), "--worker", str(number),
                   "--phase", args.phase, "--artifacts", str(artifacts), "--manifest", str(args.manifest.resolve()),
                   "--source-root", str(args.source_root)]
        print(json.dumps({"file_number": number, "selected_position": index, "selected_count": len(selected),
                          "action": "started", "extension": entry.get("extension")}), flush=True)
        with (output / "worker.log").open("w", encoding="utf-8") as logs:
            process = subprocess.Popen(command, cwd=ROOT, env=environment, stdout=logs, stderr=subprocess.STDOUT)
            try:
                code = process.wait(timeout=args.timeout)
            except subprocess.TimeoutExpired:
                # Kill this trusted worker and only its parser descendants.
                # No supplied program is ever a subprocess target.
                try:
                    import psutil
                    worker_process = psutil.Process(process.pid)
                    descendants = worker_process.children(recursive=True)
                    for descendant in reversed(descendants):
                        try:
                            descendant.kill()
                        except psutil.Error:
                            pass
                except (ImportError, OSError):
                    pass
                process.kill()
                process.wait(timeout=10)
                code = "worker_timeout"
        if not result_path.is_file():
            result = {**entry, "harness_status": "worker_timeout" if code == "worker_timeout" else "worker_crash",
                      "total_processing_seconds": round(time.perf_counter() - start, 6), "errors": [{"worker_exit": code}],
                      "completed_at_utc": now()}
            write_json(result_path, result)
        result = read_json(result_path)
        print(json.dumps({"file_number": number, "action": "checkpoint_saved", "harness_status": result["harness_status"],
                          "analysis_status": result.get("analysis_status"), "job_status": result.get("job_status"),
                          "classification": result.get("threat_classification"), "seconds": result.get("total_processing_seconds"),
                          "invariant_failures": result.get("invariant_failures", [])}), flush=True)
        aggregate(run, entries)
    records = aggregate(run, entries)
    metadata["last_completed_at_utc"] = now()
    metadata["attempted_files"] = len(records)
    metadata["completed_harness_files"] = sum(record["harness_status"] == "completed" for record in records)
    metadata["all_dataset_files_attempted"] = len(records) == len(entries)
    write_json(metadata_path, metadata)
    print(json.dumps({"phase": args.phase, "attempted": len(records), "dataset_files": len(entries),
                      "completed_harness": metadata["completed_harness_files"], "results": str(run / "results.csv")}), flush=True)
    return 0 if all(record["harness_status"] == "completed" for record in records) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, default=DEFAULT_ARTIFACTS)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--source-root", type=Path, default=ROOT,
                        help="Trusted exact backend/ai_engine source snapshot, or the current repository")
    parser.add_argument("--phase", required=True)
    parser.add_argument("--numbers", help="Comma-separated manifest file numbers")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--timeout", type=float, default=720, help="Per-file trusted worker wall-time ceiling")
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.manifest = args.manifest or args.artifacts / "manifest.json"
    args.source_root = args.source_root.resolve()
    if args.source_root != ROOT:
        within_workspace(args.source_root)
    if not all((args.source_root / package / "__init__.py").is_file() for package in ("backend", "ai_engine")):
        parser.error("Source root must contain the trusted application's backend and ai_engine packages")
    if args.timeout <= 0 or (args.limit is not None and args.limit < 1):
        parser.error("Timeout and optional file limit must be positive")
    return worker(args) if args.worker else supervise(args)


if __name__ == "__main__":
    raise SystemExit(main())
