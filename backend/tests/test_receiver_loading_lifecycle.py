"""Receiver loading milestones use real jobs, parsers, HTTP and persistence.

Only model inference and OCR are controlled; no network/model service is used.
"""

import io
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from PIL import Image

from backend import database


_IMPORT_DATABASE = tempfile.TemporaryDirectory(prefix="securechat-loading-import-")
_PREVIOUS_IMPORT_DATABASE = database.DATABASE_NAME
database.DATABASE_NAME = str(Path(_IMPORT_DATABASE.name, "import.db"))
from backend import main  # noqa: E402
database.DATABASE_NAME = _PREVIOUS_IMPORT_DATABASE

from ai_engine import ai_pipeline, file_analyzer  # noqa: E402
from backend.auth import create_access_token  # noqa: E402


STAGE_IDS = [
    "url_detection", "file_inspection", "evidence_extraction",
    "cross_verification", "local_llm_analysis", "consistency_validation",
    "report_persistence",
]


def model_result():
    return {
        "analysis_status": "complete", "threat_category": "No Threat Detected",
        "risk_level": "Low", "confidence": None, "evidence": [],
        "explanation": "Controlled opinion for harmless loading fixtures.",
        "recommended_action": "May Open", "retryable": False,
    }


class ReceiverLoadingLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-loading-")
        self.previous_database = database.DATABASE_NAME
        database.DATABASE_NAME = str(Path(self.directory.name, "test.db"))
        database.initialize_database()
        self.previous_files = main.FILES_DIR
        main.FILES_DIR = str(Path(self.directory.name, "files"))
        Path(main.FILES_DIR).mkdir()
        self.previous_ready = main._analysis_worker_ready
        main._analysis_worker_ready = False
        self.connection = database.get_connection()
        self.connection.executemany(
            "INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,'unused')",
            [(1, "Sender", "loading-sender"), (2, "Receiver", "loading-receiver"),
             (3, "Outsider", "loading-outsider")],
        )
        self.connection.execute("INSERT INTO chats(chat_id,user1_id,user2_id) VALUES(1,1,2)")
        self.connection.commit()
        self.tokens = {user: create_access_token(user) for user in (1, 2, 3)}
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        self.connection.close()
        main._analysis_worker_ready = self.previous_ready
        main.FILES_DIR = self.previous_files
        database.DATABASE_NAME = self.previous_database
        self.directory.cleanup()

    def headers(self, user=2):
        return {"Authorization": f"Bearer {self.tokens[user]}"}

    def send(self, text="Harmless meeting notes", *, attachment=None, key=None, sender=1, recipient=2):
        fields = {"chat_id": 1, "sender_id": sender, "recipient_id": recipient,
                  "message_text": text, "client_message_id": key or str(uuid.uuid4())}
        if attachment:
            response = self.client.post("/messages/send-attachment", headers=self.headers(sender),
                                        data=fields, files={"file": attachment})
        else:
            response = self.client.post("/messages/send", headers=self.headers(sender), json=fields)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["message_id"]

    def snapshot(self, user=2):
        response = self.client.get("/chats/1/analysis-jobs", headers=self.headers(user))
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def job_id(self, message_id):
        return self.connection.execute(
            "SELECT job_id FROM analysis_jobs WHERE message_id=? AND recipient_id=2", (message_id,),
        ).fetchone()[0]

    def assert_real_running_pipeline(self, *, text="Harmless meeting notes", attachment=None):
        message_id = self.send(text, attachment=attachment)
        job_id = self.job_id(message_id)
        initial = self.snapshot()["jobs"][0]
        self.assertEqual(initial["status"], "queued")
        self.assertEqual(initial["completed_stages"], 0)
        self.assertEqual(initial["progress_percent"], 0)
        observations = []

        def inspect_during_inference(*args, **kwargs):
            current = self.snapshot()["jobs"][0]
            observations.append(current)
            self.assertEqual(current["message_id"], message_id)
            self.assertEqual(current["status"], "running")
            self.assertEqual(current["current_stage_id"], "local_llm_analysis")
            self.assertEqual([stage["id"] for stage in current["stages"]], STAGE_IDS)
            self.assertEqual(current["stages"][4]["status"], "running")
            self.assertEqual(current["stages"][5]["status"], "pending")
            self.assertEqual(current["stages"][6]["status"], "pending")
            expected_count = 4 if attachment else 3
            self.assertEqual(current["completed_stages"], expected_count)
            self.assertEqual(current["progress_percent"], 57 if attachment else 43)
            self.assertEqual(current["stages"][1]["status"], "completed" if attachment else "skipped")
            return model_result()

        with patch.object(ai_pipeline, "analyze_with_llm", side_effect=inspect_during_inference), \
                patch.object(file_analyzer, "extract_image_text", return_value="Harmless meeting notes"):
            main._execute_persistent_analysis_job(job_id)
        self.assertEqual(len(observations), 1)
        completed = self.snapshot()
        self.assertEqual(completed["status"], "completed")
        self.assertEqual(completed["jobs"][0]["status"], "completed")
        self.assertEqual(completed["jobs"][0]["progress_percent"], 100)
        self.assertFalse(any(stage["status"] in {"pending", "running", "waiting"}
                             for stage in completed["jobs"][0]["stages"]))
        messages = self.client.get("/messages/1", headers=self.headers()).json()["messages"]
        saved = next(message for message in messages if message["message_id"] == message_id)["ai_analysis"]
        self.assertIsNotNone(saved)
        self.assertEqual(saved["report_metadata"]["message_id"], message_id)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM reports WHERE recipient_id=2").fetchone()[0], 1)

    def test_unknown_text_has_real_message_specific_progress_and_saved_result(self):
        self.assert_real_running_pipeline()

    def test_unknown_url_has_real_message_specific_progress_and_saved_result(self):
        self.assert_real_running_pipeline(text="Meeting details at https://example.com/notes")

    def test_unknown_image_has_real_message_specific_progress_and_saved_result(self):
        output = io.BytesIO()
        Image.new("RGB", (64, 64), "white").save(output, "PNG")
        self.assert_real_running_pipeline(attachment=("meeting.png", output.getvalue(), "image/png"))

    def test_unknown_supported_document_has_real_progress_and_saved_result(self):
        from docx import Document
        document = Document()
        document.add_paragraph("Harmless meeting notes")
        output = io.BytesIO()
        document.save(output)
        self.assert_real_running_pipeline(attachment=(
            "meeting.docx", output.getvalue(),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ))

    def test_saved_contact_and_normal_conversation_have_no_analysis_jobs(self):
        self.connection.executemany("INSERT INTO contacts(user_id,contact_user_id) VALUES(?,?)", [(2, 1), (1, 2)])
        self.connection.commit()
        with patch.object(main, "run_security_analysis") as analysis:
            self.send("Normal conversation from saved sender")
            self.send("Normal reply", sender=2, recipient=1)
            self.assertEqual(self.snapshot()["jobs"], [])
            self.assertEqual(self.snapshot(1)["jobs"], [])
            self.client.get("/messages/1", headers=self.headers())
        analysis.assert_not_called()

    def test_sender_and_outsider_cannot_read_receiver_loading(self):
        self.send()
        self.assertEqual(self.snapshot(1)["jobs"], [])
        self.assertEqual(self.client.get("/chats/1/analysis-jobs", headers=self.headers(3)).status_code, 403)

    def test_persistence_is_running_until_report_commit_and_failed_write_stops_loading(self):
        message_id = self.send()
        original_save = main.save_ai_analysis
        observations = []

        def inspect_save(**kwargs):
            job = self.snapshot()["jobs"][0]
            observations.append(job)
            self.assertEqual(job["status"], "running")
            self.assertEqual(job["current_stage_id"], "report_persistence")
            self.assertEqual(job["stages"][6]["status"], "running")
            self.assertLess(job["progress_percent"], 100)
            self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 0)
            return original_save(**kwargs)

        with patch.object(ai_pipeline, "analyze_with_llm", return_value=model_result()), \
                patch.object(main, "save_ai_analysis", side_effect=inspect_save):
            main._execute_persistent_analysis_job(self.job_id(message_id))
        self.assertEqual(len(observations), 1)
        self.assertEqual(self.snapshot()["jobs"][0]["stages"][6]["status"], "completed")

        failed_id = self.send("Another harmless message")
        with patch.object(ai_pipeline, "analyze_with_llm", return_value=model_result()), \
                patch.object(main, "save_ai_analysis", side_effect=RuntimeError("Controlled report failure")), \
                self.assertLogs(main.logger, level="ERROR"):
            main._execute_persistent_analysis_job(self.job_id(failed_id))
        failed = next(job for job in self.snapshot()["jobs"] if job["message_id"] == failed_id)
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["stages"][6]["status"], "failed")
        self.assertIsNotNone(failed["error"])
        self.assertFalse(any(stage["status"] in {"pending", "running", "waiting"} for stage in failed["stages"]))

    def test_pipeline_exception_stops_loading_and_reports_failure(self):
        message_id = self.send()

        def fail(**kwargs):
            kwargs["progress_callback"]("local_llm_analysis", "Running local model", "running")
            raise RuntimeError("Controlled model failure")

        with patch.object(main, "run_security_analysis", side_effect=fail), self.assertLogs(main.logger, level="ERROR"):
            main._execute_persistent_analysis_job(self.job_id(message_id))
        job = self.snapshot()["jobs"][0]
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["stages"][4]["status"], "failed")
        self.assertIsNotNone(job["error"])
        self.assertFalse(any(stage["status"] in {"pending", "running", "waiting"} for stage in job["stages"]))

    def test_two_close_messages_keep_independent_live_progress(self):
        first, second = self.send("First notes"), self.send("Second notes")
        first_started, release_first = threading.Event(), threading.Event()
        original_run = main.run_security_analysis

        def block_first(**kwargs):
            if kwargs["message_text"] == "First notes":
                kwargs["progress_callback"]("url_detection", "Checking message URLs", "running")
                first_started.set()
                if not release_first.wait(timeout=10):
                    raise TimeoutError("Loading test release timed out")
            return original_run(**kwargs)

        try:
            with patch.object(main, "_analysis_job_semaphore", threading.BoundedSemaphore(2)), \
                    patch.object(main, "run_security_analysis", side_effect=block_first), \
                    patch.object(ai_pipeline, "analyze_with_llm", return_value=model_result()), \
                    ThreadPoolExecutor(max_workers=2) as executor:
                first_worker = executor.submit(main._execute_persistent_analysis_job, self.job_id(first))
                try:
                    self.assertTrue(first_started.wait(timeout=5))
                    executor.submit(main._execute_persistent_analysis_job, self.job_id(second)).result(timeout=8)
                    jobs = {job["message_id"]: job for job in self.snapshot()["jobs"]}
                    self.assertEqual(jobs[first]["status"], "running")
                    self.assertEqual(jobs[first]["current_stage_id"], "url_detection")
                    self.assertEqual(jobs[second]["status"], "completed")
                    self.assertNotEqual(jobs[first]["job_id"], jobs[second]["job_id"])
                finally:
                    release_first.set()
                first_worker.result(timeout=8)
        finally:
            release_first.set()
        self.assertTrue(all(job["status"] == "completed" for job in self.snapshot()["jobs"]))

    def test_reopening_completed_chat_and_duplicate_send_do_not_restart_analysis(self):
        key = str(uuid.uuid4())
        message_id = self.send(key=key)
        job_id = self.job_id(message_id)
        with patch.object(ai_pipeline, "analyze_with_llm", return_value=model_result()) as inference:
            main._execute_persistent_analysis_job(job_id)
            self.assertEqual(self.send(key=key), message_id)
            for _ in range(2):
                self.client.get("/messages/1", headers=self.headers())
                self.assertEqual(self.snapshot()["jobs"][0]["status"], "completed")
                main._execute_persistent_analysis_job(job_id)
        inference.assert_called_once()
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM analysis_jobs").fetchone()[0], 1)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
