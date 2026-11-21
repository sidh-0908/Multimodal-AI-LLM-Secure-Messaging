import os
import json
import sqlite3
import tempfile
import unittest
import uuid
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import database


_IMPORT_DATABASE = tempfile.TemporaryDirectory(prefix="securechat-refresh-import-")
database.DATABASE_NAME = os.path.join(_IMPORT_DATABASE.name, "import.db")

from backend import main  # noqa: E402


class AnalysisRefreshTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-refresh-")
        self.database_path = os.path.join(self.temp_dir.name, "secure_messaging.db")
        database.DATABASE_NAME = self.database_path
        database.initialize_database(self.database_path)
        self.previous_files_dir = main.FILES_DIR
        main.FILES_DIR = os.path.join(self.temp_dir.name, "uploads", "files")
        os.makedirs(main.FILES_DIR, exist_ok=True)
        with main._analysis_progress_lock:
            main._analysis_progress_sessions.clear()
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        main.FILES_DIR = self.previous_files_dir
        self.temp_dir.cleanup()

    def account(self, username):
        registered = self.client.post(
            "/register",
            json={"name": username, "username": username, "password": "temporary-test-password"},
        )
        self.assertEqual(registered.status_code, 200, registered.text)
        login = self.client.post(
            "/login",
            json={"username": username, "password": "temporary-test-password"},
        )
        self.assertEqual(login.status_code, 200, login.text)
        return {
            "user_id": login.json()["user_id"],
            "token": login.json()["access_token"],
        }

    @staticmethod
    def headers(account):
        return {"Authorization": f"Bearer {account['token']}"}

    def create_chat(self, sender, recipient):
        response = self.client.post(
            "/chats/create",
            headers=self.headers(sender),
            json={"user1_id": sender["user_id"], "user2_id": recipient["user_id"]},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["chat_id"]

    def send_text(self, sender, recipient, chat_id, message="check this message"):
        response = self.client.post(
            "/messages/send",
            headers=self.headers(sender),
            json={
                "chat_id": chat_id,
                "sender_id": sender["user_id"],
                "recipient_id": recipient["user_id"],
                "message_text": message,
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["message_id"]

    @staticmethod
    def analysis(explanation, status="complete"):
        return {
            "analysis_status": "completed" if status == "complete" else "partial",
            "processing_stages": [],
            "processing_errors": [],
            "processing_warnings": [],
            "analysis_limitations": [],
            "deterministic_findings": [],
            "file_analysis": None,
            "evidence": {
                "message_text": "check this message",
                "detected_urls": [],
                "url_analysis": [],
            },
            "cross_verification": {
                "evidence_sources": ["message text"],
                "cross_evidence_matches": [],
                "findings": [],
                "credential_request_evidence": {
                    "credential_request_detected": False,
                    "credential_request_types": [],
                    "urgency_indicators": False,
                },
                "cross_evidence_detected": False,
            },
            "consistency_check": {"is_consistent": True, "warnings": [], "checks": []},
            "llm_analysis": {
                "analysis_status": status,
                "threat_category": "Unknown" if status != "complete" else "No Threat Detected",
                "risk_level": "Unknown" if status != "complete" else "Low",
                "confidence": 0 if status != "complete" else 73,
                "evidence": [],
                "explanation": explanation,
                "recommended_action": "Review the message before interacting with it.",
                "retryable": status == "incomplete",
            },
        }

    def db_rows(self, query, parameters=()):
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        try:
            return connection.execute(query, parameters).fetchall()
        finally:
            connection.close()

    def test_recursive_file_items_get_stable_parent_ids_and_duplicate_ids(self):
        file_analysis = {
            "analysis_status": "analyzed",
            "file_info": {"filename": "bundle.zip", "sha256": "root-hash", "detected_type": "ZIP container"},
            "security_analysis": {
                "analysis_type": "recursive_static_archive_analysis",
                "members_analyzed": [
                    {
                        "filename": "docs/notice.txt",
                        "analysis_status": "analyzed",
                        "file_info": {"sha256": "same-child-hash", "detected_type": "Text file"},
                        "security_analysis": {"suspicious_indicators": ["synthetic indicator"]},
                    },
                    {
                        "filename": "docs/notice.txt",
                        "analysis_status": "analyzed",
                        "file_info": {"sha256": "same-child-hash", "detected_type": "Text file"},
                        "security_analysis": {"suspicious_indicators": ["synthetic indicator"]},
                    },
                ],
            },
        }

        main._annotate_recursive_file_tree(file_analysis, 481, "bundle.zip")
        first_ids = [
            item["item_id"]
            for item in file_analysis["security_analysis"]["members_analyzed"]
        ]
        self.assertEqual(file_analysis["original_upload_id"], 481)
        self.assertTrue(all(
            item["parent_item_id"] == file_analysis["item_id"]
            for item in file_analysis["security_analysis"]["members_analyzed"]
        ))
        self.assertEqual(len(set(first_ids)), 2)
        self.assertTrue(all(
            item["evidence_references"]
            for item in file_analysis["security_analysis"]["members_analyzed"]
        ))

        main._annotate_recursive_file_tree(file_analysis, 481, "bundle.zip")
        second_ids = [
            item["item_id"]
            for item in file_analysis["security_analysis"]["members_analyzed"]
        ]
        self.assertEqual(first_ids, second_ids)

    def test_refresh_reanalyzes_completed_result_and_updates_existing_report(self):
        sender = self.account("refresh-sender")
        recipient = self.account("refresh-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id)
        request_id = str(uuid.uuid4())
        mock_analysis = patch.object(
            main,
            "run_security_analysis",
            side_effect=[
                self.analysis("first analysis"),
                self.analysis("second analysis"),
            ],
        )

        with mock_analysis as run_analysis:
            first = self.client.post(
                f"/messages/{message_id}/analysis/refresh",
                headers={**self.headers(recipient), "X-Analysis-Request-ID": request_id},
            )
            second = self.client.post(
                f"/messages/{message_id}/analysis/refresh",
                headers=self.headers(recipient),
            )

        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(run_analysis.call_count, 2)
        self.assertEqual(second.json()["ai_analysis"]["llm_analysis"]["explanation"], "second analysis")
        analyses = self.db_rows(
            "SELECT analysis_id, analysis_result FROM ai_analysis WHERE message_id = ? AND recipient_id = ?",
            (message_id, recipient["user_id"]),
        )
        reports = self.db_rows(
            "SELECT report_id, analysis_id, expires_at FROM reports WHERE analysis_id = ?",
            (analyses[0]["analysis_id"],),
        )
        self.assertEqual(len(analyses), 1)
        self.assertEqual(len(reports), 1)
        saved_result = json_load(analyses[0]["analysis_result"])
        self.assertEqual(saved_result["llm_analysis"]["explanation"], "second analysis")
        self.assertEqual(saved_result["report_metadata"]["message_id"], message_id)
        self.assertEqual(saved_result["report_metadata"]["receiver_id"], recipient["user_id"])
        self.assertEqual(saved_result["report_metadata"]["analysis_id"], analyses[0]["analysis_id"])
        self.assertEqual(saved_result["report_metadata"]["persistence_status"], "completed")
        latest_result, _ = main._latest_saved_ai_analysis(message_id, recipient["user_id"])
        self.assertEqual(latest_result["analysis_id"], reports[0]["analysis_id"])
        self.assertEqual(latest_result["report_id"], reports[0]["report_id"])
        self.assertEqual(
            saved_result["threat_assessment"]["outcome"], "No Threat Detected"
        )
        self.assertEqual(
            saved_result["report_metadata"]["confidence_display"],
            f"{saved_result['confidence_score']}%",
        )
        self.assertEqual(
            saved_result["analysis_budget"]["scope"], "complete_receiver_analysis"
        )

        reports_response = self.client.get("/reports", headers=self.headers(recipient))
        self.assertEqual(reports_response.status_code, 200, reports_response.text)
        receiver_report = reports_response.json()["reports"][0]
        self.assertEqual(receiver_report["analysis_status"], "completed")
        self.assertEqual(
            receiver_report["threat_assessment"]["recommended_action"], "May Open"
        )
        self.assertEqual(receiver_report["analysis_result"]["report_metadata"]["message_id"], message_id)
        sender_reports = self.client.get("/reports", headers=self.headers(sender))
        self.assertEqual(sender_reports.json()["count"], 0)

        progress = self.client.get(
            f"/analysis-progress/{request_id}", headers=self.headers(recipient)
        )
        self.assertEqual(progress.status_code, 200, progress.text)
        self.assertEqual(progress.json()["status"], "completed")
        self.assertEqual(progress.json()["jobs"][0]["progress_percent"], 100)

    def test_evidence_confidence_matches_saved_chat_and_report(self):
        sender = self.account("confidence-sender")
        recipient = self.account("confidence-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id)
        request_id = str(uuid.uuid4())
        analysis = self.analysis("A deterministic credential request was found.")
        analysis["llm_analysis"].update({
            "threat_category": "Phishing",
            "risk_level": "High",
            "confidence": 99,
            "confidence_status": "calibrated",
        })
        analysis["deterministic_findings"] = [
            "Static credential-request rule matched the message."
        ]
        analysis["cross_verification"].update({
            "evidence_sources": ["message", "url"],
            "cross_evidence_matches": ["Message and URL show matching credential context."],
        })

        with patch.object(main, "run_security_analysis", return_value=analysis):
            response = self.client.post(
                f"/messages/{message_id}/analysis/refresh",
                headers={**self.headers(recipient), "X-Analysis-Request-ID": request_id},
            )

        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()["ai_analysis"]
        expected = result["confidence_assessment"]
        self.assertIsInstance(expected["score"], int)
        self.assertEqual(expected["display"], f"{expected['score']}%")
        self.assertIsNone(result["llm_analysis"]["confidence"])
        self.assertEqual(result["report_metadata"]["confidence_assessment"], expected)
        self.assertEqual(result["report_metadata"]["confidence_display"], expected["display"])

        saved = self.db_rows(
            "SELECT confidence, analysis_result FROM ai_analysis WHERE message_id = ? AND recipient_id = ?",
            (message_id, recipient["user_id"]),
        )[0]
        saved_result = json_load(saved["analysis_result"])
        self.assertEqual(saved["confidence"], expected["score"])
        self.assertEqual(saved_result["confidence_assessment"], expected)

        chat_snapshot = self.client.get(
            f"/messages/{chat_id}?analyze=false", headers=self.headers(recipient)
        )
        self.assertEqual(chat_snapshot.status_code, 200, chat_snapshot.text)
        self.assertEqual(
            chat_snapshot.json()["messages"][0]["ai_analysis"]["confidence_assessment"],
            expected,
        )

        report_response = self.client.get("/reports", headers=self.headers(recipient))
        self.assertEqual(report_response.status_code, 200, report_response.text)
        report = report_response.json()["reports"][0]
        self.assertEqual(report["confidence_assessment"], expected)
        self.assertEqual(
            report["analysis_result"]["report_metadata"]["confidence_explanation"],
            expected["explanation"],
        )

    def test_legacy_confidence_is_normalized_on_report_and_chat_reads_without_rewriting_history(self):
        sender = self.account("legacy-confidence-sender")
        recipient = self.account("legacy-confidence-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id)
        saved = main.save_ai_analysis(
            message_id, sender["user_id"], recipient["user_id"], "unknown_sender",
            self.analysis("Completed legacy inspection."),
        )
        stored = self.db_rows(
            "SELECT analysis_result FROM reports WHERE report_id = ?",
            (saved["report_id"],),
        )[0]["analysis_result"]

        for location in ("root", "metadata"):
            with self.subTest(location=location):
                legacy = json_load(stored)
                legacy.pop("confidence_assessment", None)
                legacy["report_metadata"].pop("confidence_assessment", None)
                legacy["confidence"] = 99
                legacy["confidence_method"] = "legacy_checklist"
                legacy["llm_analysis"]["confidence"] = .99
                legacy["report_metadata"].update({
                    "confidence": 99, "confidence_display": "99%",
                    "confidence_status": "scored", "confidence_method": "legacy_checklist",
                })
                legacy_assessment = {
                    "score": 99, "display": "99%", "status": "scored",
                    "method": "legacy_checklist", "explanation": "Uncalibrated historic score.",
                }
                if location == "root":
                    legacy["confidence_assessment"] = legacy_assessment
                else:
                    legacy["report_metadata"]["confidence_assessment"] = legacy_assessment
                serialized = json.dumps(legacy)
                connection = database.get_connection(self.database_path)
                try:
                    # Deliberately import pre-enforcement snapshots to exercise
                    # read-time normalization without rewriting saved history.
                    for table in ("ai_analysis", "reports"):
                        connection.execute(f"DROP TRIGGER IF EXISTS enforce_{table}_confidence_update")
                    connection.execute(
                        "UPDATE reports SET analysis_result = ? WHERE report_id = ?",
                        (serialized, saved["report_id"]),
                    )
                    connection.execute(
                        "UPDATE ai_analysis SET analysis_result = ?, confidence = 99 WHERE analysis_id = ?",
                        (serialized, saved["analysis_id"]),
                    )
                    connection.commit()
                finally:
                    connection.close()

                with patch.object(main, "run_security_analysis") as run_analysis:
                    reports = self.client.get("/reports", headers=self.headers(recipient))
                    chat = self.client.get(
                        f"/messages/{chat_id}?analyze=false", headers=self.headers(recipient),
                    )
                    run_analysis.assert_not_called()
                self.assertEqual(reports.status_code, 200, reports.text)
                self.assertEqual(chat.status_code, 200, chat.text)
                report = reports.json()["reports"][0]
                chat_analysis = chat.json()["messages"][0]["ai_analysis"]
                expected = report["confidence_assessment"]
                self.assertIsInstance(expected["score"], int)
                self.assertEqual(expected["display"], f"{expected['score']}%")
                self.assertEqual(expected["method"], "evidence_weighted_classification_v3")
                self.assertIn("not an original historical score", expected["explanation"])
                self.assertEqual(report["report_id"], saved["report_id"])
                self.assertEqual(report["threat_assessment"], legacy["threat_assessment"])
                self.assertEqual(report["analysis_status"], "completed")
                for result in (report["analysis_result"], chat_analysis):
                    self.assertEqual(result["confidence_assessment"], expected)
                    self.assertEqual(result["confidence"], expected["score"])
                    self.assertIsNone(result["llm_analysis"]["confidence"])
                    self.assertEqual(result["report_metadata"]["confidence_assessment"], expected)
                    self.assertEqual(result["report_metadata"]["confidence_display"], expected["display"])
                    self.assertEqual(result["report_metadata"]["confidence"], expected["score"])
                    self.assertEqual(result["report_metadata"]["analysis_time"], legacy["report_metadata"]["analysis_time"])
                self.assertEqual(
                    self.db_rows("SELECT analysis_result FROM reports WHERE report_id = ?", (saved["report_id"],))[0]["analysis_result"],
                    serialized,
                )
                self.assertEqual(
                    self.db_rows("SELECT analysis_result FROM ai_analysis WHERE analysis_id = ?", (saved["analysis_id"],))[0]["analysis_result"],
                    serialized,
                )

    def test_refresh_retries_recent_incomplete_result_and_persists_completion(self):
        sender = self.account("retry-sender")
        recipient = self.account("retry-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id)
        request_id = str(uuid.uuid4())

        with patch.object(
            main,
            "run_security_analysis",
            side_effect=[
                self.analysis("model unavailable", status="incomplete"),
                self.analysis("model recovered"),
            ],
        ) as run_analysis:
            first = self.client.post(
                f"/messages/{message_id}/analysis/refresh",
                headers={**self.headers(recipient), "X-Analysis-Request-ID": request_id},
            )
            self.assertEqual(first.status_code, 200, first.text)
            self.assertEqual(first.json()["ai_analysis"]["llm_analysis"]["analysis_status"], "incomplete")
            self.assertEqual(
                first.json()["ai_analysis"]["confidence_assessment"]["display"],
                f"{first.json()['ai_analysis']['confidence_score']}%",
            )
            first_row = self.db_rows(
                "SELECT risk_level, confidence FROM ai_analysis WHERE message_id = ? AND recipient_id = ?",
                (message_id, recipient["user_id"]),
            )[0]
            self.assertEqual(first_row["risk_level"], "Undetermined")
            self.assertEqual(first_row["confidence"], first.json()["ai_analysis"]["confidence_score"])
            self.assertLessEqual(first_row["confidence"], 60)
            second = self.client.post(
                f"/messages/{message_id}/analysis/refresh", headers=self.headers(recipient)
            )

        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(second.json()["ai_analysis"]["llm_analysis"]["analysis_status"], "complete")
        self.assertEqual(run_analysis.call_count, 2)
        self.assertEqual(len(self.db_rows("SELECT analysis_id FROM ai_analysis WHERE message_id = ?", (message_id,))), 1)
        progress = self.client.get(
            f"/analysis-progress/{request_id}", headers=self.headers(recipient)
        )
        self.assertEqual(progress.status_code, 200, progress.text)
        self.assertEqual(progress.json()["status"], "failed")
        self.assertLess(progress.json()["jobs"][0]["progress_percent"], 100)

    def test_refresh_does_not_recreate_a_report_deleted_by_the_recipient(self):
        sender = self.account("deleted-report-sender")
        recipient = self.account("deleted-report-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id)
        with patch.object(main, "run_security_analysis", return_value=self.analysis("initial result")):
            first = self.client.post(
                f"/messages/{message_id}/analysis/refresh", headers=self.headers(recipient)
            )
        self.assertEqual(first.status_code, 200, first.text)
        report = self.db_rows("SELECT report_id FROM reports WHERE recipient_id = ?", (recipient["user_id"],))[0]
        deletion = self.client.delete(f"/reports/{report['report_id']}", headers=self.headers(recipient))
        self.assertEqual(deletion.status_code, 200, deletion.text)

        with patch.object(main, "run_security_analysis", return_value=self.analysis("refreshed result")):
            refreshed = self.client.post(
                f"/messages/{message_id}/analysis/refresh", headers=self.headers(recipient)
            )
        self.assertEqual(refreshed.status_code, 200, refreshed.text)
        self.assertEqual(self.db_rows("SELECT report_id FROM reports WHERE recipient_id = ?", (recipient["user_id"],)), [])

    def test_report_persistence_failure_returns_an_explicit_failed_result(self):
        sender = self.account("persistence-failure-sender")
        recipient = self.account("persistence-failure-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id)

        with (
            patch.object(main, "run_security_analysis", return_value=self.analysis("temporary analysis")),
            patch.object(main, "save_ai_analysis", side_effect=sqlite3.OperationalError("synthetic write failure")),
        ):
            response = self.client.post(
                f"/messages/{message_id}/analysis/refresh",
                headers=self.headers(recipient),
            )

        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()["ai_analysis"]
        self.assertEqual(result["analysis_status"], "failed")
        self.assertEqual(result["report_metadata"]["persistence_status"], "failed")
        self.assertTrue(any("could not be persisted" in error.lower() for error in result["processing_errors"]))
        self.assertEqual(self.db_rows("SELECT report_id FROM reports WHERE recipient_id = ?", (recipient["user_id"],)), [])

    def test_concurrent_refresh_requests_share_the_active_analysis(self):
        sender = self.account("concurrent-sender")
        recipient = self.account("concurrent-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id)
        analysis_started = Event()
        release_analysis = Event()

        def slow_analysis(**_kwargs):
            analysis_started.set()
            if not release_analysis.wait(10):
                raise TimeoutError("test failed to release analysis")
            return self.analysis("shared analysis result")

        endpoint = f"/messages/{message_id}/analysis/refresh"
        wait_request_id = str(uuid.uuid4())
        with patch.object(main, "run_security_analysis", side_effect=slow_analysis) as run_analysis:
            with ThreadPoolExecutor(max_workers=2) as executor:
                first = executor.submit(self.client.post, endpoint, headers=self.headers(recipient))
                self.assertTrue(analysis_started.wait(3), "first request never started analysis")
                second = executor.submit(
                    self.client.post,
                    endpoint,
                    headers={**self.headers(recipient), "X-Analysis-Request-ID": wait_request_id},
                )

                deadline = time.monotonic() + 3
                waiting = False
                while time.monotonic() < deadline:
                    progress = self.client.get(
                        f"/analysis-progress/{wait_request_id}", headers=self.headers(recipient)
                    )
                    if progress.status_code == 200 and progress.json().get("waiting_message_id") == message_id:
                        waiting = True
                        break
                    time.sleep(0.02)
                self.assertTrue(waiting, "second refresh did not wait for the active analysis")
                release_analysis.set()
                first_response = first.result(timeout=10)
                second_response = second.result(timeout=10)

        self.assertEqual(first_response.status_code, 200, first_response.text)
        self.assertEqual(second_response.status_code, 200, second_response.text)
        self.assertEqual(run_analysis.call_count, 1)

    def test_refresh_rejects_sender_outsider_saved_contact_and_missing_message(self):
        sender = self.account("access-sender")
        recipient = self.account("access-recipient")
        outsider = self.account("access-outsider")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id)
        endpoint = f"/messages/{message_id}/analysis/refresh"

        self.assertEqual(self.client.post(endpoint).status_code, 401)
        self.assertEqual(self.client.post(endpoint, headers=self.headers(sender)).status_code, 403)
        self.assertEqual(self.client.post(endpoint, headers=self.headers(outsider)).status_code, 403)
        self.assertEqual(self.client.post("/messages/999999/analysis/refresh", headers=self.headers(recipient)).status_code, 404)

        saved = self.client.post(
            "/contacts/add",
            headers=self.headers(recipient),
            json={"user_id": recipient["user_id"], "contact_user_id": sender["user_id"]},
        )
        self.assertEqual(saved.status_code, 200, saved.text)
        response = self.client.post(endpoint, headers=self.headers(recipient))
        self.assertEqual(response.status_code, 409, response.text)

    def test_refresh_returns_not_found_for_message_hidden_by_cleared_history(self):
        sender = self.account("hidden-sender")
        recipient = self.account("hidden-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id)
        connection = sqlite3.connect(self.database_path)
        try:
            connection.execute(
                """
                INSERT INTO user_chat_state (user_id, chat_id, cleared_through_message_id)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id, chat_id) DO UPDATE SET
                    cleared_through_message_id = excluded.cleared_through_message_id
                """,
                (recipient["user_id"], chat_id, message_id),
            )
            connection.commit()
        finally:
            connection.close()

        response = self.client.post(
            f"/messages/{message_id}/analysis/refresh", headers=self.headers(recipient)
        )
        self.assertEqual(response.status_code, 404, response.text)

    def test_missing_attachment_is_passed_as_missing_and_saved_incomplete(self):
        sender = self.account("attachment-sender")
        recipient = self.account("attachment-recipient")
        chat_id = self.create_chat(sender, recipient)
        upload = self.client.post(
            "/messages/send-attachment",
            headers=self.headers(sender),
            data={"chat_id": chat_id, "sender_id": sender["user_id"], "recipient_id": recipient["user_id"]},
            files={"file": ("sample.txt", b"static fixture", "text/plain")},
        )
        self.assertEqual(upload.status_code, 200, upload.text)
        message_id = upload.json()["message_id"]
        stored_path = os.path.join(main.FILES_DIR, upload.json()["stored_filename"])
        os.remove(stored_path)

        unsupported = self.analysis("The attachment is unavailable.", status="incomplete")
        unsupported["file_analysis"] = {
            "analysis_status": "unsupported",
            "security_analysis": {
                "status": "Unsupported/Unknown File Type",
                "message": "File metadata and content are unavailable.",
                "suspicious_indicators": [],
            },
        }
        with patch.object(main, "run_security_analysis", return_value=unsupported) as run_analysis:
            response = self.client.post(
                f"/messages/{message_id}/analysis/refresh", headers=self.headers(recipient)
            )

        self.assertEqual(response.status_code, 200, response.text)
        passed_path = run_analysis.call_args.kwargs["file_path"]
        self.assertEqual(run_analysis.call_args.kwargs["display_filename"], "sample.txt")
        self.assertTrue(os.path.commonpath((main.FILES_DIR, passed_path)) == main.FILES_DIR)
        self.assertFalse(os.path.exists(passed_path))
        self.assertEqual(response.json()["ai_analysis"]["llm_analysis"]["analysis_status"], "incomplete")
        self.assertNotIn(os.path.dirname(main.FILES_DIR), response.text)


def json_load(value):
    import json

    return json.loads(value)


if __name__ == "__main__":
    unittest.main()
