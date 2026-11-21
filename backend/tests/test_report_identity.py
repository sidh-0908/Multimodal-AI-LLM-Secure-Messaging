"""Permanent report identity regressions, using synthetic temporary records only.

The seeded report ID, analysis ID and message ID deliberately differ. No test
opens the application database or invokes a model.
"""

import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import database, main
from backend.tests.confidence_fixtures import insert_security_fixture


class ReportIdentityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-report-identity-")
        self.database_path = str(Path(self.directory.name, "identity.db"))
        self.previous_database = database.DATABASE_NAME
        self.previous_files = main.FILES_DIR
        self.previous_worker_ready = main._analysis_worker_ready
        database.DATABASE_NAME = self.database_path
        main.FILES_DIR = str(Path(self.directory.name, "files"))
        Path(main.FILES_DIR).mkdir()
        main._analysis_worker_ready = False
        database.initialize_database(self.database_path)
        self.now = main.get_ist_time()
        self.clock = patch.object(main, "get_ist_time", return_value=self.now)
        self.clock.start()
        self.model = patch.object(main, "run_security_analysis", side_effect=AssertionError("No inference in identity tests"))
        self.model.start()
        self.current_user = 2
        self.previous_override = main.app.dependency_overrides.get(main.get_current_user)
        main.app.dependency_overrides[main.get_current_user] = lambda: {"user_id": self.current_user}
        self.client = TestClient(main.app)
        connection = database.get_connection()
        try:
            connection.executemany(
                "INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,'synthetic-unused')",
                [(1, "Sender", "identity-sender"), (2, "Receiver", "identity-receiver"),
                 (3, "Other receiver", "identity-other"), (4, "Outsider", "identity-outsider")],
            )
            connection.executemany("INSERT INTO chats(chat_id,user1_id,user2_id) VALUES(?,1,?)", [(11, 2), (12, 3)])
            connection.execute("INSERT INTO messages(message_id,chat_id,message_number,sender_id,message_text) VALUES(1000,11,1,1,'Retained synthetic history')")
            historical = self.analysis("Retained synthetic history")
            historical["report_metadata"] = {"message_id": 1000, "analysis_id": 17, "sender_id": 1, "receiver_id": 2}
            insert_security_fixture(connection, "ai_analysis", {
                "analysis_id": 17, "message_id": 1000, "recipient_id": 2, "analysis_result": historical,
                "threat_category": "No Threat Detected", "risk_level": "Low", "explanation": "Retained fixture",
            })
            insert_security_fixture(connection, "reports", {
                "report_id": 500, "report_number": 1, "analysis_id": 17, "sender_id": 1, "recipient_id": 2,
                "sender_status": "unknown_sender", "analysis_date": "2020-01-01", "analysis_time": "12:00:00",
                "created_at": "2020-01-01 06:30:00", "expires_at": "2099-01-01 12:00:00", "analysis_result": historical,
                "content_analyzed": "Retained synthetic history", "threat_category": "No Threat Detected",
                "risk_level": "Low", "evidence": "{}", "explanation": "Retained fixture",
            })
            connection.commit()
        finally:
            connection.close()

    def tearDown(self):
        try:
            self.client.close()
            connection = database.get_connection(self.database_path)
            try:
                self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
            finally:
                connection.close()
        finally:
            if self.previous_override is None:
                main.app.dependency_overrides.pop(main.get_current_user, None)
            else:
                main.app.dependency_overrides[main.get_current_user] = self.previous_override
            self.model.stop()
            self.clock.stop()
            main._analysis_worker_ready = self.previous_worker_ready
            main.FILES_DIR = self.previous_files
            database.DATABASE_NAME = self.previous_database
            self.directory.cleanup()

    @staticmethod
    def analysis(text="Synthetic identity message", explanation="Controlled saved result"):
        return {
            "analysis_status": "completed", "processing_stages": [], "processing_errors": [],
            "processing_warnings": [], "analysis_limitations": [], "deterministic_findings": [],
            "file_analysis": None, "evidence": {"message_text": text, "detected_urls": [], "url_analysis": []},
            "cross_verification": {"normalized_evidence": [], "findings": []},
            "consistency_check": {"is_consistent": True, "warnings": [], "checks": []},
            "llm_analysis": {"analysis_status": "complete", "model_verification_status": "verified",
                "threat_category": "No Threat Detected", "risk_level": "Low", "evidence": [],
                "explanation": explanation, "recommended_action": "May Open"},
        }

    def rows(self, sql, parameters=()):
        connection = database.get_connection(self.database_path)
        try:
            return [dict(row) for row in connection.execute(sql, parameters)]
        finally:
            connection.close()

    def message(self, message_id, recipient=2, *, attachment=False):
        chat_id = 11 if recipient == 2 else 12
        path = str(Path(main.FILES_DIR, f"synthetic-{message_id}.bin")) if attachment else None
        if path:
            Path(path).write_bytes(b"Attachment bytes must survive report deletion and expiration.")
        connection = database.get_connection()
        try:
            number = connection.execute("SELECT COALESCE(MAX(message_number),0)+1 FROM messages WHERE chat_id=?", (chat_id,)).fetchone()[0]
            connection.execute(
                """INSERT INTO messages(message_id,chat_id,message_number,sender_id,message_text,attachment_path,attachment_name,attachment_type)
                   VALUES(?,?,?,1,?,?,?,?)""",
                (message_id, chat_id, number, "Synthetic identity message", path,
                 f"synthetic-{message_id}.bin" if path else None, "application/octet-stream" if path else None),
            )
            connection.commit()
        finally:
            connection.close()
        return path

    def save(self, message_id, recipient=2, *, refresh=False, explanation="Controlled saved result"):
        return main.save_ai_analysis(message_id=message_id, sender_id=1, recipient_id=recipient,
            sender_status="unknown_sender", analysis_result=self.analysis(explanation=explanation), force_refresh=refresh)

    def api(self, path, **kwargs):
        response = self.client.get(path, **kwargs)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_generated_primary_key_is_identical_in_save_chat_list_summary_ids_and_detail(self):
        self.message(1001)
        saved = self.save(1001)
        row = self.rows("SELECT * FROM reports WHERE analysis_id=? AND recipient_id=2", (saved["analysis_id"],))[0]
        identity = row["report_id"]
        self.assertEqual(identity, 501)
        self.assertEqual(saved["report_id"], identity)
        self.assertEqual(row["report_number"], 2)
        self.assertNotEqual(identity, saved["analysis_id"])
        self.assertNotEqual(identity, 1001)
        self.assertEqual(self.api(f"/reports/{identity}")["report_id"], identity)
        for params in ({}, {"view": "summary", "limit": 200}):
            reports = self.api("/reports", params=params)["reports"]
            selected = next(report for report in reports if report["report_id"] == identity)
            self.assertEqual(selected["analysis_id"], saved["analysis_id"])
            if not params:
                self.assertEqual(selected["message_id"], 1001)
        self.assertEqual(self.api("/reports/ids")["report_ids"], [500, identity])
        chat_message = next(item for item in self.api("/messages/11")["messages"] if item["message_id"] == 1001)
        self.assertEqual(chat_message["ai_analysis"]["report_id"], identity)
        self.assertEqual(chat_message["ai_analysis"]["analysis_id"], saved["analysis_id"])

    def test_sequential_reports_survive_client_reload_and_backend_startup_without_reidentification(self):
        for message_id in (1001, 1002, 1003):
            self.message(message_id)
        saved = [self.save(message_id) for message_id in (1001, 1002, 1003)]
        self.assertEqual([item["report_id"] for item in saved], [501, 502, 503])
        before = self.rows("SELECT report_id,analysis_id,analysis_result,created_at,expires_at FROM reports ORDER BY report_id")
        self.client.close()
        # This runs the real startup initialization/recovery/retention handlers
        # against the temporary DB; no jobs exist and inference is forbidden.
        with TestClient(main.app) as restarted:
            response = restarted.get("/reports/ids")
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["report_ids"], [500, 501, 502, 503])
            self.assertEqual(restarted.get("/reports/500").json()["report_id"], 500)
            messages = restarted.get("/messages/11").json()["messages"]
            self.assertEqual({item["ai_analysis"]["report_id"] for item in messages}, {500, 501, 502, 503})
        self.client = TestClient(main.app)
        self.assertEqual(self.rows("SELECT report_id,analysis_id,analysis_result,created_at,expires_at FROM reports ORDER BY report_id"), before)

    def test_concurrent_separate_connections_allocate_unique_reports_for_the_correct_messages(self):
        message_ids = list(range(1001, 1007))
        for message_id in message_ids:
            self.message(message_id)
        barrier = threading.Barrier(len(message_ids))

        def save_concurrently(message_id):
            barrier.wait(timeout=10)
            return self.save(message_id)

        with ThreadPoolExecutor(max_workers=len(message_ids)) as executor:
            results = list(executor.map(save_concurrently, message_ids))
        self.assertEqual(sorted(item["report_id"] for item in results), list(range(501, 507)))
        self.assertEqual(len({item["analysis_id"] for item in results}), len(message_ids))
        for message_id, result in zip(message_ids, results):
            row = self.rows("SELECT a.message_id,a.recipient_id,r.report_id FROM reports r JOIN ai_analysis a USING(analysis_id) WHERE r.report_id=?", (result["report_id"],))[0]
            self.assertEqual(row, {"message_id": message_id, "recipient_id": 2, "report_id": result["report_id"]})

    def test_concurrent_same_message_retries_and_explicit_refresh_retain_one_identity_and_deadline(self):
        self.message(1001)
        barrier = threading.Barrier(8)

        def retry(_):
            barrier.wait(timeout=10)
            return self.save(1001)

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(retry, range(8)))
        self.assertEqual({item["report_id"] for item in results}, {501})
        self.assertEqual(len({item["analysis_id"] for item in results}), 1)
        self.assertEqual(len(self.rows("SELECT * FROM ai_analysis WHERE message_id=1001 AND recipient_id=2")), 1)
        self.assertEqual(len(self.rows("SELECT * FROM reports WHERE report_id<>500")), 1)
        before = self.rows("SELECT report_id,created_at,expires_at FROM reports WHERE report_id=501")[0]
        refreshed = self.save(1001, refresh=True, explanation="Updated synthetic analysis")
        self.assertEqual(refreshed["report_id"], 501)
        self.assertEqual(self.rows("SELECT report_id,created_at,expires_at FROM reports WHERE report_id=501")[0], before)

    def test_failed_report_insert_rolls_back_analysis_and_cannot_leak_a_report_reference(self):
        self.message(1001)
        before = self.rows("SELECT * FROM sqlite_sequence ORDER BY name")
        connection = database.get_connection()
        try:
            connection.execute("CREATE TRIGGER reject_synthetic_report BEFORE INSERT ON reports BEGIN SELECT RAISE(ABORT,'synthetic report write failure'); END")
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "synthetic report write failure"):
            self.save(1001)
        self.assertEqual(self.rows("SELECT * FROM sqlite_sequence ORDER BY name"), before)
        self.assertEqual(self.rows("SELECT analysis_id FROM ai_analysis WHERE message_id=1001"), [])
        self.assertEqual(self.api("/reports/ids")["report_ids"], [500])
        chat_message = next(item for item in self.api("/messages/11")["messages"] if item["message_id"] == 1001)
        self.assertIsNone(chat_message["ai_analysis"])
        connection = database.get_connection()
        try:
            connection.execute("DROP TRIGGER reject_synthetic_report")
            connection.commit()
        finally:
            connection.close()
        self.assertEqual(self.save(1001)["report_id"], 501)

    def test_recipient_scoping_prevents_reading_or_deleting_another_users_canonical_id(self):
        self.message(1001)
        self.message(2001, recipient=3)
        alice = self.save(1001)["report_id"]
        bob = self.save(2001, recipient=3)["report_id"]
        self.assertNotEqual(alice, bob)
        for user, own, other in ((2, alice, bob), (3, bob, alice)):
            self.current_user = user
            self.assertEqual(self.api(f"/reports/{own}")["report_id"], own)
            self.assertEqual(self.client.get(f"/reports/{other}").status_code, 404)
            self.assertEqual(self.client.delete(f"/reports/{other}").status_code, 404)
            self.assertIn(own, self.api("/reports/ids")["report_ids"])
            self.assertNotIn(other, self.api("/reports/ids")["report_ids"])
        self.assertEqual([row["report_id"] for row in self.rows("SELECT report_id FROM reports ORDER BY report_id")], [500, alice, bob])

    def test_deleting_canonical_ids_preserves_messages_files_and_never_reuses_deleted_high_ids(self):
        attachment = self.message(1001, attachment=True)
        self.message(1002)
        first, last = self.save(1001)["report_id"], self.save(1002)["report_id"]
        messages_before = self.rows("SELECT * FROM messages ORDER BY message_id")
        bytes_before = Path(attachment).read_bytes()
        self.assertEqual(self.client.delete("/reports/2").status_code, 404, "A collection ordinal is not a valid substituted report identity")
        for identity in (first, last):
            deleted = self.client.delete(f"/reports/{identity}")
            self.assertEqual(deleted.status_code, 200, deleted.text)
            self.assertEqual(self.client.get(f"/reports/{identity}").status_code, 404)
        self.assertEqual(self.rows("SELECT * FROM messages ORDER BY message_id"), messages_before)
        self.assertEqual(Path(attachment).read_bytes(), bytes_before)
        self.assertEqual(len(self.rows("SELECT * FROM ai_analysis")), 3)
        self.message(1003)
        self.assertGreater(self.save(1003)["report_id"], last)
        self.assertEqual(self.api("/reports/500")["report_id"], 500)
        self.assertIsNone(self.save(1001, refresh=True)["report_id"], "An explicit refresh cannot recreate a deleted report")

    def test_thirty_day_expiry_uses_original_deadline_and_preserves_other_ids_messages_and_files(self):
        attachment = self.message(1001, attachment=True)
        self.message(1002)
        first = self.save(1001)["report_id"]
        first_row = self.rows("SELECT report_id,analysis_id,expires_at FROM reports WHERE report_id=?", (first,))[0]
        expected_deadline = datetime.strptime(self.now, "%Y-%m-%d %H:%M:%S") + timedelta(days=30)
        self.assertEqual(first_row["expires_at"], expected_deadline.strftime("%Y-%m-%d %H:%M:%S"))
        tomorrow = (datetime.strptime(self.now, "%Y-%m-%d %H:%M:%S") + timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        with patch.object(main, "get_ist_time", return_value=tomorrow):
            second = self.save(1002)["report_id"]
            self.assertEqual(self.save(1001, refresh=True)["report_id"], first)
        self.assertEqual(self.rows("SELECT expires_at FROM reports WHERE report_id=?", (first,))[0]["expires_at"], first_row["expires_at"])
        surviving_before = self.rows("SELECT report_id,analysis_id,analysis_result,created_at,expires_at FROM reports WHERE report_id=?", (second,))[0]
        messages_before = self.rows("SELECT * FROM messages ORDER BY message_id")
        with patch.object(main, "get_ist_time", return_value=(expected_deadline - timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S")):
            self.assertEqual(main.cleanup_expired_reports(), 0)
        with patch.object(main, "get_ist_time", return_value=expected_deadline.strftime("%Y-%m-%d %H:%M:%S")):
            self.assertEqual(main.cleanup_expired_reports(), 1)
            self.assertEqual(self.client.get(f"/reports/{first}").status_code, 404)
            self.assertEqual(self.api("/reports/ids")["report_ids"], [500, second])
            messages = self.api("/messages/11")["messages"]
            self.assertIsNone(next(item for item in messages if item["message_id"] == 1001)["ai_analysis"]["report_id"])
            self.assertEqual(next(item for item in messages if item["message_id"] == 1002)["ai_analysis"]["report_id"], second)
        self.assertEqual(self.rows("SELECT report_id,analysis_id,analysis_result,created_at,expires_at FROM reports WHERE report_id=?", (second,))[0], surviving_before)
        self.assertEqual(self.rows("SELECT * FROM messages ORDER BY message_id"), messages_before)
        self.assertTrue(os.path.isfile(attachment))
        self.assertIsNotNone(self.rows("SELECT * FROM ai_analysis WHERE analysis_id=?", (first_row["analysis_id"],))[0])


if __name__ == "__main__":
    unittest.main()
