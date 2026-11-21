import os
import json
import io
import sqlite3
import tempfile
import time
import unittest
import uuid
import struct
import zipfile
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import database
from backend.tests.confidence_fixtures import insert_security_fixture, update_security_fixture
from ai_engine import ai_pipeline, file_analyzer


_IMPORT_DATABASE = tempfile.TemporaryDirectory(prefix="securechat-chat-tests-")
database.DATABASE_NAME = os.path.join(_IMPORT_DATABASE.name, "import.db")

from backend import main  # noqa: E402


class ChatSectionsAndUnreadTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-api-")
        self.database_path = os.path.join(self.temp_dir.name, "secure_messaging.db")
        database.DATABASE_NAME = self.database_path
        database.initialize_database(self.database_path)
        self.previous_analysis_worker_ready = main._analysis_worker_ready
        main._analysis_worker_ready = False
        with main._analysis_progress_lock:
            main._analysis_progress_sessions.clear()

        self.previous_files_dir = main.FILES_DIR
        main.FILES_DIR = os.path.join(self.temp_dir.name, "uploads", "files")
        os.makedirs(main.FILES_DIR, exist_ok=True)
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        main._analysis_worker_ready = self.previous_analysis_worker_ready
        main.FILES_DIR = self.previous_files_dir
        self.temp_dir.cleanup()

    def account(self, name, username):
        password = "temporary-test-password"
        registered = self.client.post(
            "/register",
            json={"name": name, "username": username, "password": password},
        )
        self.assertEqual(registered.status_code, 200, registered.text)
        login = self.client.post(
            "/login",
            json={"username": username, "password": password},
        )
        self.assertEqual(login.status_code, 200, login.text)
        return {
            "user_id": login.json()["user_id"],
            "token": login.json()["access_token"],
            "username": username,
        }

    @staticmethod
    def headers(account):
        return {"Authorization": f"Bearer {account['token']}"}

    def test_registration_rejects_empty_short_and_bcrypt_overlong_passwords(self):
        for password in ("", "short", "😀" * 19):
            with self.subTest(password_length=len(password)):
                response = self.client.post(
                    "/register",
                    json={
                        "name": "Invalid password",
                        "username": f"invalid-{len(password)}-{ord(password[0]) if password else 0}",
                        "password": password,
                    },
                )
                self.assertEqual(response.status_code, 422, response.text)

    def test_login_does_not_accept_bcrypt_truncated_password_equivalent(self):
        account = self.account("Password test", "password-truncation-test")
        response = self.client.post(
            "/login",
            json={
                "username": account["username"],
                "password": "temporary-test-password" + "x" * 60,
            },
        )
        self.assertEqual(response.status_code, 401, response.text)

    def test_security_center_metrics_match_unknown_section_and_scope(self):
        owner = self.account("Dashboard owner", "dashboard-owner")
        other_owner = self.account("Other dashboard owner", "dashboard-other-owner")

        connection = database.get_connection(self.database_path)
        try:
            peer_ids = []
            for index in range(12):
                cursor = connection.execute(
                    "INSERT INTO users (name, username, password_hash) VALUES (?, ?, ?)",
                    (f"Unknown fixture {index}", f"dashboard-peer-{index}", "fixture-hash"),
                )
                peer_ids.append(cursor.lastrowid)
                chat_cursor = connection.execute(
                    "INSERT INTO chats (user1_id, user2_id) VALUES (?, ?)",
                    (peer_ids[-1], owner["user_id"]),
                )
                chat_id = chat_cursor.lastrowid
                message_total = 20 if index == 0 else 3 if index == 1 else 1 if index == 2 else 0
                connection.executemany(
                    "INSERT INTO messages (chat_id, message_number, sender_id, message_text) VALUES (?, ?, ?, ?)",
                    [
                        (chat_id, number, peer_ids[-1], f"fixture message {number}")
                        for number in range(1, message_total + 1)
                    ],
                )

            # Legacy duplicate conversation rows still represent one sender.
            connection.execute(
                "INSERT INTO chats (user1_id, user2_id) VALUES (?, ?)",
                (peer_ids[0], owner["user_id"]),
            )

            # Multiple retained reports and analyses from one sender must not
            # inflate the sender count; undetermined outcomes are not threats.
            for index, (category, risk, outcome) in enumerate([
                ("No Threat Detected", "Low", "No Threat Detected"),
                ("Phishing", "High", "Threat Detected"),
                ("Scam/Fraud", "Critical", "Threat Detected"),
                ("Unknown", "Undetermined", "Unable to Determine"),
                ("Phishing", "High", None),  # provisional model fields without a final assessment
            ]):
                message_id = connection.execute(
                    "SELECT message_id FROM messages WHERE chat_id = (SELECT chat_id FROM chats WHERE user1_id = ? AND user2_id = ?) ORDER BY message_id LIMIT 1",
                    (peer_ids[0], owner["user_id"]),
                ).fetchone()["message_id"]
                analysis_result_data = {
                    "analysis_status": "complete",
                    "llm_analysis": {
                        "analysis_status": "complete",
                        "threat_category": category,
                        "risk_level": risk,
                        "evidence": [],
                    },
                    "processing_stages": [
                        {"id": "local_llm_analysis", "status": "completed"},
                    ],
                }
                if outcome is not None:
                    analysis_result_data["threat_assessment"] = {
                        "outcome": outcome,
                        "risk_level": risk,
                        "recommended_action": "Review the report.",
                    }
                analysis_result = json.dumps(analysis_result_data)
                analysis_cursor = insert_security_fixture(connection, "ai_analysis", {
                    "message_id": message_id, "recipient_id": owner["user_id"],
                    "threat_category": category, "risk_level": risk, "analysis_result": analysis_result,
                })
                insert_security_fixture(connection, "reports", {
                    "report_number": index + 1, "analysis_id": analysis_cursor.lastrowid,
                    "sender_id": peer_ids[0], "recipient_id": owner["user_id"], "sender_status": "unknown_sender",
                    "analysis_date": "2026-10-22", "analysis_time": "12:00:00", "content_analyzed": "fixture",
                    "threat_category": category, "risk_level": risk, "evidence": "{}", "explanation": "fixture report",
                    "expires_at": "2099-01-01 00:00:00", "analysis_result": analysis_result,
                })

            for index, status, error in [
                (0, "completed", None),
                (1, "partial", "Some content was not inspected."),
                (2, "failed", "The analysis worker failed."),
            ]:
                message_id = connection.execute(
                    "SELECT message_id FROM messages WHERE sender_id = ? ORDER BY message_id LIMIT 1",
                    (peer_ids[index],),
                ).fetchone()["message_id"]
                connection.execute(
                    """
                    INSERT INTO analysis_jobs
                        (job_id, message_id, recipient_id, status, progress_json,
                         progress_percent, error, updated_at, finished_at)
                    VALUES (?, ?, ?, ?, '[]', ?, ?, '2026-10-22 12:00:00', '2026-10-22 12:00:00')
                    """,
                    (
                        f"dashboard-job-{index}",
                        message_id,
                        owner["user_id"],
                        status,
                        100 if status == "completed" else 50,
                        error,
                    ),
                )

            connection.commit()
        finally:
            connection.close()

        section_rows = self.chats_for(owner)
        unknown_rows = [row for row in section_rows if row["classification"] == "unknown_sender"]
        distinct_section_senders = {row["participant_id"] for row in unknown_rows}
        self.assertEqual(len(unknown_rows), 13)  # the full list is returned; no page truncation
        self.assertEqual(len(distinct_section_senders), 12)  # 20 messages remain one sender

        with patch.object(
            main,
            "_get_user_chats",
            side_effect=AssertionError("dashboard must not build the full chat list"),
        ), patch.object(
            main,
            "get_reports",
            side_effect=AssertionError("dashboard must not load full report records"),
        ):
            summary_response = self.client.get(
                "/security-center/summary", headers=self.headers(owner)
            )
        self.assertEqual(summary_response.status_code, 200, summary_response.text)
        summary = summary_response.json()
        self.assertEqual(summary["unknown_senders"], len(distinct_section_senders))
        self.assertEqual(summary["reports"], 5)
        self.assertEqual(summary["unknown_sender_analyses"], 5)
        self.assertEqual(summary["threat_reports"], 2)
        self.assertEqual(summary["threat_messages"], 1)
        self.assertEqual(summary["high_risk_reports"], 2)
        self.assertEqual(summary["high_risk_messages"], 1)
        self.assertEqual(summary["report_retention_days"], 30)
        reports_response = self.client.get("/reports", headers=self.headers(owner))
        self.assertEqual(reports_response.status_code, 200, reports_response.text)
        self.assertEqual(summary["reports"], reports_response.json()["count"])
        # Activity is a bounded report history; unrelated mutable job outcomes
        # cannot relabel an existing complete report or replace its identity.
        self.assertEqual(len(summary["recent_activity"]), 5)
        self.assertEqual({item["status"] for item in summary["recent_activity"]}, {"completed"})
        self.assertTrue(any(item["report_id"] is not None for item in summary["recent_activity"]))
        self.assertEqual(
            len([item["report_id"] for item in summary["recent_activity"] if item["report_id"] is not None]),
            len({item["report_id"] for item in summary["recent_activity"] if item["report_id"] is not None}),
        )
        completed_activity = next(
            item for item in summary["recent_activity"] if item["status"] == "completed"
        )
        self.assertTrue(completed_activity["summary"].startswith("Saved category: Phishing"))
        self.assertIn("final assessment unavailable", completed_activity["summary"])
        self.assertIsNotNone(completed_activity["analysis_id"])
        report_by_id = {
            report["report_id"]: report
            for report in reports_response.json()["reports"]
        }
        self.assertEqual(
            report_by_id[completed_activity["report_id"]]["analysis_id"],
            completed_activity["analysis_id"],
        )
        linked_report = report_by_id[completed_activity["report_id"]]
        connection = database.get_connection(self.database_path)
        try:
            linked_chat_id = connection.execute(
                "SELECT chat_id FROM messages WHERE message_id = ?",
                (linked_report["message_id"],),
            ).fetchone()["chat_id"]
        finally:
            connection.close()
        message_response = self.client.get(
            f"/messages/{linked_chat_id}", headers=self.headers(owner)
        )
        self.assertEqual(message_response.status_code, 200, message_response.text)
        linked_message = next(
            message for message in message_response.json()["messages"]
            if message["message_id"] == linked_report["message_id"]
        )
        self.assertEqual(linked_message["ai_analysis"]["analysis_id"], linked_report["analysis_id"])
        self.assertEqual(linked_message["ai_analysis"]["report_id"], linked_report["report_id"])
        self.assertEqual(completed_activity["activity_id"], f"report:{completed_activity['report_id']}")
        self.assertTrue(any(
            item["outcome"] == "Threat Detected" and item["status"] == "completed"
            for item in summary["recent_activity"]
        ))

        # The same chat can be unknown for another user; no owner's chats or
        # contacts leak into that user's independently computed section count.
        self.create_chat(other_owner, {"user_id": peer_ids[0]})
        other_rows = self.chats_for(other_owner)
        other_unknown = {row["participant_id"] for row in other_rows if row["classification"] == "unknown_sender"}
        other_summary = self.client.get(
            "/security-center/summary", headers=self.headers(other_owner)
        )
        self.assertEqual(other_summary.status_code, 200, other_summary.text)
        self.assertEqual(other_summary.json()["unknown_senders"], len(other_unknown))
        self.assertEqual(len(other_unknown), 1)

        self.save_contact(owner, {"user_id": peer_ids[0]})
        after_contact = self.client.get(
            "/security-center/summary", headers=self.headers(owner)
        )
        self.assertEqual(after_contact.status_code, 200, after_contact.text)
        self.assertEqual(after_contact.json()["unknown_senders"], 11)
        self.assertEqual(after_contact.json()["reports"], 5)
        self.assertEqual(self.client.get("/reports", headers=self.headers(owner)).json()["count"], 5)

        connection = database.get_connection(self.database_path)
        try:
            indexes = {
                table: {row["name"] for row in connection.execute(f"PRAGMA index_list({table})")}
                for table in ("chats", "reports", "ai_analysis", "analysis_jobs")
            }
        finally:
            connection.close()
        self.assertIn("idx_chats_user1_id", indexes["chats"])
        self.assertIn("idx_chats_user2_id", indexes["chats"])
        self.assertIn("idx_reports_recipient_status_expiry", indexes["reports"])
        self.assertIn("idx_reports_recipient_analysis_report", indexes["reports"])
        self.assertIn("idx_ai_analysis_recipient_message", indexes["ai_analysis"])
        self.assertIn("idx_analysis_jobs_recipient_recent", indexes["analysis_jobs"])

    def test_security_preferences_persist_per_account_and_gate_automatic_analysis(self):
        owner = self.account("Preferences owner", "preferences-owner")
        sender = self.account("Preferences sender", "preferences-sender")
        self.assertEqual(self.client.get("/settings/security").status_code, 401)
        settings = self.client.get("/settings/security", headers=self.headers(owner)).json()
        self.assertTrue(settings["ai_protection_enabled"])
        self.assertFalse(settings["saved_contact_analysis_enabled"])
        self.assertFalse(settings["saved_contact_analysis_supported"])
        for payload in ({"saved_contact_analysis_enabled": True}, {"ai_protection_enabled": "false"}, {"user_id": sender["user_id"]}):
            response = self.client.patch("/settings/security", headers=self.headers(owner), json=payload)
            self.assertEqual(response.status_code, 422, response.text)

        chat_id = self.create_chat(sender, owner)
        first_message = self.send_text(sender, owner, chat_id)
        updated = self.client.patch("/settings/security", headers=self.headers(owner), json={
            "unknown_sender_scanning_enabled": False,
            "security_notifications_enabled": False,
        })
        self.assertEqual(updated.status_code, 200, updated.text)
        second_message = self.send_text(sender, owner, chat_id)
        with patch.object(main, "run_security_analysis", side_effect=AssertionError("disabled protection must not inspect content")):
            connection = database.get_connection(self.database_path)
            try:
                first_job = connection.execute("SELECT job_id, status FROM analysis_jobs WHERE message_id = ?", (first_message,)).fetchone()
                self.assertEqual(first_job["status"], "cancelled")
                self.assertIsNone(connection.execute("SELECT 1 FROM analysis_jobs WHERE message_id = ?", (second_message,)).fetchone())
                persisted = connection.execute("SELECT * FROM user_security_settings WHERE user_id = ?", (owner["user_id"],)).fetchone()
                self.assertEqual(persisted["unknown_sender_scanning_enabled"], 0)
                self.assertEqual(persisted["security_notifications_enabled"], 0)
            finally:
                connection.close()
            main._execute_persistent_analysis_job(first_job["job_id"])
        self.assertFalse(self.client.get("/settings/security", headers=self.headers(owner)).json()["unknown_sender_scanning_enabled"])
        self.assertTrue(self.client.get("/settings/security", headers=self.headers(sender)).json()["unknown_sender_scanning_enabled"])

        enabled = self.client.patch("/settings/security", headers=self.headers(owner), json={"unknown_sender_scanning_enabled": True})
        self.assertEqual(enabled.status_code, 200, enabled.text)
        third_message = self.send_text(sender, owner, chat_id)
        self.save_contact(owner, sender)
        fourth_message = self.send_text(sender, owner, chat_id)
        with patch.object(main, "run_security_analysis", side_effect=AssertionError("saved contacts must never be inspected")):
            connection = database.get_connection(self.database_path)
            try:
                job = connection.execute("SELECT job_id FROM analysis_jobs WHERE message_id = ?", (third_message,)).fetchone()
                self.assertIsNotNone(job)
                self.assertIsNone(connection.execute("SELECT 1 FROM analysis_jobs WHERE message_id = ?", (fourth_message,)).fetchone())
            finally:
                connection.close()
            main._execute_persistent_analysis_job(job["job_id"])

    def test_security_summary_uses_real_active_stage_data_and_no_inference(self):
        owner = self.account("Pipeline owner", "pipeline-owner")
        sender = self.account("Pipeline sender", "pipeline-sender")
        outsider = self.account("Pipeline outsider", "pipeline-outsider")
        chat_id = self.create_chat(sender, owner)
        first_message = self.send_text(sender, owner, chat_id)
        second_message = self.send_text(sender, owner, chat_id)
        stages = main._analysis_job_stages("")
        stages[0]["status"] = "completed"
        stages[2]["status"] = "completed"
        stages[3]["status"] = "completed"
        stages[4]["status"] = "waiting"
        stages[4]["detail"] = "Waiting for local model capacity"
        connection = database.get_connection(self.database_path)
        try:
            connection.execute("UPDATE analysis_jobs SET status = 'running', progress_json = ?, progress_percent = 97, started_at = ? WHERE message_id = ?", (json.dumps(stages), database.get_ist_time(), first_message))
            connection.commit()
        finally:
            connection.close()
        with patch.object(main, "run_security_analysis", side_effect=AssertionError("dashboard must not invoke inference")):
            summary = self.client.get("/security-center/summary", headers=self.headers(owner)).json()
            other_summary = self.client.get("/security-center/summary", headers=self.headers(outsider)).json()
        self.assertEqual(summary["active_job_count"], 2)
        running, queued = summary["active_jobs"]
        self.assertEqual(running["message_id"], first_message)
        self.assertEqual(running["chat_id"], chat_id)
        self.assertEqual(running["current_stage_id"], "local_llm_analysis")
        self.assertEqual(running["current_stage"], "Waiting for local model capacity")
        self.assertEqual(running["completed_stages"], 3)
        self.assertEqual(running["total_stages"], 7)
        self.assertIsNone(running["progress_percent"])
        self.assertEqual(queued["message_id"], second_message)
        self.assertIsNone(queued["progress_percent"])
        self.assertEqual(other_summary["active_jobs"], [])
        self.assertEqual(other_summary["active_job_count"], 0)
        self.assertEqual(len(summary["trend_buckets"]), 7)
        self.assertTrue(all(bucket["reports"] == 0 for bucket in summary["trend_buckets"]))

    def test_security_summary_report_snapshot_survives_mutated_analysis_and_orphan_history(self):
        owner = self.account("History owner", "history-owner")
        sender = self.account("History sender", "history-sender")
        chat_id = self.create_chat(sender, owner)
        message_id = self.send_text(sender, owner, chat_id)
        now = database.get_ist_time()
        saved = {
            "analysis_status": "partial",
            "threat_assessment": {"outcome": "Threat Detected", "risk_level": "High"},
            "report_metadata": {"message_id": message_id, "filename": "original.zip"},
            "processing_warnings": ["Encrypted content omitted.", "Encrypted content omitted."],
            "analysis_limitations": ["Encrypted content omitted."],
        }
        connection = database.get_connection(self.database_path)
        try:
            analysis_id = insert_security_fixture(connection, "ai_analysis", {
                "message_id": message_id, "recipient_id": owner["user_id"], "analysis_result": {"analysis_status": "failed"},
            }).lastrowid
            report_ids = []
            for number in range(1, 8):
                report_ids.append(insert_security_fixture(connection, "reports", {
                    "report_number": number, "analysis_id": analysis_id, "sender_id": sender["user_id"],
                    "recipient_id": owner["user_id"], "sender_status": "unknown_sender", "analysis_date": now[:10],
                    "analysis_time": now[11:], "content_analyzed": "Archive", "threat_category": "Credential Theft",
                    "risk_level": "High", "evidence": "{}", "explanation": "Persisted original evidence.",
                    "expires_at": "2099-01-01 00:00:00", "analysis_result": saved,
                }).lastrowid)
            connection.execute("DELETE FROM ai_analysis WHERE analysis_id = ?", (analysis_id,))
            connection.commit()
        finally:
            connection.close()
        summary = self.client.get("/security-center/summary", headers=self.headers(owner)).json()
        self.assertEqual(summary["reports"], 7)
        self.assertEqual(summary["threat_reports"], 7)
        self.assertEqual(summary["threat_messages"], 1)
        self.assertEqual(summary["high_risk_messages"], 1)
        self.assertEqual([row["report_id"] for row in summary["recent_activity"]], list(reversed(report_ids[-5:])))
        for row in summary["recent_activity"]:
            self.assertEqual(row["status"], "partial")
            self.assertEqual(row["outcome"], "Threat Detected")
            self.assertEqual(row["filename"], "original.zip")
            self.assertEqual(row["message_id"], message_id)
            self.assertEqual(row["warnings"], ["Encrypted content omitted."])
        self.assertEqual(summary["trend_buckets"][-1]["reports"], 7)
        self.assertEqual(summary["trend_buckets"][-1]["threat_messages"], 1)
        self.assertEqual(summary["trend_buckets"][-1]["unknown_senders"], 1)

    def test_security_activity_and_reports_do_not_clear_incomplete_legacy_snapshots(self):
        owner = self.account("Legacy report owner", "legacy-report-owner")
        sender = self.account("Legacy report sender", "legacy-report-sender")
        chat_id = self.create_chat(sender, owner)
        message_id = self.send_text(sender, owner, chat_id)
        connection = database.get_connection(self.database_path)
        try:
            analysis_id = insert_security_fixture(connection, "ai_analysis", {
                "message_id": message_id, "recipient_id": owner["user_id"],
            }).lastrowid
            report_id = insert_security_fixture(connection, "reports", {
                "report_number": 1, "analysis_id": analysis_id, "sender_id": sender["user_id"],
                "recipient_id": owner["user_id"], "sender_status": "unknown_sender", "analysis_date": "2026-10-22",
                "analysis_time": "12:00:00", "content_analyzed": "Legacy content", "threat_category": "No Threat Detected",
                "risk_level": "Low", "evidence": "{}", "explanation": "Saved legacy output.", "expires_at": "2099-01-01 00:00:00",
            }).lastrowid
            connection.commit()
        finally:
            connection.close()

        for overrides, expected_status in (
            ({"analysis_status": "partial"}, "partial"),
            ({"analysis_status": "completed_with_warnings"}, "partial"),
            ({"analysis_status": "failed"}, "failed"),
            ({"analysis_status": "unsupported"}, "unsupported"),
            ({"analysis_status": None}, "failed"),
            ({"file_analysis": {"analysis_status": "partial"}}, "partial"),
            ({"llm_analysis": {"analysis_status": "incomplete"}}, "failed"),
        ):
            with self.subTest(overrides=overrides):
                saved = {
                    "analysis_status": "complete",
                    "threat_assessment": {
                        "outcome": "No Threat Detected", "risk_level": "Low", "recommended_action": "May Open",
                    },
                    "llm_analysis": {"analysis_status": "complete", "threat_category": "No Threat Detected", "risk_level": "Low"},
                    **overrides,
                }
                serialized = json.dumps(saved)
                connection = database.get_connection(self.database_path)
                try:
                    update_security_fixture(connection, "reports", report_id, saved)
                    serialized = json.dumps(saved, allow_nan=False)
                    connection.commit()
                finally:
                    connection.close()
                summary = self.client.get("/security-center/summary", headers=self.headers(owner))
                self.assertEqual(summary.status_code, 200, summary.text)
                activity = summary.json()["recent_activity"][0]
                self.assertEqual(activity["report_id"], report_id)
                self.assertEqual(activity["status"], expected_status)
                self.assertEqual(activity["outcome"], "Unable to Determine")
                self.assertEqual(activity["risk_level"], "Undetermined")
                report = self.client.get("/reports", headers=self.headers(owner)).json()["reports"][0]
                self.assertEqual(report["threat_assessment"]["outcome"], "Unable to Determine")
                self.assertEqual(report["recommended_action"], "Cannot Determine Safely")
                connection = database.get_connection(self.database_path)
                try:
                    self.assertEqual(connection.execute("SELECT analysis_result FROM reports WHERE report_id = ?", (report_id,)).fetchone()[0], serialized)
                finally:
                    connection.close()

    def create_chat(self, sender, recipient):
        response = self.client.post(
            "/chats/create",
            headers=self.headers(sender),
            json={"user1_id": sender["user_id"], "user2_id": recipient["user_id"]},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["chat_id"]

    def save_contact(self, owner, contact):
        response = self.client.post(
            "/contacts/add",
            headers=self.headers(owner),
            json={
                "user_id": owner["user_id"],
                "contact_user_id": contact["user_id"],
            },
        )
        self.assertEqual(response.status_code, 200, response.text)

    def send_text(self, sender, recipient, chat_id, content="hello"):
        response = self.client.post(
            "/messages/send",
            headers=self.headers(sender),
            json={
                "chat_id": chat_id,
                "sender_id": sender["user_id"],
                "recipient_id": recipient["user_id"],
                "message_text": content,
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["message_id"]

    def chats_for(self, account):
        response = self.client.get("/chats", headers=self.headers(account))
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["chats"]

    @staticmethod
    def successful_analysis(**kwargs):
        return {
            "llm_analysis": {
                "analysis_status": "complete",
                "threat_category": "No Threat Detected",
                "risk_level": "Low",
                "confidence": 0.99,
                "explanation": "Isolated test analysis.",
                "evidence": [],
            },
            "evidence": {"message_text": kwargs.get("message_text", "")},
        }

    def test_legacy_undetermined_snapshot_exposes_model_category_as_provisional(self):
        saved_result = {
            "analysis_status": "partial",
            "threat_assessment": {
                "outcome": "Unable to Determine",
                "risk_level": "Undetermined",
                "recommended_action": "Cannot Determine Safely",
            },
            "report_metadata": {"threat_category": "No Threat Detected", "risk_level": "Low"},
            "llm_analysis": {
                "threat_category": "No Threat Detected",
                "risk_level": "Low",
                "recommended_action": "May Open",
            },
        }

        normalized = main._normalize_saved_analysis_for_response(saved_result)

        self.assertEqual(normalized["llm_analysis"]["threat_category"], "Unknown")
        self.assertEqual(normalized["llm_analysis"]["model_threat_category"], "No Threat Detected")
        self.assertEqual(normalized["llm_analysis"]["risk_level"], "Undetermined")
        self.assertEqual(normalized["llm_analysis"]["model_risk_level"], "Low")
        self.assertEqual(
            normalized["llm_analysis"]["recommended_action"],
            "Cannot Determine Safely",
        )
        self.assertEqual(normalized["report_metadata"]["threat_category"], "Unknown")
        self.assertEqual(normalized["report_metadata"]["model_threat_category"], "No Threat Detected")

    def test_persisted_analysis_job_tracks_receiver_and_is_private(self):
        sender = self.account("Progress sender", "progress-sender")
        recipient = self.account("Progress recipient", "progress-recipient")
        outsider = self.account("Progress outsider", "progress-outsider")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id, "inspect this link")
        connection = database.get_connection(self.database_path)
        try:
            job_id = connection.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
                (message_id, recipient["user_id"]),
            ).fetchone()["job_id"]
        finally:
            connection.close()

        def complete_with_stage_events(**kwargs):
            callback = kwargs["progress_callback"]
            for stage in main.analysis_stage_definitions(kwargs.get("file_path", "")):
                callback(stage["id"], stage["label"], "running")
                callback(stage["id"], stage["label"], "completed")
            return self.successful_analysis(**kwargs)

        with patch.object(main, "run_security_analysis", side_effect=complete_with_stage_events):
            main._execute_persistent_analysis_job(job_id)

        progress = self.client.get(f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient))
        self.assertEqual(progress.status_code, 200, progress.text)
        snapshot = progress.json()
        self.assertEqual(snapshot["chat_id"], chat_id)
        self.assertEqual(snapshot["status"], "completed")
        self.assertEqual(len(snapshot["jobs"]), 1)
        job = snapshot["jobs"][0]
        self.assertEqual(job["message_id"], message_id)
        self.assertEqual(job["message_number"], 1)
        self.assertEqual(job["job_id"], job_id)
        self.assertEqual(job["status"], "completed")
        self.assertEqual(job["total_stages"], 7)
        self.assertEqual(job["completed_stages"], 6)
        self.assertEqual(job["progress_percent"], 100)
        self.assertEqual(
            [stage["id"] for stage in job["stages"]],
            [
                "url_detection",
                "file_inspection",
                "evidence_extraction",
                "cross_verification",
                "local_llm_analysis",
                "consistency_validation",
                "report_persistence",
            ],
        )
        self.assertEqual(job["stages"][1]["status"], "skipped")
        self.assertTrue(all(
            stage["status"] == "completed"
            for stage in job["stages"]
            if stage["id"] != "file_inspection"
        ))
        self.assertEqual(
            job["stages"][4]["label"],
            f"Running local AI analysis ({main.MODEL_NAME})",
        )

        # A delayed update from this job cannot move a terminal stage or job backwards.
        main._update_persistent_analysis_job(
            job_id,
            stage_id=job["stages"][0]["id"],
            stage_status="running",
            status="running",
        )
        after_stale_update = self.client.get(
            f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)
        ).json()["jobs"][0]
        self.assertEqual(after_stale_update["status"], "completed")
        self.assertEqual(after_stale_update["progress_percent"], 100)
        self.assertEqual(after_stale_update["stages"][1]["status"], "skipped")

        # Sender and outsiders cannot read receiver-side message analysis.
        sender_view = self.client.get(f"/messages/{chat_id}", headers=self.headers(sender))
        self.assertEqual(sender_view.status_code, 200, sender_view.text)
        self.assertIsNone(sender_view.json()["messages"][0]["ai_analysis"])
        self.assertEqual(
            self.client.get(f"/chats/{chat_id}/analysis-jobs", headers=self.headers(sender)).json()["jobs"],
            [],
        )
        self.assertEqual(
            self.client.get(f"/chats/{chat_id}/analysis-jobs", headers=self.headers(outsider)).status_code,
            403,
        )

    def test_analysis_jobs_api_derives_progress_from_stage_data_not_cached_percent(self):
        sender = self.account("Progress metric sender", "progress-metric-sender")
        recipient = self.account("Progress metric recipient", "progress-metric-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id, "progress metric fixture")

        connection = database.get_connection(self.database_path)
        try:
            row = connection.execute(
                "SELECT job_id, progress_json FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
                (message_id, recipient["user_id"]),
            ).fetchone()
            stages = json.loads(row["progress_json"])
            statuses = [
                "completed", "skipped", "completed", "warning", "failed", "pending", "pending",
            ]
            self.assertEqual(len(stages), len(statuses))
            for stage, status in zip(stages, statuses):
                stage["status"] = status
            connection.execute(
                "UPDATE analysis_jobs SET status = 'running', progress_json = ?, progress_percent = 99, started_at = ? WHERE job_id = ?",
                (json.dumps(stages), database.get_ist_time(), row["job_id"]),
            )
            connection.commit()
        finally:
            connection.close()

        response = self.client.get(
            f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)
        )
        self.assertEqual(response.status_code, 200, response.text)
        job = response.json()["jobs"][0]
        self.assertEqual(job["completed_stages"], 2)
        self.assertEqual(job["total_stages"], 7)
        self.assertEqual(job["progress_percent"], 29)
        self.assertIsInstance(job["elapsed_seconds"], int)
        self.assertGreaterEqual(job["elapsed_seconds"], 0)

    def test_model_capacity_wait_keeps_stage_name_and_reports_live_wait_detail(self):
        sender = self.account("Capacity sender", "capacity-sender")
        recipient = self.account("Capacity recipient", "capacity-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id, "capacity check")
        connection = database.get_connection(self.database_path)
        try:
            job_id = connection.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
                (message_id, recipient["user_id"]),
            ).fetchone()["job_id"]
        finally:
            connection.close()

        main._update_persistent_analysis_job(
            job_id,
            status="running",
            stage_id="local_llm_analysis",
            stage_label=f"Running local AI analysis ({main.MODEL_NAME})",
            stage_status="running",
        )
        main._update_persistent_analysis_job(
            job_id,
            stage_id="local_llm_analysis",
            stage_label=f"Waiting for local model capacity ({main.MODEL_NAME})",
            stage_status="waiting",
        )

        job = self.client.get(
            f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)
        ).json()["jobs"][0]
        llm_stage = next(
            stage for stage in job["stages"] if stage["id"] == "local_llm_analysis"
        )
        self.assertEqual(job["status"], "running")
        self.assertEqual(job["current_stage"], f"Waiting for local model capacity ({main.MODEL_NAME})")
        self.assertEqual(llm_stage["label"], f"Running local AI analysis ({main.MODEL_NAME})")
        self.assertEqual(llm_stage["status"], "waiting")
        self.assertEqual(job["stages"][1]["status"], "skipped")
        self.assertEqual(job["progress_percent"], 0)

    def test_message_snapshot_does_not_start_unknown_sender_analysis(self):
        sender = self.account("Snapshot sender", "snapshot-sender")
        recipient = self.account("Snapshot recipient", "snapshot-recipient")
        chat_id = self.create_chat(sender, recipient)
        first_message_id = self.send_text(sender, recipient, chat_id, "first")
        second_message_id = self.send_text(sender, recipient, chat_id, "second")
        connection = database.get_connection(self.database_path)
        try:
            jobs_before = connection.execute(
                "SELECT COUNT(*) FROM analysis_jobs WHERE recipient_id = ?",
                (recipient["user_id"],),
            ).fetchone()[0]
        finally:
            connection.close()

        with patch.object(main, "run_security_analysis") as run_analysis:
            response = self.client.get(f"/messages/{chat_id}", headers=self.headers(recipient))
            repeated = self.client.get(f"/messages/{chat_id}", headers=self.headers(recipient))

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(repeated.status_code, 200, repeated.text)
        messages = response.json()["messages"]
        self.assertEqual(
            [message["message_id"] for message in messages],
            [first_message_id, second_message_id],
        )
        self.assertTrue(all(message["sender_status"] == "unknown_sender" for message in messages))
        self.assertTrue(all(message["ai_analysis"] is None for message in messages))
        run_analysis.assert_not_called()
        connection = database.get_connection(self.database_path)
        try:
            jobs_after = connection.execute(
                "SELECT COUNT(*) FROM analysis_jobs WHERE recipient_id = ?",
                (recipient["user_id"],),
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(jobs_after, jobs_before)
        jobs_snapshot = self.client.get(
            f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)
        ).json()
        self.assertEqual(len(jobs_snapshot["jobs"]), 2)
        self.assertTrue(all(job["status"] == "queued" for job in jobs_snapshot["jobs"]))

    def test_backend_restart_requeues_running_job_and_restores_same_identity(self):
        sender = self.account("Restart sender", "restart-sender")
        recipient = self.account("Restart recipient", "restart-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id, "recover interrupted analysis")
        db = database.get_connection(self.database_path)
        job_id = db.execute(
            "SELECT job_id FROM analysis_jobs WHERE message_id = ?",
            (message_id,),
        ).fetchone()["job_id"]
        db.close()

        main._update_persistent_analysis_job(
            job_id,
            status="running",
            stage_id="url_detection",
            stage_label="Checking message URLs",
            stage_status="running",
            worker_token="stale-worker-token",
        )
        analysis_started = Event()
        finish_analysis = Event()

        def blocked_analysis(**kwargs):
            analysis_started.set()
            if not finish_analysis.wait(timeout=8):
                raise TimeoutError("test analysis release timed out")
            return self.successful_analysis(**kwargs)

        try:
            with patch.object(main, "run_security_analysis", side_effect=blocked_analysis):
                main._recover_and_schedule_analysis_jobs()
                self.assertTrue(analysis_started.wait(timeout=5))
                with main._analysis_job_futures_lock:
                    analysis_future = main._analysis_job_futures.get(job_id)
                self.assertIsNotNone(analysis_future)
                progress = self.client.get(
                    f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)
                ).json()
                self.assertEqual([job["job_id"] for job in progress["jobs"]], [job_id])
                self.assertEqual(progress["jobs"][0]["status"], "running")
                finish_analysis.set()

                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    db = database.get_connection(self.database_path)
                    status = db.execute(
                        "SELECT status FROM analysis_jobs WHERE job_id = ?", (job_id,)
                    ).fetchone()["status"]
                    db.close()
                    if status == "completed":
                        break
                    time.sleep(0.02)
                self.assertEqual(status, "completed")
                analysis_future.result(timeout=5)
        finally:
            finish_analysis.set()

    def test_message_display_numbers_restart_for_clearing_user_only_and_clear_stale_progress(self):
        sender = self.account("Number sender", "number-sender")
        recipient = self.account("Number recipient", "number-recipient")
        third = self.account("Number third", "number-third")
        chat_id = self.create_chat(sender, recipient)
        first_id = self.send_text(sender, recipient, chat_id, "first")
        second_id = self.send_text(sender, recipient, chat_id, "second")

        recipient_messages = self.client.get(
            f"/messages/{chat_id}?analyze=false", headers=self.headers(recipient)
        ).json()["messages"]
        self.assertEqual(
            [message["message_number"] for message in recipient_messages],
            [1, 2],
        )

        request_id = str(uuid.uuid4())
        main._new_analysis_progress_session(request_id, recipient["user_id"], chat_id)
        progress_job = main._create_analysis_progress_job(
            request_id, first_id, "", message_number=1
        )
        self.assertEqual(progress_job["message_number"], 1)
        cleared = self.client.delete(
            f"/chats/{chat_id}/messages", headers=self.headers(recipient)
        )
        self.assertEqual(cleared.status_code, 200, cleared.text)
        cancelled_progress = self.client.get(
            f"/analysis-progress/{request_id}", headers=self.headers(recipient)
        )
        self.assertEqual(cancelled_progress.status_code, 200, cancelled_progress.text)
        self.assertEqual(cancelled_progress.json()["status"], "cancelled")
        self.assertEqual(cancelled_progress.json()["jobs"][0]["status"], "cancelled")
        main._update_analysis_progress(request_id, status="completed", phase="completed")
        self.assertEqual(
            self.client.get(
                f"/analysis-progress/{request_id}", headers=self.headers(recipient)
            ).json()["status"],
            "cancelled",
        )
        connection = database.get_connection(self.database_path)
        try:
            hidden_job_states = [
                row["status"]
                for row in connection.execute(
                    "SELECT status FROM analysis_jobs WHERE recipient_id = ? AND message_id IN (?, ?) ORDER BY message_id",
                    (recipient["user_id"], first_id, second_id),
                ).fetchall()
            ]
        finally:
            connection.close()
        self.assertEqual(hidden_job_states, ["deleted", "deleted"])

        third_id = self.send_text(sender, recipient, chat_id, "after clear")
        recipient_messages = self.client.get(
            f"/messages/{chat_id}?analyze=false", headers=self.headers(recipient)
        ).json()["messages"]
        self.assertEqual([message["message_id"] for message in recipient_messages], [third_id])
        self.assertEqual([message["message_number"] for message in recipient_messages], [1])

        sender_messages = self.client.get(
            f"/messages/{chat_id}?analyze=false", headers=self.headers(sender)
        ).json()["messages"]
        self.assertEqual(
            [message["message_id"] for message in sender_messages],
            [first_id, second_id, third_id],
        )
        self.assertEqual(
            [message["message_number"] for message in sender_messages],
            [1, 2, 3],
        )

        hidden = self.client.delete(
            f"/chats/{chat_id}", headers=self.headers(recipient)
        )
        self.assertEqual(hidden.status_code, 200, hidden.text)
        new_chat_id = self.create_chat(recipient, third)
        new_message_id = self.send_text(recipient, third, new_chat_id, "new conversation")
        new_chat_messages = self.client.get(
            f"/messages/{new_chat_id}?analyze=false", headers=self.headers(recipient)
        ).json()["messages"]
        self.assertEqual(new_chat_messages[0]["message_id"], new_message_id)
        self.assertEqual(new_chat_messages[0]["message_number"], 1)

        connection = database.get_connection(self.database_path)
        try:
            self.assertIsNotNone(
                connection.execute("SELECT 1 FROM messages WHERE message_id = ?", (first_id,)).fetchone()
            )
            self.assertGreater(new_message_id, third_id)
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
        finally:
            connection.close()

    def test_clear_during_analysis_hides_progress_and_discards_stale_result(self):
        sender = self.account("Cancelling sender", "cancelling-sender")
        recipient = self.account("Cancelling recipient", "cancelling-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id, "inspect then clear")
        db = database.get_connection(self.database_path)
        try:
            job_id = db.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id = ?",
                (message_id,),
            ).fetchone()["job_id"]
        finally:
            db.close()
        analysis_started = Event()
        finish_analysis = Event()

        def blocked_analysis(**kwargs):
            kwargs["progress_callback"]("static_checks", "Static checks", "running")
            analysis_started.set()
            if not finish_analysis.wait(timeout=8):
                raise TimeoutError("test analysis release timed out")
            return self.successful_analysis(**kwargs)

        try:
            with patch.object(main, "run_security_analysis", side_effect=blocked_analysis):
                with ThreadPoolExecutor(max_workers=1) as executor:
                    request = executor.submit(main._execute_persistent_analysis_job, job_id)
                    self.assertTrue(analysis_started.wait(timeout=5))
                    clear = self.client.delete(
                        f"/chats/{chat_id}/messages", headers=self.headers(recipient)
                    )
                    self.assertEqual(clear.status_code, 200, clear.text)
                    progress = self.client.get(
                        f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)
                    )
                    self.assertEqual(progress.status_code, 200, progress.text)
                    self.assertEqual(progress.json()["jobs"], [])
                    visible = self.client.get(
                        f"/messages/{chat_id}", headers=self.headers(recipient)
                    )
                    self.assertEqual(visible.json()["messages"], [])
                    finish_analysis.set()
                    request.result(timeout=10)

            connection = database.get_connection(self.database_path)
            try:
                self.assertEqual(
                    connection.execute(
                        "SELECT status FROM analysis_jobs WHERE job_id = ?",
                        (job_id,),
                    ).fetchone()["status"],
                    "deleted",
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM ai_analysis WHERE message_id = ?",
                        (message_id,),
                    ).fetchone()[0],
                    0,
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM reports WHERE recipient_id = ?",
                        (recipient["user_id"],),
                    ).fetchone()[0],
                    0,
                )
            finally:
                connection.close()
        finally:
            finish_analysis.set()

    def test_analysis_job_state_stays_with_its_receiver_and_chat(self):
        pairs = []
        for suffix in ("first", "second"):
            sender = self.account(f"Sender {suffix}", f"parallel-sender-{suffix}")
            receiver = self.account(f"Receiver {suffix}", f"parallel-receiver-{suffix}")
            chat_id = self.create_chat(sender, receiver)
            message_id = self.send_text(sender, receiver, chat_id, f"{suffix} message")
            pairs.append((sender, receiver, chat_id, message_id))

        for sender, receiver, chat_id, message_id in pairs:
            with patch.object(main, "run_security_analysis") as analysis:
                response = self.client.get(
                    f"/messages/{chat_id}", headers=self.headers(receiver)
                )
                snapshot_response = self.client.get(
                    f"/chats/{chat_id}/analysis-jobs", headers=self.headers(receiver)
                )
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["messages"][0]["message_id"], message_id)
            self.assertEqual(snapshot_response.status_code, 200)
            snapshot = snapshot_response.json()
            self.assertEqual(snapshot["chat_id"], chat_id)
            self.assertEqual([job["message_id"] for job in snapshot["jobs"]], [message_id])
            self.assertEqual(analysis.call_count, 0)

        first_chat_id = pairs[0][2]
        self.assertEqual(
            self.client.get(
                f"/chats/{first_chat_id}/analysis-jobs",
                headers=self.headers(pairs[1][1]),
            ).status_code,
            403,
        )

    def test_persisted_jobs_report_contact_timeout_unsupported_and_failure_states(self):
        sender = self.account("Progress contact", "progress-contact")
        recipient = self.account("Progress receiver", "progress-receiver")
        chat_id = self.create_chat(sender, recipient)
        self.save_contact(recipient, sender)
        self.send_text(sender, recipient, chat_id, "saved contact message")
        with patch.object(main, "run_security_analysis", side_effect=self.successful_analysis) as analysis:
            saved_response = self.client.get(f"/messages/{chat_id}", headers=self.headers(recipient))
        self.assertEqual(saved_response.status_code, 200, saved_response.text)
        self.assertEqual(analysis.call_count, 0)
        self.assertEqual(
            self.client.get(f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)).json()["jobs"],
            [],
        )

        unknown_sender = self.account("Unknown timeout sender", "timeout-sender")
        timeout_receiver = self.account("Timeout receiver", "timeout-receiver")
        timeout_chat = self.create_chat(unknown_sender, timeout_receiver)
        timeout_message_id = self.send_text(unknown_sender, timeout_receiver, timeout_chat, "timeout check")
        db = database.get_connection(self.database_path)
        timeout_job_id = db.execute(
            "SELECT job_id FROM analysis_jobs WHERE message_id = ?", (timeout_message_id,)
        ).fetchone()["job_id"]
        db.close()
        incomplete_result = self.successful_analysis()
        incomplete_result["llm_analysis"] = {
            "analysis_status": "incomplete",
            "explanation": "Local LLM analysis failed: timed out",
        }

        with patch.object(main, "run_security_analysis", return_value=incomplete_result):
            main._execute_persistent_analysis_job(timeout_job_id)
        timeout_progress = self.client.get(
            f"/chats/{timeout_chat}/analysis-jobs", headers=self.headers(timeout_receiver)
        ).json()
        self.assertEqual(timeout_progress["status"], "failed")
        self.assertEqual(timeout_progress["phase"], "failed")
        self.assertIn("failed or timed out", timeout_progress["message"])
        timeout_job = timeout_progress["jobs"][0]
        self.assertEqual(timeout_job["status"], "timeout")
        self.assertIn("timed out", timeout_job["error"])
        self.assertLess(timeout_job["progress_percent"], 100)
        timeout_llm_stage = next(
            stage for stage in timeout_job["stages"] if stage["id"] == "local_llm_analysis"
        )
        self.assertEqual(timeout_llm_stage["status"], "failed")

        unsupported_sender = self.account("Unsupported sender", "unsupported-sender")
        unsupported_receiver = self.account("Unsupported receiver", "unsupported-receiver")
        unsupported_chat = self.create_chat(unsupported_sender, unsupported_receiver)
        upload = self.client.post(
            "/messages/send-attachment",
            headers=self.headers(unsupported_sender),
            data={
                "chat_id": unsupported_chat,
                "sender_id": unsupported_sender["user_id"],
                "recipient_id": unsupported_receiver["user_id"],
            },
            files={"file": ("unknown-format.binx", b"opaque fixture", "application/octet-stream")},
        )
        self.assertEqual(upload.status_code, 200, upload.text)
        db = database.get_connection(self.database_path)
        unsupported_job_id = db.execute(
            "SELECT job_id FROM analysis_jobs WHERE message_id = ?",
            (upload.json()["message_id"],),
        ).fetchone()["job_id"]
        db.close()
        unsupported_result = self.successful_analysis()
        unsupported_result["file_analysis"] = {"analysis_status": "unsupported"}
        with patch.object(main, "run_security_analysis", return_value=unsupported_result):
            main._execute_persistent_analysis_job(unsupported_job_id)
        unsupported_progress = self.client.get(
            f"/chats/{unsupported_chat}/analysis-jobs", headers=self.headers(unsupported_receiver)
        ).json()
        self.assertEqual(unsupported_progress["status"], "completed_with_warnings")
        self.assertIn("limitations", unsupported_progress["message"].lower())
        self.assertEqual(unsupported_progress["jobs"][0]["status"], "unsupported")
        self.assertLess(unsupported_progress["jobs"][0]["progress_percent"], 100)
        unsupported_file_stage = next(
            stage
            for stage in unsupported_progress["jobs"][0]["stages"]
            if stage["id"] == "file_inspection"
        )
        self.assertEqual(unsupported_file_stage["status"], "failed")

        failed_sender = self.account("Failed sender", "failed-sender")
        failed_receiver = self.account("Failed receiver", "failed-receiver")
        failed_chat = self.create_chat(failed_sender, failed_receiver)
        failed_message_id = self.send_text(failed_sender, failed_receiver, failed_chat, "analysis exception")
        db = database.get_connection(self.database_path)
        failed_job_id = db.execute(
            "SELECT job_id FROM analysis_jobs WHERE message_id = ?", (failed_message_id,)
        ).fetchone()["job_id"]
        db.close()

        def fail_at_local_analysis(**kwargs):
            kwargs["progress_callback"]("local_llm_analysis", "Running local AI analysis", "running")
            raise RuntimeError("synthetic local failure")

        with patch.object(main, "run_security_analysis", side_effect=fail_at_local_analysis):
            main._execute_persistent_analysis_job(failed_job_id)
        failed_progress = self.client.get(
            f"/chats/{failed_chat}/analysis-jobs", headers=self.headers(failed_receiver)
        ).json()
        self.assertEqual(failed_progress["status"], "failed")
        self.assertIn("failed or timed out", failed_progress["message"])
        self.assertEqual(failed_progress["jobs"][0]["status"], "failed")
        self.assertLess(failed_progress["jobs"][0]["progress_percent"], 100)
        failed_stage = next(
            stage
            for stage in failed_progress["jobs"][0]["stages"]
            if stage["id"] == "local_llm_analysis"
        )
        self.assertEqual(failed_stage["status"], "failed")

    def test_queued_job_summary_does_not_claim_local_model_capacity(self):
        sender = self.account("Queued sender", "queued-status-sender")
        recipient = self.account("Queued recipient", "queued-status-recipient")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id, "queued analysis")

        progress = self.client.get(
            f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)
        ).json()

        self.assertEqual(progress["jobs"][0]["message_id"], message_id)
        self.assertEqual(progress["jobs"][0]["status"], "queued")
        self.assertIn("queued", progress["message"].lower())
        self.assertNotIn("local model capacity", progress["message"].lower())

    def test_report_save_failure_remains_visible_as_a_failed_job_without_a_result(self):
        sender = self.account("Report failure sender", "report-failure-sender")
        recipient = self.account("Report failure receiver", "report-failure-receiver")
        chat_id = self.create_chat(sender, recipient)
        message_id = self.send_text(sender, recipient, chat_id, "save failure")
        connection = database.get_connection(self.database_path)
        try:
            job_id = connection.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
                (message_id, recipient["user_id"]),
            ).fetchone()["job_id"]
        finally:
            connection.close()

        def fail_during_extraction(**kwargs):
            kwargs["progress_callback"](
                "evidence_extraction", "Extracting security evidence", "running"
            )
            raise RuntimeError("synthetic extraction failure")

        with (
            patch.object(main, "run_security_analysis", side_effect=fail_during_extraction),
            patch.object(
                main,
                "save_ai_analysis",
                side_effect=sqlite3.OperationalError("synthetic report write failure"),
            ),
        ):
            main._execute_persistent_analysis_job(job_id)

        progress = self.client.get(
            f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)
        ).json()
        messages = self.client.get(
            f"/messages/{chat_id}", headers=self.headers(recipient)
        ).json()["messages"]
        job = progress["jobs"][0]
        message = next(item for item in messages if item["message_id"] == message_id)

        self.assertEqual(job["status"], "failed")
        self.assertEqual(progress["status"], "failed")
        self.assertIsNotNone(job["error"])
        self.assertIsNone(message["ai_analysis"])

    def test_partial_file_analysis_does_not_mark_job_successful(self):
        sender = self.account("Partial file sender", "partial-file-sender")
        recipient = self.account("Partial file recipient", "partial-file-recipient")
        chat_id = self.create_chat(sender, recipient)
        upload = self.client.post(
            "/messages/send-attachment",
            headers=self.headers(sender),
            data={
                "chat_id": chat_id,
                "sender_id": sender["user_id"],
                "recipient_id": recipient["user_id"],
            },
            files={"file": ("large.txt", b"partial fixture", "text/plain")},
        )
        self.assertEqual(upload.status_code, 200, upload.text)
        result = self.successful_analysis()
        result["file_analysis"] = {
            "analysis_status": "partial",
            "error": "The safe deep-analysis size limit was reached.",
        }
        db = database.get_connection(self.database_path)
        job_id = db.execute(
            "SELECT job_id FROM analysis_jobs WHERE message_id = ?",
            (upload.json()["message_id"],),
        ).fetchone()["job_id"]
        db.close()

        with patch.object(main, "run_security_analysis", return_value=result):
            main._execute_persistent_analysis_job(job_id)

        response = self.client.get(f"/messages/{chat_id}", headers=self.headers(recipient))

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            response.json()["messages"][0]["ai_analysis"]["llm_analysis"]["analysis_status"],
            "complete",
        )
        self.assertEqual(
            response.json()["messages"][0]["ai_analysis"]["model_verification_status"],
            "verified",
        )
        progress = self.client.get(
            f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)
        ).json()
        self.assertEqual(progress["status"], "completed_with_warnings")
        self.assertIn("limitations", progress["message"].lower())
        job = progress["jobs"][0]
        self.assertEqual(job["status"], "partial")
        self.assertLess(job["progress_percent"], 100)
        file_stage = next(stage for stage in job["stages"] if stage["id"] == "file_inspection")
        llm_stage = next(stage for stage in job["stages"] if stage["id"] == "local_llm_analysis")
        self.assertEqual(file_stage["status"], "warning")
        self.assertEqual(llm_stage["status"], "completed")

    def test_partially_inspected_archive_stays_undetermined_in_chat_and_report(self):
        sender = self.account("Archive sender", "archive-sender")
        recipient = self.account("Archive recipient", "archive-recipient")
        chat_id = self.create_chat(sender, recipient)
        archive_content = io.BytesIO()
        with zipfile.ZipFile(archive_content, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("opaque.bin", b"unsupported compression fixture")
            archive.writestr("notes.txt", "harmless fixture text")
        archive_bytes = bytearray(archive_content.getvalue())
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
            unsupported_member = archive.getinfo("opaque.bin")
            first_central_entry = archive.start_dir
        struct.pack_into("<H", archive_bytes, unsupported_member.header_offset + 8, 99)
        struct.pack_into("<H", archive_bytes, first_central_entry + 10, 99)
        archive_content = io.BytesIO(archive_bytes)

        upload = self.client.post(
            "/messages/send-attachment",
            headers=self.headers(sender),
            data={
                "chat_id": chat_id,
                "sender_id": sender["user_id"],
                "recipient_id": recipient["user_id"],
            },
            files={"file": ("limited.zip", archive_content.getvalue(), "application/zip")},
        )
        self.assertEqual(upload.status_code, 200, upload.text)
        message_id = upload.json()["message_id"]
        connection = database.get_connection(self.database_path)
        try:
            job_id = connection.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
                (message_id, recipient["user_id"]),
            ).fetchone()["job_id"]
        finally:
            connection.close()

        model_result = {
            "analysis_status": "complete",
            "threat_category": "No Threat Detected",
            "risk_level": "Low",
            "evidence": [],
            "explanation": "No static threat indicators were extracted.",
            "recommended_action": "May Open",
        }
        with (
            patch.object(ai_pipeline, "analyze_with_llm", return_value=model_result),
            patch.object(ai_pipeline, "validate_consistency", return_value={"is_consistent": True, "warnings": []}),
        ):
            main._execute_persistent_analysis_job(job_id)

        chat_response = self.client.get(
            f"/messages/{chat_id}", headers=self.headers(recipient)
        )
        self.assertEqual(chat_response.status_code, 200, chat_response.text)
        chat_analysis = chat_response.json()["messages"][0]["ai_analysis"]
        self.assertEqual(chat_analysis["analysis_status"], "partial")
        self.assertEqual(chat_analysis["llm_analysis"]["analysis_status"], "complete")
        self.assertEqual(chat_analysis["model_verification_status"], "verified")
        self.assertEqual(chat_analysis["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(chat_analysis["threat_assessment"]["risk_level"], "Undetermined")
        self.assertEqual(chat_analysis["llm_analysis"]["threat_category"], "Unknown")
        self.assertEqual(chat_analysis["llm_analysis"]["model_threat_category"], "No Threat Detected")
        self.assertEqual(chat_analysis["llm_analysis"]["risk_level"], "Undetermined")
        self.assertEqual(chat_analysis["llm_analysis"]["model_risk_level"], "Low")
        self.assertEqual(
            chat_analysis["llm_analysis"]["recommended_action"],
            "Cannot Determine Safely",
        )
        limitation = chat_analysis["file_analysis"]["security_analysis"]["message"]
        file_security = chat_analysis["file_analysis"]["security_analysis"]
        self.assertIn("Inspected 1 of 2", limitation)
        self.assertIn("0 encrypted", limitation)
        self.assertIn("1 unsupported", limitation)
        self.assertIn("0 skipped", limitation)
        self.assertIn("0 failed", limitation)
        self.assertIn("1 incomplete", limitation)
        self.assertEqual(file_security["members_inspected_count"], 1)
        self.assertEqual(file_security["members_encrypted_count"], 0)
        self.assertEqual(file_security["members_unsupported_count"], 1)
        self.assertEqual(file_security["members_skipped_count"], 0)
        self.assertEqual(file_security["members_failed_count"], 0)
        self.assertEqual(file_security["members_incomplete_count"], 1)
        self.assertNotIn("Inspected 0 of 1", chat_analysis["llm_analysis"]["explanation"])
        self.assertNotIn("not fully inspected", chat_analysis["llm_analysis"]["explanation"].lower())
        self.assertEqual(chat_analysis["processing_warnings"].count(limitation), 0)
        self.assertEqual(chat_analysis["analysis_limitations"].count(limitation), 0)

        file_stage = next(
            stage for stage in chat_analysis["processing_stages"]
            if stage["id"] == "file_inspection"
        )
        self.assertEqual(file_stage["status"], "warning")

        reports_response = self.client.get("/reports", headers=self.headers(recipient))
        self.assertEqual(reports_response.status_code, 200, reports_response.text)
        report = reports_response.json()["reports"][0]
        self.assertEqual(report["analysis_status"], "partial")
        self.assertEqual(report["threat_category"], "Unknown")
        self.assertEqual(report["report_metadata"]["model_threat_category"], "No Threat Detected")
        self.assertEqual(report["report_metadata"]["model_risk_level"], "Low")
        self.assertEqual(report["threat_assessment"], chat_analysis["threat_assessment"])
        self.assertEqual(report["confidence_assessment"], chat_analysis["confidence_assessment"])
        self.assertEqual(report["recommended_action"], chat_analysis["llm_analysis"]["recommended_action"])
        self.assertEqual(report["explanation"], chat_analysis["llm_analysis"]["explanation"])
        self.assertEqual(report["analysis_result"]["file_analysis"]["security_analysis"]["message"], limitation)
        persisted_security = report["analysis_result"]["file_analysis"]["security_analysis"]
        self.assertEqual(persisted_security["members_inspected_count"], 1)
        self.assertEqual(persisted_security["members_unsupported_count"], 1)
        self.assertEqual(persisted_security["members_skipped_count"], 0)
        self.assertEqual(persisted_security["members_failed_count"], 0)
        self.assertEqual(persisted_security["archive_accounting"]["unsupported"], 1)
        self.assertNotIn("file_analysis", report["evidence"])
        self.assertNotIn("file_analysis", report["analysis_result"]["evidence"])

        reopened = self.client.get(
            f"/messages/{chat_id}", headers=self.headers(recipient)
        ).json()["messages"][0]["ai_analysis"]
        reloaded_report = self.client.get(
            "/reports", headers=self.headers(recipient)
        ).json()["reports"][0]
        self.assertEqual(reopened["llm_analysis"]["explanation"], chat_analysis["llm_analysis"]["explanation"])
        self.assertEqual(reloaded_report["explanation"], report["explanation"])
        self.assertEqual(reloaded_report["analysis_result"]["file_analysis"]["security_analysis"]["message"], limitation)
        self.assertEqual(
            reloaded_report["analysis_result"]["file_analysis"]["security_analysis"]["members_unsupported_count"],
            1,
        )
        connection = database.get_connection(self.database_path)
        try:
            saved_report = connection.execute(
                "SELECT threat_category, risk_level, analysis_result FROM reports WHERE analysis_id = ?",
                (report["analysis_id"],),
            ).fetchone()
            self.assertIsNotNone(saved_report)
            self.assertEqual(saved_report["threat_category"], "Unknown")
            self.assertEqual(saved_report["risk_level"], "Undetermined")
            saved_report_result = json.loads(saved_report["analysis_result"])
            self.assertEqual(
                saved_report_result["llm_analysis"]["threat_category"],
                "Unknown",
            )
            self.assertEqual(
                saved_report_result["llm_analysis"]["model_threat_category"],
                "No Threat Detected",
            )
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM reports WHERE analysis_id = ?",
                (report["analysis_id"],),
            ).fetchone()[0], 1)
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
                (message_id, recipient["user_id"]),
            ).fetchone()[0], 1)
        finally:
            connection.close()

        progress = self.client.get(
            f"/chats/{chat_id}/analysis-jobs", headers=self.headers(recipient)
        ).json()["jobs"][0]
        self.assertEqual(progress["status"], "partial")
        self.assertEqual(progress["completed_stages"] + 1, progress["total_stages"])
        self.assertLess(progress["progress_percent"], 100)

    def test_asymmetric_contact_sections_and_directional_analysis(self):
        charan = self.account("Charan", "charan")
        narender = self.account("Narender", "narender")
        self.save_contact(narender, charan)
        chat_id = self.create_chat(narender, charan)

        with patch.object(main, "run_security_analysis", side_effect=self.successful_analysis) as analysis:
            message_id = self.send_text(narender, charan, chat_id, "unknown to Charan")
            self.assertEqual(analysis.call_count, 0)

            # Sending and the sender's own fetch must not run receiver analysis.
            sender_view = self.client.get(
                f"/messages/{chat_id}", headers=self.headers(narender)
            )
            self.assertEqual(sender_view.status_code, 200, sender_view.text)
            self.assertIsNone(sender_view.json()["messages"][0]["ai_analysis"])
            self.assertEqual(analysis.call_count, 0)

        narender_chat = self.chats_for(narender)[0]
        charan_chat = self.chats_for(charan)[0]
        self.assertEqual(narender_chat["classification"], "saved_contact")
        self.assertEqual(narender_chat["participant_name"], "Charan")
        self.assertEqual(narender_chat["unread_count"], 0)
        self.assertEqual(charan_chat["classification"], "unknown_sender")
        self.assertIsNone(charan_chat["participant_name"])
        self.assertIsNone(charan_chat["participant_username"])
        self.assertEqual(charan_chat["participant_id"], narender["user_id"])
        self.assertEqual(charan_chat["unread_count"], 1)

        with patch.object(
            main, "run_security_analysis", side_effect=self.successful_analysis
        ) as analysis:
            incoming = self.client.get(
                f"/messages/{chat_id}", headers=self.headers(charan)
            )
            self.assertEqual(incoming.status_code, 200, incoming.text)
            self.assertIsNone(incoming.json()["messages"][0]["sender_username"])
            self.assertEqual(analysis.call_count, 0)
            db = database.get_connection(self.database_path)
            job_id = db.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id = ?",
                (message_id,),
            ).fetchone()["job_id"]
            db.close()
            main._execute_persistent_analysis_job(job_id)
            incoming = self.client.get(
                f"/messages/{chat_id}", headers=self.headers(charan)
            )
            self.assertEqual(analysis.call_count, 1)

        recovered = self.client.get(
            f"/chats/{chat_id}?user_id={charan['user_id']}",
            headers=self.headers(charan),
        )
        self.assertEqual(recovered.status_code, 200, recovered.text)
        self.assertEqual(recovered.json()["classification"], "unknown_sender")
        self.assertIsNone(recovered.json()["participant_username"])

        report_response = self.client.get("/reports", headers=self.headers(charan))
        self.assertEqual(report_response.status_code, 200, report_response.text)
        self.assertEqual(report_response.json()["count"], 1)
        db = database.get_connection(self.database_path)
        report_owner = db.execute(
            "SELECT recipient_id FROM ai_analysis WHERE message_id = ?",
            (message_id,),
        ).fetchone()["recipient_id"]
        db.close()
        self.assertEqual(report_owner, charan["user_id"])

    def test_saved_receiver_skips_analysis_and_attachment_unknown_is_persisted_first(self):
        charan = self.account("Charan", "charan")
        narender = self.account("Narender", "narender")
        outsider = self.account("Outside", "outside")
        self.save_contact(narender, charan)
        chat_id = self.create_chat(charan, narender)

        with patch.object(main, "run_security_analysis", side_effect=self.successful_analysis) as analysis:
            self.send_text(charan, narender, chat_id, "saved sender")
            self.assertEqual(analysis.call_count, 0)
            self.client.get(
                f"/messages/{chat_id}",
                headers=self.headers(narender),
            )
            self.assertEqual(analysis.call_count, 0)

            saved_upload = self.client.post(
                "/messages/send-attachment",
                headers=self.headers(charan),
                data={
                    "chat_id": chat_id,
                    "sender_id": charan["user_id"],
                    "recipient_id": narender["user_id"],
                    "message_text": "saved attachment",
                },
                files={"file": ("saved.txt", b"contact attachment", "text/plain")},
            )
            self.assertEqual(saved_upload.status_code, 200, saved_upload.text)
            self.assertEqual(analysis.call_count, 0)
            db = database.get_connection(self.database_path)
            saved_jobs = db.execute(
                "SELECT COUNT(*) FROM analysis_jobs WHERE recipient_id = ?",
                (narender["user_id"],),
            ).fetchone()[0]
            db.close()
            self.assertEqual(saved_jobs, 0)

            def verify_persisted_before_analysis(**kwargs):
                db = database.get_connection(self.database_path)
                try:
                    persisted = db.execute(
                        "SELECT message_id FROM messages WHERE attachment_path = ?",
                        (kwargs["file_path"],),
                    ).fetchone()
                finally:
                    db.close()
                self.assertIsNotNone(persisted)
                return self.successful_analysis(**kwargs)

            analysis.side_effect = verify_persisted_before_analysis
            upload = self.client.post(
                "/messages/send-attachment",
                headers=self.headers(narender),
                data={
                    "chat_id": chat_id,
                    "sender_id": narender["user_id"],
                    "recipient_id": charan["user_id"],
                    "message_text": "unknown attachment",
                },
                files={"file": ("evidence.txt", b"static test content", "text/plain")},
            )
            self.assertEqual(upload.status_code, 200, upload.text)
            self.assertEqual(analysis.call_count, 0)
            db = database.get_connection(self.database_path)
            job_id = db.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
                (upload.json()["message_id"], charan["user_id"]),
            ).fetchone()["job_id"]
            db.close()
            main._execute_persistent_analysis_job(job_id)

            incoming = self.client.get(
                f"/messages/{chat_id}",
                headers=self.headers(charan),
            )
            self.assertEqual(incoming.status_code, 200, incoming.text)
            self.assertEqual(analysis.call_count, 1)

        unknown_attachment = self.chats_for(charan)[0]
        self.assertEqual(unknown_attachment["classification"], "unknown_sender")
        self.assertEqual(unknown_attachment["unread_count"], 1)
        stored_filename = upload.json()["stored_filename"]
        forbidden_attachment = self.client.get(
            f"/attachments/{stored_filename}",
            headers=self.headers(outsider),
        )
        self.assertIn(forbidden_attachment.status_code, (403, 404))

        receiver_download = self.client.get(
            f"/attachments/{stored_filename}",
            headers=self.headers(charan),
        )
        self.assertEqual(receiver_download.status_code, 200)
        self.assertEqual(receiver_download.content, b"static test content")
        incoming_attachment = next(
            message
            for message in incoming.json()["messages"]
            if message["message_id"] == upload.json()["message_id"]
        )
        self.assertEqual(incoming_attachment["attachment_path"], stored_filename)
        self.assertNotIn(main.FILES_DIR, incoming_attachment["attachment_path"])

        forbidden_chat = self.client.get(
            f"/messages/{chat_id}",
            headers=self.headers(outsider),
        )
        self.assertEqual(forbidden_chat.status_code, 403)
        self.assertEqual(
            self.client.get("/reports", headers=self.headers(outsider)).json()["count"],
            0,
        )

    def test_replayed_text_and_attachment_sends_reuse_one_message_and_report(self):
        sender = self.account("Retry sender", "send-retry-sender")
        receiver = self.account("Retry receiver", "send-retry-receiver")
        chat_id = self.create_chat(sender, receiver)
        text_request_id = str(uuid.uuid4())
        text_payload = {
            "chat_id": chat_id,
            "sender_id": sender["user_id"],
            "recipient_id": receiver["user_id"],
            "message_text": "Synthetic retry-safe message.",
            "client_message_id": text_request_id,
        }
        text_attempts = [
            self.client.post(
                "/messages/send",
                headers=self.headers(sender),
                json=text_payload,
            )
            for _ in range(2)
        ]
        self.assertTrue(all(response.status_code == 200 for response in text_attempts))
        self.assertEqual(
            text_attempts[0].json()["message_id"],
            text_attempts[1].json()["message_id"],
        )

        attachment_request_id = str(uuid.uuid4())
        attachment_payload = {
            "chat_id": chat_id,
            "sender_id": sender["user_id"],
            "recipient_id": receiver["user_id"],
            "client_message_id": attachment_request_id,
        }
        attachment_attempts = [
            self.client.post(
                "/messages/send-attachment",
                headers=self.headers(sender),
                data=attachment_payload,
                files={"file": ("retry-safe.txt", b"static attachment fixture", "text/plain")},
            )
            for _ in range(2)
        ]
        self.assertTrue(all(response.status_code == 200 for response in attachment_attempts))
        self.assertEqual(
            attachment_attempts[0].json()["message_id"],
            attachment_attempts[1].json()["message_id"],
        )

        db = database.get_connection(self.database_path)
        job_ids = [
            row["job_id"]
            for row in db.execute(
                "SELECT job_id FROM analysis_jobs WHERE recipient_id = ? ORDER BY message_id",
                (receiver["user_id"],),
            ).fetchall()
        ]
        self.assertEqual(len(job_ids), 2)
        db.close()

        with patch.object(main, "run_security_analysis", side_effect=self.successful_analysis) as run_analysis:
            for job_id in job_ids:
                main._execute_persistent_analysis_job(job_id)
            received = self.client.get(f"/messages/{chat_id}", headers=self.headers(receiver))

        self.assertEqual(received.status_code, 200, received.text)
        self.assertEqual(run_analysis.call_count, 2)
        db = database.get_connection(self.database_path)
        try:
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM messages WHERE chat_id = ?",
                    (chat_id,),
                ).fetchone()[0],
                2,
            )
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM ai_analysis WHERE recipient_id = ?",
                    (receiver["user_id"],),
                ).fetchone()[0],
                2,
            )
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM reports WHERE recipient_id = ?",
                    (receiver["user_id"],),
                ).fetchone()[0],
                2,
            )
        finally:
            db.close()

    def test_upload_routes_reject_oversized_files_without_persisting_them(self):
        sender = self.account("Upload sender", "upload-sender")
        receiver = self.account("Upload receiver", "upload-receiver")
        chat_id = self.create_chat(sender, receiver)
        original_limit = main.MAX_PRIMARY_FILE_BYTES
        main.MAX_PRIMARY_FILE_BYTES = 8

        try:
            upload_response = self.client.post(
                "/upload",
                headers=self.headers(sender),
                files={"file": ("oversized.txt", b"123456789", "text/plain")},
            )
            self.assertEqual(upload_response.status_code, 413, upload_response.text)

            message_response = self.client.post(
                "/messages/send-attachment",
                headers=self.headers(sender),
                data={
                    "chat_id": chat_id,
                    "sender_id": sender["user_id"],
                    "recipient_id": receiver["user_id"],
                },
                files={"file": ("oversized.txt", b"123456789", "text/plain")},
            )
            self.assertEqual(message_response.status_code, 413, message_response.text)
        finally:
            main.MAX_PRIMARY_FILE_BYTES = original_limit

        db = database.get_connection(self.database_path)
        try:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM uploaded_files").fetchone()[0], 0
            )
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 0
            )
        finally:
            db.close()
        self.assertEqual(os.listdir(main.FILES_DIR), [])

    def test_health_reports_local_model_unavailability_truthfully(self):
        with patch.object(
            main,
            "check_local_model_availability",
            return_value="unavailable",
        ):
            response = self.client.get("/health")

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["database"], "connected")
        self.assertEqual(response.json()["status"], "degraded")
        self.assertEqual(response.json()["ollama_status"], "unavailable")
        self.assertEqual(response.json()["ollama_service_status"], "unavailable")
        self.assertEqual(response.json()["model_status"], "unavailable")
        self.assertEqual(response.json()["model"], "qwen3:4b")
        self.assertEqual(response.json()["ai_engine"], "unavailable")
        self.assertEqual(response.json()["inference_status"], "not_checked")

    def test_health_distinguishes_running_ollama_from_missing_configured_model(self):
        with patch.object(main, "check_local_model_availability", return_value="model_missing"), patch.object(
            main, "run_security_analysis", side_effect=AssertionError("health must not run inference"),
        ):
            response = self.client.get("/health")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["ollama_service_status"], "connected")
        self.assertEqual(response.json()["model_status"], "missing")
        self.assertEqual(response.json()["inference_status"], "not_checked")
        self.assertEqual(response.json()["status"], "degraded")

    def test_health_marks_database_failure_without_leaking_backend_error_details(self):
        with self.assertLogs(main.logger, level="ERROR"):
            with patch.object(main, "get_connection", side_effect=RuntimeError("private database path")):
                with patch.object(main, "check_local_model_availability", return_value="available"):
                    response = self.client.get("/health")

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "unhealthy")
        self.assertEqual(response.json()["database"], "unavailable")
        self.assertEqual(response.json()["ollama_status"], "available")
        self.assertNotIn("private database path", response.text)

    def test_old_token_cannot_authenticate_as_a_new_account_reusing_username(self):
        original = self.account("Original", "reusable-name")
        deleted = self.client.request(
            "DELETE",
            "/account",
            headers=self.headers(original),
            json={"password": "temporary-test-password"},
        )
        self.assertEqual(deleted.status_code, 200, deleted.text)

        registered = self.client.post(
            "/register",
            json={
                "name": "New owner",
                "username": "reusable-name",
                "password": "temporary-test-password",
            },
        )
        self.assertEqual(registered.status_code, 200, registered.text)
        login = self.client.post(
            "/login",
            json={
                "username": "reusable-name",
                "password": "temporary-test-password",
            },
        )
        self.assertEqual(login.status_code, 200, login.text)

        old_token_response = self.client.get(
            "/chats", headers=self.headers(original)
        )
        self.assertEqual(old_token_response.status_code, 401)
        new_token_response = self.client.get(
            "/chats",
            headers={"Authorization": f"Bearer {login.json()['access_token']}"},
        )
        self.assertEqual(new_token_response.status_code, 200, new_token_response.text)

    def test_concurrent_chat_reads_do_not_trigger_duplicate_analysis_jobs(self):
        sender = self.account("Sender", "concurrent-sender")
        receiver = self.account("Receiver", "concurrent-receiver")
        chat_id = self.create_chat(sender, receiver)
        message_id = self.send_text(sender, receiver, chat_id, "concurrent harmless message")

        db = database.get_connection(self.database_path)
        self.assertEqual(
            db.execute(
                "SELECT COUNT(*) FROM ai_analysis WHERE message_id = ?",
                (message_id,),
            ).fetchone()[0],
            0,
        )
        db.close()

        db = database.get_connection(self.database_path)
        job_id = db.execute(
            "SELECT job_id FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
            (message_id, receiver["user_id"]),
        ).fetchone()["job_id"]
        db.close()

        with patch.object(main, "run_security_analysis", side_effect=self.successful_analysis) as analysis:
            with ThreadPoolExecutor(max_workers=2) as executor:
                read_futures = [
                    executor.submit(
                        self.client.get,
                        f"/messages/{chat_id}",
                        headers=self.headers(receiver),
                    )
                    for _ in range(2)
                ]
                responses = [future.result(timeout=10) for future in read_futures]
            self.assertTrue(all(response.status_code == 200 for response in responses))
            self.assertEqual(analysis.call_count, 0)

            with ThreadPoolExecutor(max_workers=2) as executor:
                worker_futures = [
                    executor.submit(main._execute_persistent_analysis_job, job_id)
                    for _ in range(2)
                ]
                for future in worker_futures:
                    future.result(timeout=10)
            self.assertEqual(analysis.call_count, 1)

        db = database.get_connection(self.database_path)
        try:
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM ai_analysis WHERE message_id = ? AND recipient_id = ?",
                    (message_id, receiver["user_id"]),
                ).fetchone()[0],
                1,
            )
            self.assertEqual(
                db.execute(
                    """
                    SELECT COUNT(*) FROM reports
                    JOIN ai_analysis USING (analysis_id)
                    WHERE ai_analysis.message_id = ? AND reports.recipient_id = ?
                    """,
                    (message_id, receiver["user_id"]),
                ).fetchone()[0],
                1,
            )
        finally:
            db.close()

    def test_opening_does_not_retry_timeout_but_explicit_refresh_updates_report(self):
        sender = self.account("Retry sender", "retry-sender")
        receiver = self.account("Retry receiver", "retry-receiver")
        chat_id = self.create_chat(sender, receiver)
        message_id = self.send_text(sender, receiver, chat_id, "retry after model timeout")
        db = database.get_connection(self.database_path)
        job_id = db.execute(
            "SELECT job_id FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
            (message_id, receiver["user_id"]),
        ).fetchone()["job_id"]
        db.close()
        incomplete = {
            "llm_analysis": {
                "analysis_status": "incomplete",
                "threat_category": "No Threat Detected",
                "risk_level": "Low",
                "confidence": 0,
                "explanation": "Security analysis could not be completed: Local LLM analysis failed: timed out",
                "recommended_action": "Retry the local analysis.",
            },
            "evidence": {"message_text": "retry after model timeout"},
            "file_analysis": None,
        }
        attempts = {"count": 0}

        def timeout_then_success(**kwargs):
            attempts["count"] += 1
            if attempts["count"] == 1:
                return incomplete
            return self.successful_analysis(**kwargs)

        with patch.object(main, "run_security_analysis", side_effect=timeout_then_success) as analysis:
            main._execute_persistent_analysis_job(job_id)
            first = self.client.get(f"/messages/{chat_id}", headers=self.headers(receiver))
            self.assertEqual(first.status_code, 200, first.text)
            self.assertEqual(
                first.json()["messages"][0]["ai_analysis"]["llm_analysis"]["analysis_status"],
                "incomplete",
            )
            self.client.get(f"/messages/{chat_id}", headers=self.headers(receiver))
            self.assertEqual(analysis.call_count, 1)

            db = database.get_connection(self.database_path)
            original_expiration = db.execute(
                "SELECT expires_at FROM reports WHERE analysis_id = (SELECT analysis_id FROM ai_analysis WHERE message_id = ? AND recipient_id = ?)",
                (message_id, receiver["user_id"]),
            ).fetchone()[0]
            db.close()

            refreshed = self.client.post(
                f"/messages/{message_id}/analysis/refresh",
                headers=self.headers(receiver),
            )
            self.assertEqual(refreshed.status_code, 200, refreshed.text)
            self.assertEqual(analysis.call_count, 2)
            self.assertEqual(
                refreshed.json()["ai_analysis"]["llm_analysis"]["analysis_status"],
                "complete",
            )

        db = database.get_connection(self.database_path)
        try:
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM ai_analysis WHERE message_id = ? AND recipient_id = ?",
                    (message_id, receiver["user_id"]),
                ).fetchone()[0],
                1,
            )
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM reports WHERE analysis_id = (SELECT analysis_id FROM ai_analysis WHERE message_id = ? AND recipient_id = ?)",
                    (message_id, receiver["user_id"]),
                ).fetchone()[0],
                1,
            )
            self.assertEqual(
                db.execute(
                    "SELECT expires_at FROM reports WHERE analysis_id = (SELECT analysis_id FROM ai_analysis WHERE message_id = ? AND recipient_id = ?)",
                    (message_id, receiver["user_id"]),
                ).fetchone()[0],
                original_expiration,
            )
            self.assertEqual(
                db.execute(
                    "SELECT status, attempt_count FROM analysis_jobs WHERE job_id = ?",
                    (job_id,),
                ).fetchone()["status"],
                "completed",
            )
            self.assertEqual(
                db.execute(
                    "SELECT attempt_count FROM analysis_jobs WHERE job_id = ?",
                    (job_id,),
                ).fetchone()["attempt_count"],
                2,
            )
        finally:
            db.close()

    def test_read_watermarks_are_independent_and_survive_login_and_contact_changes(self):
        charan = self.account("Charan", "charan")
        narender = self.account("Narender", "narender")
        self.save_contact(narender, charan)
        chat_id = self.create_chat(narender, charan)
        with patch.object(main, "run_security_analysis", side_effect=self.successful_analysis):
            first_message_id = self.send_text(
                narender, charan, chat_id, "first unread"
            )

        charan_state = self.client.post(
            f"/chats/{chat_id}/read",
            headers=self.headers(charan),
            json={"through_message_id": first_message_id},
        )
        self.assertEqual(charan_state.status_code, 200, charan_state.text)
        self.assertEqual(self.chats_for(charan)[0]["unread_count"], 0)

        self.send_text(charan, narender, chat_id, "Narender unread")
        self.assertEqual(self.chats_for(narender)[0]["unread_count"], 1)

        login_again = self.client.post(
            "/login",
            json={"username": charan["username"], "password": "temporary-test-password"},
        )
        self.assertEqual(login_again.status_code, 200, login_again.text)
        charan["token"] = login_again.json()["access_token"]
        reloaded = self.chats_for(charan)[0]
        self.assertEqual(reloaded["unread_count"], 0)
        self.assertEqual(reloaded["classification"], "unknown_sender")

        self.save_contact(charan, narender)
        reclassified = self.chats_for(charan)[0]
        self.assertEqual(reclassified["classification"], "saved_contact")
        self.assertEqual(reclassified["participant_name"], "Narender")
        self.assertEqual(self.chats_for(narender)[0]["classification"], "saved_contact")

        db = database.get_connection(self.database_path)
        state = db.execute(
            "SELECT user_id, last_read_message_id FROM user_chat_state WHERE chat_id = ?",
            (chat_id,),
        ).fetchall()
        db.close()
        state_by_user = {row["user_id"]: row["last_read_message_id"] for row in state}
        self.assertEqual(state_by_user[charan["user_id"]], charan_state.json()["last_read_message_id"])
        self.assertEqual(state_by_user[narender["user_id"]], 0)

        wrong_user_read = self.client.post(
            f"/chats/{chat_id}/read", headers=self.headers(self.account("Outsider", "third"))
        )
        self.assertEqual(wrong_user_read.status_code, 403)

    def test_messages_arriving_after_viewed_watermark_remain_unread(self):
        charan = self.account("Charan", "charan")
        narender = self.account("Narender", "narender")
        chat_id = self.create_chat(narender, charan)

        with patch.object(main, "run_security_analysis", side_effect=self.successful_analysis):
            self.send_text(narender, charan, chat_id, "visible message")
            fetched = self.client.get(
                f"/messages/{chat_id}", headers=self.headers(charan)
            )
            self.assertEqual(fetched.status_code, 200, fetched.text)
            last_seen_id = fetched.json()["messages"][-1]["message_id"]
            new_message_id = self.send_text(
                narender, charan, chat_id, "arrived after fetch"
            )

        read = self.client.post(
            f"/chats/{chat_id}/read",
            headers=self.headers(charan),
            json={"through_message_id": last_seen_id},
        )
        self.assertEqual(read.status_code, 200, read.text)
        self.assertEqual(self.chats_for(charan)[0]["unread_count"], 1)

        read_newest = self.client.post(
            f"/chats/{chat_id}/read",
            headers=self.headers(charan),
            json={"through_message_id": new_message_id},
        )
        self.assertEqual(read_newest.status_code, 200, read_newest.text)
        self.assertEqual(self.chats_for(charan)[0]["unread_count"], 0)

    def test_existing_chat_state_table_gets_read_watermark_migration(self):
        legacy_path = os.path.join(self.temp_dir.name, "legacy-chat-state.db")
        legacy = database.get_connection(legacy_path)
        legacy.executescript(
            """
            CREATE TABLE users (
                user_id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE chats (
                chat_id INTEGER PRIMARY KEY,
                user1_id INTEGER NOT NULL,
                user2_id INTEGER NOT NULL
            );
            CREATE TABLE messages (
                message_id INTEGER PRIMARY KEY,
                chat_id INTEGER NOT NULL,
                sender_id INTEGER NOT NULL,
                message_text TEXT,
                sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE user_chat_state (
                user_id INTEGER NOT NULL,
                chat_id INTEGER NOT NULL,
                cleared_through_message_id INTEGER NOT NULL DEFAULT 0,
                deleted_through_message_id INTEGER,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (user_id, chat_id)
            );
            INSERT INTO users VALUES (1, 'Alice', 'alice', 'hash-a');
            INSERT INTO users VALUES (2, 'Bob', 'bob', 'hash-b');
            INSERT INTO chats VALUES (1, 1, 2);
            INSERT INTO messages (message_id, chat_id, sender_id, message_text)
                VALUES (4, 1, 1, 'old message one');
            INSERT INTO messages (message_id, chat_id, sender_id, message_text)
                VALUES (9, 1, 2, 'old message two');
            INSERT INTO user_chat_state (user_id, chat_id, cleared_through_message_id) VALUES (1, 1, 4);
            """
        )
        legacy.commit()
        legacy.close()

        database.initialize_database(legacy_path)
        migrated = database.get_connection(legacy_path)
        columns = {
            row["name"]
            for row in migrated.execute("PRAGMA table_info(user_chat_state)")
        }
        read_state = {
            row["user_id"]: row["last_read_message_id"]
            for row in migrated.execute(
                "SELECT user_id, last_read_message_id FROM user_chat_state"
            )
        }
        message_numbers = [
            row["message_number"]
            for row in migrated.execute(
                "SELECT message_number FROM messages ORDER BY message_id"
            )
        ]
        numbering_offset = migrated.execute(
            "SELECT message_number_offset FROM user_chat_state WHERE user_id = 1 AND chat_id = 1"
        ).fetchone()["message_number_offset"]
        migrated.close()
        self.assertIn("last_read_message_id", columns)
        self.assertEqual(read_state, {1: 9, 2: 9})
        self.assertEqual(message_numbers, [1, 2])
        self.assertEqual(numbering_offset, 1)


if __name__ == "__main__":
    unittest.main()
