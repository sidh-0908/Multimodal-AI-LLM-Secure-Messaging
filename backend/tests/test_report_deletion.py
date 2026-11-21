import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import database
from backend.tests.confidence_fixtures import insert_security_fixture


_IMPORT_DATABASE = tempfile.TemporaryDirectory(prefix="securechat-report-tests-")
database.DATABASE_NAME = os.path.join(_IMPORT_DATABASE.name, "import.db")

from backend import main  # noqa: E402


class ReportDeletionApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-report-api-")
        self.database_path = os.path.join(self.temp_dir.name, "secure_messaging.db")
        database.DATABASE_NAME = self.database_path
        database.initialize_database(self.database_path)
        self.client = TestClient(main.app)

        self.alice = self.account("Alice", "report-alice")
        self.bob = self.account("Bob", "report-bob")
        self.sender = self.account("Sender", "report-sender")
        self.attachment_path = os.path.join(self.temp_dir.name, "shared-attachment.bin")
        with open(self.attachment_path, "wb") as attachment:
            attachment.write(b"preserve this chat attachment")
        self._seed_reports()

    def tearDown(self):
        self.client.close()
        self.temp_dir.cleanup()

    def account(self, name, username):
        password = "temporary-report-test-password"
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
        }

    @staticmethod
    def headers(account):
        return {"Authorization": f"Bearer {account['token']}"}

    @staticmethod
    def successful_analysis(**kwargs):
        return {
            "llm_analysis": {
                "analysis_status": "complete",
                "threat_category": "No Threat Detected",
                "risk_level": "Low",
                "confidence": 0.99,
                "explanation": "Test analysis after report reset.",
                "evidence": [],
            },
            "evidence": {"message_text": kwargs.get("message_text", "")},
        }

    def _seed_reports(self):
        connection = database.get_connection(self.database_path)
        connection.execute(
            "INSERT INTO contacts (user_id, contact_user_id) VALUES (?, ?)",
            (self.alice["user_id"], self.bob["user_id"]),
        )
        connection.executemany(
            "INSERT INTO chats (chat_id, user1_id, user2_id) VALUES (?, ?, ?)",
            [
                (1, self.sender["user_id"], self.alice["user_id"]),
                (2, self.sender["user_id"], self.bob["user_id"]),
            ],
        )
        connection.executemany(
            """
            INSERT INTO messages
                (message_id, chat_id, message_number, sender_id, message_text,
                 attachment_path, attachment_name)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (1, 1, 1, self.sender["user_id"], "first report", self.attachment_path, "shared.bin"),
                (2, 1, 2, self.sender["user_id"], "second report", None, None),
                (3, 2, 1, self.sender["user_id"], "Bob's report", None, None),
            ],
        )
        for analysis_id, message_id, recipient_id, result in [
                (1, 1, self.alice["user_id"], '{"evidence":{"message_text":"first report"}}'),
                (2, 2, self.alice["user_id"], '{"evidence":{"message_text":"second report"}}'),
                (3, 3, self.bob["user_id"], '{"evidence":{"message_text":"Bob report"}}'),
        ]:
            insert_security_fixture(connection, "ai_analysis", {
                "analysis_id": analysis_id, "message_id": message_id, "recipient_id": recipient_id,
                "threat_category": "Test Threat", "risk_level": "Low", "analysis_result": result,
            })
        for report_id, number, analysis_id, sender_id, recipient_id, expires_at, result in [
                (101, 1, 1, self.sender["user_id"], self.alice["user_id"], "2099-01-01 00:00:00", '{"evidence":{"message_text":"first report"}}'),
                (102, 2, 2, self.sender["user_id"], self.alice["user_id"], "2099-01-01 00:00:00", '{"evidence":{"message_text":"second report"}}'),
                (201, 1, 3, self.sender["user_id"], self.bob["user_id"], "2099-01-01 00:00:00", '{"evidence":{"message_text":"Bob report"}}'),
        ]:
            insert_security_fixture(connection, "reports", {
                "report_id": report_id, "report_number": number, "analysis_id": analysis_id,
                "sender_id": sender_id, "recipient_id": recipient_id, "sender_status": "unknown_sender",
                "analysis_date": "2026-10-01", "analysis_time": "12:00:00", "content_analyzed": "content",
                "threat_category": "Test Threat", "risk_level": "Low", "evidence": "{}", "explanation": "test report",
                "expires_at": expires_at, "analysis_result": result,
            })
        connection.commit()
        connection.close()

    def report_ids(self):
        connection = database.get_connection(self.database_path)
        try:
            return [
                row["report_id"]
                for row in connection.execute(
                    "SELECT report_id FROM reports ORDER BY report_id"
                ).fetchall()
            ]
        finally:
            connection.close()

    def send_text(self, sender, recipient, chat_id, content):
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

    def test_delete_one_physically_removes_report_and_refresh_does_not_restore_it(self):
        response = self.client.delete(
            "/reports/101", headers=self.headers(self.alice)
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["deleted_count"], 1)
        self.assertEqual(self.report_ids(), [102, 201])

        remaining = self.client.get(
            "/reports", headers=self.headers(self.alice)
        ).json()["reports"]
        self.assertEqual([report["report_number"] for report in remaining], [1])

        # A page refresh and chat fetch must not recreate the deleted report.
        self.assertEqual(
            self.client.get("/reports", headers=self.headers(self.alice)).json()["count"],
            1,
        )
        self.client.get("/messages/1", headers=self.headers(self.alice))
        self.assertEqual(self.report_ids(), [102, 201])

        connection = database.get_connection(self.database_path)
        try:
            self.assertIsNotNone(
                connection.execute("SELECT 1 FROM ai_analysis WHERE analysis_id = 1").fetchone()
            )
            self.assertIsNotNone(
                connection.execute("SELECT 1 FROM messages WHERE message_id = 1").fetchone()
            )
            self.assertIsNotNone(
                connection.execute(
                    "SELECT 1 FROM contacts WHERE user_id = ? AND contact_user_id = ?",
                    (self.alice["user_id"], self.bob["user_id"]),
                ).fetchone()
            )
        finally:
            connection.close()
        with open(self.attachment_path, "rb") as attachment:
            self.assertEqual(attachment.read(), b"preserve this chat attachment")

    def test_delete_all_is_recipient_scoped_and_preserves_chat_data(self):
        response = self.client.delete("/reports", headers=self.headers(self.alice))
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["deleted_count"], 2)
        self.assertEqual(self.report_ids(), [201])

        other_user_reports = self.client.get(
            "/reports", headers=self.headers(self.bob)
        ).json()
        self.assertEqual(other_user_reports["count"], 1)
        self.assertEqual(other_user_reports["reports"][0]["report_id"], 201)

        connection = database.get_connection(self.database_path)
        try:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) AS count FROM messages").fetchone()["count"],
                3,
            )
            self.assertEqual(
                connection.execute("SELECT COUNT(*) AS count FROM contacts").fetchone()["count"],
                1,
            )
        finally:
            connection.close()
        self.assertTrue(os.path.exists(self.attachment_path))

    def test_delete_chat_preserves_report_after_reopen_and_database_restart(self):
        deleted = self.client.delete(
            "/chats/1", headers=self.headers(self.alice)
        )
        self.assertEqual(deleted.status_code, 200, deleted.text)
        self.assertEqual(self.report_ids(), [101, 102, 201])

        visible = self.client.get(
            "/reports", headers=self.headers(self.alice)
        ).json()
        self.assertEqual([report["report_id"] for report in visible["reports"]], [102, 101])
        first_report = next(report for report in visible["reports"] if report["report_id"] == 101)
        self.assertEqual(first_report["explanation"], "test report")
        self.assertEqual(first_report["analysis_result"]["evidence"]["message_text"], "first report")

        database.initialize_database(self.database_path)
        after_restart = self.client.get(
            "/reports", headers=self.headers(self.alice)
        ).json()
        self.assertEqual(after_restart["count"], 2)
        self.assertEqual(self.report_ids(), [101, 102, 201])

    def test_report_snapshot_remains_visible_without_source_message_or_analysis(self):
        connection = database.get_connection(self.database_path)
        try:
            connection.execute("DELETE FROM ai_analysis WHERE analysis_id = 1")
            connection.execute("DELETE FROM messages WHERE message_id = 1")
            connection.commit()
        finally:
            connection.close()

        visible = self.client.get(
            "/reports", headers=self.headers(self.alice)
        ).json()
        preserved = next(report for report in visible["reports"] if report["report_id"] == 101)
        self.assertEqual(preserved["content_analyzed"], "content")
        self.assertEqual(preserved["analysis_result"]["evidence"]["message_text"], "first report")
        self.assertEqual(preserved["explanation"], "test report")

    def test_delete_all_resets_saved_sequence_and_next_report_starts_at_one(self):
        self.assertEqual(
            self.client.delete("/reports", headers=self.headers(self.alice)).status_code,
            200,
        )
        self.assertEqual(
            self.client.get("/reports", headers=self.headers(self.alice)).json()["reports"],
            [],
        )

        message_ids = [
            self.send_text(self.sender, self.alice, 1, "first analysis after report reset"),
            self.send_text(self.sender, self.alice, 1, "second analysis after report reset"),
        ]
        connection = database.get_connection(self.database_path)
        try:
            job_ids = [
                row["job_id"]
                for row in connection.execute(
                    "SELECT job_id FROM analysis_jobs WHERE message_id IN (?, ?) ORDER BY message_id",
                    message_ids,
                ).fetchall()
            ]
        finally:
            connection.close()
        with patch.object(main, "run_security_analysis", side_effect=self.successful_analysis):
            for job_id in job_ids:
                main._execute_persistent_analysis_job(job_id)

        snapshot = self.client.get(
            "/messages/1?analyze=false", headers=self.headers(self.alice)
        )
        self.assertEqual(snapshot.status_code, 200, snapshot.text)
        self.assertTrue(
            set(message_ids).issubset(
                {message["message_id"] for message in snapshot.json()["messages"]}
            )
        )

        saved_reports = self.client.get(
            "/reports", headers=self.headers(self.alice)
        ).json()["reports"]
        self.assertEqual(len(saved_reports), 2)
        self.assertEqual(
            sorted(report["report_number"] for report in saved_reports),
            [1, 2],
        )
        self.assertTrue(all(report["report_id"] > 201 for report in saved_reports))

        connection = database.get_connection(self.database_path)
        try:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
                5,
            )
            self.assertEqual(
                connection.execute("PRAGMA foreign_key_check").fetchall(),
                [],
            )
            self.assertEqual(
                connection.execute("SELECT report_number FROM reports WHERE recipient_id = ?", (self.bob["user_id"],)).fetchone()[0],
                1,
            )
        finally:
            connection.close()

        database.initialize_database(self.database_path)
        restarted = database.get_connection(self.database_path)
        try:
            persisted_numbers = [
                row["report_number"]
                for row in restarted.execute(
                    "SELECT report_number FROM reports WHERE recipient_id = ? ORDER BY report_number",
                    (self.alice["user_id"],),
                )
            ]
        finally:
            restarted.close()
        self.assertEqual(persisted_numbers, [1, 2])

    def test_cannot_delete_another_users_report_or_delete_missing_report(self):
        for report_id in (201, 999):
            response = self.client.delete(
                f"/reports/{report_id}", headers=self.headers(self.alice)
            )
            self.assertEqual(response.status_code, 404, response.text)
        self.assertEqual(self.report_ids(), [101, 102, 201])

    def test_delete_all_when_empty_is_a_safe_noop(self):
        self.client.delete("/reports", headers=self.headers(self.alice))
        response = self.client.delete("/reports", headers=self.headers(self.alice))
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["deleted_count"], 0)

    def test_report_deletion_requires_authentication(self):
        self.assertEqual(self.client.delete("/reports/101").status_code, 401)
        self.assertEqual(self.client.delete("/reports").status_code, 401)
        self.assertEqual(self.report_ids(), [101, 102, 201])

    def test_30_day_retention_still_removes_expired_reports(self):
        connection = database.get_connection(self.database_path)
        connection.execute(
            "UPDATE reports SET expires_at = '2000-01-01 00:00:00' WHERE report_id = 101"
        )
        connection.commit()
        connection.close()

        self.assertEqual(main.cleanup_expired_reports(), 1)
        self.assertEqual(self.report_ids(), [102, 201])

    def test_retention_sweep_uses_one_expiry_cutoff_when_clock_advances(self):
        first_cutoff = "2026-10-25 12:00:00"
        next_cutoff = "2026-10-25 12:00:01"
        connection = database.get_connection(self.database_path)
        connection.executemany(
            "UPDATE reports SET expires_at = ? WHERE report_id = ?",
            [(first_cutoff, 101), (next_cutoff, 201)],
        )
        insert_security_fixture(connection, "reports", {
            "report_id": 202, "report_number": 2, "analysis_id": 3,
            "sender_id": self.sender["user_id"], "recipient_id": self.bob["user_id"],
            "sender_status": "unknown_sender", "content_analyzed": "Retained Bob evidence",
            "expires_at": "2099-01-01 00:00:00",
        })
        connection.commit()
        connection.close()

        # A later clock reading must not delete another recipient's report
        # without also including that recipient in numbering compaction.
        with patch.object(main, "get_ist_time", side_effect=[first_cutoff, next_cutoff]):
            self.assertEqual(main.cleanup_expired_reports(), 1)
        self.assertEqual(self.report_ids(), [102, 201, 202])

        with patch.object(main, "get_ist_time", return_value=next_cutoff):
            self.assertEqual(main.cleanup_expired_reports(), 1)
        connection = database.get_connection(self.database_path)
        try:
            retained = connection.execute(
                "SELECT report_id, report_number, content_analyzed FROM reports "
                "WHERE recipient_id = ?",
                (self.bob["user_id"],),
            ).fetchall()
            self.assertEqual(
                [tuple(row) for row in retained],
                [(202, 1, "Retained Bob evidence")],
            )
            self.assertEqual(
                connection.execute(
                    "SELECT report_number FROM reports WHERE report_id = 102"
                ).fetchone()[0],
                1,
            )
        finally:
            connection.close()

    def test_startup_cleans_expired_reports_and_schedules_periodic_cleanup(self):
        connection = database.get_connection(self.database_path)
        connection.execute(
            "UPDATE reports SET expires_at = '2000-01-01 00:00:00' WHERE report_id = 101"
        )
        connection.commit()
        connection.close()

        with TestClient(main.app):
            self.assertIsNotNone(main._report_retention_cleanup_task)
            self.assertFalse(main._report_retention_cleanup_task.done())

        self.assertIsNone(main._report_retention_cleanup_task)
        self.assertEqual(self.report_ids(), [102, 201])


if __name__ == "__main__":
    unittest.main()
