import json
import os
import sqlite3
import tempfile
import unittest

from backend import database


class AnalysisJobsSchemaMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-job-schema-")
        self.database_path = os.path.join(self.temp_dir.name, "schema.db")
        database.initialize_database(self.database_path)

        connection = database.get_connection(self.database_path)
        try:
            connection.execute(
                "INSERT INTO users (name, username, password_hash) VALUES (?, ?, ?)",
                ("Schema Test Sender", "schema-sender", "test-hash"),
            )
            self.sender_id = connection.execute(
                "SELECT last_insert_rowid()"
            ).fetchone()[0]
            connection.execute(
                "INSERT INTO users (name, username, password_hash) VALUES (?, ?, ?)",
                ("Schema Test Recipient", "schema-recipient", "test-hash"),
            )
            self.recipient_id = connection.execute(
                "SELECT last_insert_rowid()"
            ).fetchone()[0]
            connection.execute(
                "INSERT INTO chats (user1_id, user2_id) VALUES (?, ?)",
                (self.sender_id, self.recipient_id),
            )
            self.chat_id = connection.execute(
                "SELECT last_insert_rowid()"
            ).fetchone()[0]
            connection.execute(
                """
                INSERT INTO messages (chat_id, sender_id, message_text, message_number)
                VALUES (?, ?, ?, 1)
                """,
                (self.chat_id, self.sender_id, "synthetic schema migration message"),
            )
            self.message_id = connection.execute(
                "SELECT last_insert_rowid()"
            ).fetchone()[0]
            connection.commit()
        finally:
            connection.close()

        self._replace_analysis_jobs_with_legacy_foreign_key()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _replace_analysis_jobs_with_legacy_foreign_key(self):
        connection = sqlite3.connect(self.database_path)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = OFF")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                CREATE TABLE analysis_jobs_legacy (
                    job_id TEXT PRIMARY KEY,
                    message_id INTEGER NOT NULL,
                    recipient_id INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'deleted')
                    ),
                    progress_json TEXT NOT NULL DEFAULT '[]',
                    progress_percent INTEGER NOT NULL DEFAULT 0,
                    error TEXT,
                    force_refresh INTEGER NOT NULL DEFAULT 0,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    worker_token TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    started_at TIMESTAMP,
                    finished_at TIMESTAMP,
                    UNIQUE (message_id, recipient_id),
                    FOREIGN KEY (message_id) REFERENCES messages(message_id),
                    FOREIGN KEY (recipient_id) REFERENCES users(user_id)
                )
                """
            )
            connection.execute(
                """
                INSERT INTO analysis_jobs_legacy
                    (job_id, message_id, recipient_id, status, progress_json,
                     progress_percent, error, force_refresh, attempt_count,
                     worker_token, created_at, updated_at, started_at, finished_at)
                SELECT job_id, message_id, recipient_id, status, progress_json,
                       progress_percent, error, force_refresh, attempt_count,
                       worker_token, created_at, updated_at, started_at, finished_at
                FROM analysis_jobs
                """
            )
            connection.execute("DROP TABLE analysis_jobs")
            connection.execute(
                "ALTER TABLE analysis_jobs_legacy RENAME TO analysis_jobs"
            )
            connection.commit()
        finally:
            connection.close()

    def test_initializer_reconciles_message_cascade_without_losing_job_data(self):
        connection = database.get_connection(self.database_path)
        try:
            progress_json = json.dumps([{"id": "static_scan", "status": "completed"}])
            connection.execute(
                """
                INSERT INTO analysis_jobs
                    (job_id, message_id, recipient_id, status, progress_json,
                     progress_percent, error, force_refresh, attempt_count, worker_token)
                VALUES (?, ?, ?, 'deleted', ?, 43, ?, 1, 2, ?)
                """,
                (
                    "schema-migration-job",
                    self.message_id,
                    self.recipient_id,
                    progress_json,
                    "preserved legacy error",
                    "preserved-worker-token",
                ),
            )
            connection.commit()
            before = dict(
                connection.execute(
                    "SELECT * FROM analysis_jobs WHERE job_id = ?",
                    ("schema-migration-job",),
                ).fetchone()
            )
            old_action = next(
                row["on_delete"]
                for row in connection.execute("PRAGMA foreign_key_list(analysis_jobs)")
                if row["table"] == "messages"
            )
        finally:
            connection.close()

        self.assertEqual(old_action.upper(), "NO ACTION")
        database.initialize_database(self.database_path)

        connection = database.get_connection(self.database_path)
        try:
            after = dict(
                connection.execute(
                    "SELECT * FROM analysis_jobs WHERE job_id = ?",
                    ("schema-migration-job",),
                ).fetchone()
            )
            message_action = next(
                row["on_delete"]
                for row in connection.execute("PRAGMA foreign_key_list(analysis_jobs)")
                if row["table"] == "messages"
            )
            indexes = {
                row["name"]
                for row in connection.execute("PRAGMA index_list(analysis_jobs)")
            }
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
            foreign_key_violations = connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()

            self.assertEqual(after, before)
            self.assertEqual(message_action.upper(), "CASCADE")
            self.assertIn("idx_analysis_jobs_recipient_message", indexes)
            self.assertIn("idx_analysis_jobs_status_updated", indexes)
            self.assertEqual(integrity, "ok")
            self.assertEqual(foreign_key_violations, [])

            connection.execute("DELETE FROM messages WHERE message_id = ?", (self.message_id,))
            connection.commit()
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM analysis_jobs WHERE job_id = ?",
                    ("schema-migration-job",),
                ).fetchone()[0],
                0,
            )
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
