import os
import sqlite3
import tempfile
import unittest

from backend.database import get_connection, initialize_database
from backend.tests.confidence_fixtures import insert_security_fixture
from backend.deletion_service import (
    ChatNotFoundError,
    NotChatParticipantError,
    clear_chat_for_user,
    delete_account_for_user,
    delete_chat_for_user,
    remove_unreferenced_files,
)


class DeletionServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, "securechat-test.db")
        self.files_dir = os.path.join(self.temp_dir.name, "uploads", "files")
        os.makedirs(self.files_dir)
        initialize_database(self.database_path)
        self.connection = get_connection(self.database_path)
        self.connection.executemany(
            "INSERT INTO users (user_id, name, username, password_hash) VALUES (?, ?, ?, ?)",
            [
                (1, "Alice", "alice", "hash-a"),
                (2, "Bob", "bob", "hash-b"),
                (3, "Carol", "carol", "hash-c"),
            ],
        )
        self.connection.executemany(
            "INSERT INTO chats (chat_id, user1_id, user2_id) VALUES (?, ?, ?)",
            [(1, 1, 2), (2, 1, 3)],
        )
        self.shared_file = os.path.join(self.files_dir, "shared.bin")
        with open(self.shared_file, "wb") as output:
            output.write(b"shared attachment")
        self.connection.executemany(
            """
            INSERT INTO messages
                (message_id, chat_id, message_number, sender_id, message_text, attachment_path)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (1, 1, 1, 1, "from Alice", self.shared_file),
                (2, 1, 2, 2, "from Bob", None),
                (3, 2, 1, 1, "unrelated chat", None),
            ],
        )
        self._add_analysis(1, 1, 2, 1)
        self._add_analysis(2, 2, 1, 2)
        self._add_analysis(3, 3, 3, 1)
        self.connection.executemany(
            "INSERT INTO contacts (user_id, contact_user_id) VALUES (?, ?)",
            [(1, 2), (2, 1), (1, 3), (2, 3)],
        )
        self.connection.commit()

    def tearDown(self):
        self.connection.close()
        self.temp_dir.cleanup()

    def _add_analysis(self, analysis_id, message_id, recipient_id, sender_id):
        insert_security_fixture(self.connection, "ai_analysis", {
            "analysis_id": analysis_id, "message_id": message_id, "recipient_id": recipient_id,
            "threat_category": "Test", "analysis_result": {},
        })
        insert_security_fixture(self.connection, "reports", {
            "analysis_id": analysis_id, "sender_id": sender_id, "recipient_id": recipient_id,
            "sender_status": "unknown_sender", "analysis_date": "2026-01-01", "analysis_time": "12:00:00",
            "content_analyzed": "content", "threat_category": "Test", "risk_level": "Low", "evidence": "{}",
            "explanation": "test", "expires_at": "2099-01-01 00:00:00",
        })

    def _visible_message_ids(self, user_id, chat_id):
        state = self.connection.execute(
            """
            SELECT cleared_through_message_id, deleted_through_message_id
            FROM user_chat_state WHERE user_id = ? AND chat_id = ?
            """,
            (user_id, chat_id),
        ).fetchone()
        cutoff = max(
            state["cleared_through_message_id"] if state else 0,
            (state["deleted_through_message_id"] or 0) if state else 0,
        )
        return [
            row["message_id"]
            for row in self.connection.execute(
                "SELECT message_id FROM messages WHERE chat_id = ? AND message_id > ? ORDER BY message_id",
                (chat_id, cutoff),
            ).fetchall()
        ]

    def test_clear_hides_existing_messages_from_only_requesting_user(self):
        with self.connection:
            clear_chat_for_user(self.connection, 1, 1)
        self.assertEqual(self._visible_message_ids(1, 1), [])
        self.assertEqual(self._visible_message_ids(2, 1), [1, 2])

    def test_clear_preserves_shared_message_rows_and_attachments(self):
        with self.connection:
            clear_chat_for_user(self.connection, 1, 1)
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM messages WHERE chat_id = 1").fetchone()[0],
            2,
        )
        self.assertTrue(os.path.isfile(self.shared_file))

    def test_clear_preserves_reports_and_analysis_history(self):
        with self.connection:
            clear_chat_for_user(self.connection, 1, 1)
        remaining = self.connection.execute(
            "SELECT recipient_id FROM reports WHERE analysis_id IN (1, 2) ORDER BY recipient_id"
        ).fetchall()
        self.assertEqual([row["recipient_id"] for row in remaining], [1, 2])
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM ai_analysis WHERE recipient_id = 1").fetchone()[0],
            1,
        )

    def test_clear_does_not_remove_contacts_or_unrelated_chat(self):
        with self.connection:
            clear_chat_for_user(self.connection, 1, 1)
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM contacts WHERE user_id = 1").fetchone()[0],
            2,
        )
        self.assertEqual(self._visible_message_ids(1, 2), [3])

    def test_delete_chat_hides_only_that_users_list_entry(self):
        with self.connection:
            delete_chat_for_user(self.connection, 1, 1)
        state = self.connection.execute(
            "SELECT deleted_through_message_id FROM user_chat_state WHERE user_id = 1 AND chat_id = 1"
        ).fetchone()
        self.assertEqual(state["deleted_through_message_id"], 2)
        self.assertIsNone(self.connection.execute(
            "SELECT 1 FROM user_chat_state WHERE user_id = 2 AND chat_id = 1"
        ).fetchone())
        self.assertEqual(self._visible_message_ids(2, 1), [1, 2])
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM reports WHERE analysis_id IN (1, 2)"
            ).fetchone()[0],
            2,
        )
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM ai_analysis WHERE message_id IN (1, 2)"
            ).fetchone()[0],
            2,
        )

    def test_new_message_after_delete_is_visible_without_restoring_old_history(self):
        with self.connection:
            delete_chat_for_user(self.connection, 1, 1)
            self.connection.execute(
                "INSERT INTO messages (chat_id, sender_id, message_text) VALUES (1, 2, 'new')"
            )
        self.assertEqual(self._visible_message_ids(1, 1), [4])

    def test_clear_and_delete_reject_non_participant(self):
        with self.assertRaises(NotChatParticipantError):
            clear_chat_for_user(self.connection, 3, 1)
        with self.assertRaises(NotChatParticipantError):
            delete_chat_for_user(self.connection, 3, 1)

    def test_delete_reports_missing_chat(self):
        with self.assertRaises(ChatNotFoundError):
            delete_chat_for_user(self.connection, 1, 404)

    def test_account_deletion_revokes_login_identity_and_changes_credentials(self):
        delete_account_for_user(self.connection, 1, "deleted-test", "replacement-hash")
        account = self.connection.execute(
            "SELECT username, password_hash, is_active, created_at FROM users WHERE user_id = 1"
        ).fetchone()
        self.assertEqual(account["username"], "deleted-test")
        self.assertNotEqual(account["password_hash"], "hash-a")
        self.assertEqual(account["is_active"], 0)
        self.assertIsNone(account["created_at"])
        self.assertIsNone(self.connection.execute(
            "SELECT user_id FROM users WHERE username = 'alice' AND is_active = 1"
        ).fetchone())

    def test_account_deletion_removes_contacts_in_both_directions(self):
        delete_account_for_user(self.connection, 1, "deleted-test", "replacement-hash")
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM contacts WHERE user_id = 1 OR contact_user_id = 1"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(self.connection.execute(
            "SELECT COUNT(*) FROM contacts WHERE user_id = 2 AND contact_user_id = 3"
        ).fetchone()[0], 1)

    def test_account_deletion_removes_owned_reports_but_preserves_other_recipients(self):
        delete_account_for_user(self.connection, 1, "deleted-test", "replacement-hash")
        recipients = [row["recipient_id"] for row in self.connection.execute(
            "SELECT recipient_id FROM reports ORDER BY recipient_id"
        ).fetchall()]
        self.assertEqual(recipients, [2, 3])
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM ai_analysis WHERE recipient_id = 1").fetchone()[0],
            0,
        )

    def test_account_deletion_keeps_shared_history_and_foreign_key_integrity(self):
        delete_account_for_user(self.connection, 1, "deleted-test", "replacement-hash")
        self.assertEqual(
            self.connection.execute("SELECT COUNT(*) FROM messages WHERE sender_id = 1").fetchone()[0],
            2,
        )
        violations = self.connection.execute("PRAGMA foreign_key_check").fetchall()
        self.assertEqual(violations, [])

    def test_account_deletion_removes_only_unreferenced_owned_files(self):
        owned_file = os.path.join(self.files_dir, "owned.bin")
        shared_upload = os.path.join(self.files_dir, "still-owned-by-bob.bin")
        for path in (owned_file, shared_upload):
            with open(path, "wb") as output:
                output.write(b"data")
        self.connection.executemany(
            "INSERT INTO uploaded_files (owner_id, file_path) VALUES (?, ?)",
            [
                (1, owned_file),
                (1, shared_upload),
                (2, shared_upload),
                (1, self.shared_file),
            ],
        )
        self.connection.commit()
        candidates = delete_account_for_user(
            self.connection, 1, "deleted-test", "replacement-hash"
        )
        removed = remove_unreferenced_files(self.connection, candidates, self.files_dir)
        self.assertIn(owned_file, removed)
        self.assertFalse(os.path.exists(owned_file))
        self.assertTrue(os.path.exists(shared_upload))
        self.assertTrue(os.path.exists(self.shared_file))

    def test_account_deletion_rolls_back_all_database_changes_on_failure(self):
        self.connection.execute(
            """
            CREATE TRIGGER stop_account_delete BEFORE UPDATE OF is_active ON users
            WHEN OLD.user_id = 1 BEGIN SELECT RAISE(ABORT, 'forced failure'); END
            """
        )
        with self.assertRaises(sqlite3.IntegrityError):
            delete_account_for_user(self.connection, 1, "deleted-test", "replacement-hash")
        self.assertEqual(self.connection.execute(
            "SELECT COUNT(*) FROM contacts WHERE user_id = 1"
        ).fetchone()[0], 2)
        self.assertEqual(self.connection.execute(
            "SELECT is_active FROM users WHERE user_id = 1"
        ).fetchone()[0], 1)

    def test_database_restart_preserves_deletion_state_and_migrations(self):
        with self.connection:
            delete_chat_for_user(self.connection, 1, 1)
        self.connection.close()
        initialize_database(self.database_path)
        self.connection = get_connection(self.database_path)
        state = self.connection.execute(
            "SELECT deleted_through_message_id FROM user_chat_state WHERE user_id = 1 AND chat_id = 1"
        ).fetchone()
        self.assertEqual(state["deleted_through_message_id"], 2)
        number_offset = self.connection.execute(
            "SELECT message_number_offset FROM user_chat_state WHERE user_id = 1 AND chat_id = 1"
        ).fetchone()["message_number_offset"]
        self.assertEqual(number_offset, 2)
        columns = {row["name"] for row in self.connection.execute("PRAGMA table_info(reports)")}
        self.assertIn("recipient_id", columns)

    def test_legacy_report_ownership_is_backfilled_from_chat_recipient(self):
        legacy_path = os.path.join(self.temp_dir.name, "legacy.db")
        legacy = sqlite3.connect(legacy_path)
        legacy.executescript(
            """
            CREATE TABLE users (
                user_id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL
            );
            CREATE TABLE chats (
                chat_id INTEGER PRIMARY KEY, user1_id INTEGER NOT NULL,
                user2_id INTEGER NOT NULL
            );
            CREATE TABLE messages (
                message_id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL,
                sender_id INTEGER NOT NULL, message_text TEXT,
                attachment_type TEXT, attachment_path TEXT, url TEXT,
                sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE ai_analysis (
                analysis_id INTEGER PRIMARY KEY, message_id INTEGER NOT NULL,
                analysis_time TIMESTAMP, threat_category TEXT, risk_level TEXT,
                confidence REAL, explanation TEXT
            );
            CREATE TABLE reports (
                report_id INTEGER PRIMARY KEY, analysis_id INTEGER NOT NULL,
                sender_id INTEGER NOT NULL, sender_status TEXT,
                analysis_date TEXT, analysis_time TEXT, content_analyzed TEXT,
                threat_category TEXT, risk_level TEXT, evidence TEXT,
                explanation TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP NOT NULL
            );
            INSERT INTO users VALUES (1, 'Alice', 'alice', 'hash-a');
            INSERT INTO users VALUES (2, 'Bob', 'bob', 'hash-b');
            INSERT INTO chats VALUES (1, 1, 2);
            INSERT INTO messages (message_id, chat_id, sender_id, message_text)
                VALUES (1, 1, 1, 'legacy');
            INSERT INTO ai_analysis (analysis_id, message_id, explanation)
                VALUES (1, 1, 'legacy result');
            INSERT INTO reports
                (report_id, analysis_id, sender_id, sender_status, created_at, expires_at)
                VALUES (1, 1, 1, 'unknown_sender', '2026-01-01 00:00:00', '2099-01-01 00:00:00');
            INSERT INTO reports
                (report_id, analysis_id, sender_id, sender_status, created_at, expires_at)
                VALUES (7, 1, 1, 'unknown_sender', '2026-01-02 00:00:00', '2099-01-01 00:00:00');
            """
        )
        legacy.close()

        initialize_database(legacy_path)
        migrated = get_connection(legacy_path)
        self.assertEqual(
            migrated.execute(
                "SELECT recipient_id FROM ai_analysis WHERE analysis_id = 1"
            ).fetchone()["recipient_id"],
            2,
        )
        self.assertEqual(
            migrated.execute(
                "SELECT recipient_id FROM reports WHERE report_id = 1"
            ).fetchone()["recipient_id"],
            2,
        )
        report_sequences = [
            (row["report_id"], row["report_number"])
            for row in migrated.execute(
                "SELECT report_id, report_number FROM reports ORDER BY report_number"
            )
        ]
        self.assertEqual(report_sequences, [(1, 1), (7, 2)])
        migrated.close()


if __name__ == "__main__":
    unittest.main()
