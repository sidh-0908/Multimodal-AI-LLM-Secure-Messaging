"""Messaging workspace contracts use isolated SQLite data and no model calls."""
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import database, main
from backend.auth import create_access_token


class MessagingWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.previous_path = database.DATABASE_NAME
        self.folder = tempfile.TemporaryDirectory(prefix="securechat-workspace-")
        database.DATABASE_NAME = os.path.join(self.folder.name, "workspace.db")
        database.initialize_database()
        connection = database.get_connection()
        connection.executemany(
            "INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,'unused')",
            [(1, "Reader", "reader"), (2, "Peer", "peer"), (3, "Outside", "outside")],
        )
        connection.executemany(
            "INSERT INTO chats(chat_id,user1_id,user2_id) VALUES(?,?,?)",
            [(1, 1, 2), (2, 2, 3)],
        )
        connection.commit()
        connection.close()
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        database.DATABASE_NAME = self.previous_path
        self.folder.cleanup()

    @staticmethod
    def headers(user_id=1):
        return {"Authorization": "Bearer " + create_access_token(user_id)}

    def add_message(self, sender=2, chat=1, text="Incoming message", time="2026-10-24 09:00:00", filename=None, mime=None):
        connection = database.get_connection()
        number = connection.execute(
            "SELECT COALESCE(MAX(message_number),0)+1 FROM messages WHERE chat_id=?", (chat,),
        ).fetchone()[0]
        message_id = connection.execute(
            """INSERT INTO messages(chat_id,message_number,sender_id,message_text,sent_at,attachment_name,attachment_type,attachment_path)
               VALUES(?,?,?,?,?,?,?,?)""",
            (chat, number, sender, text, time, filename, mime, "/private/attachment.txt" if filename else None),
        ).lastrowid
        connection.commit()
        connection.close()
        return message_id

    def chats(self, user_id=1):
        response = self.client.get("/chats", headers=self.headers(user_id))
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["chats"]

    def test_incoming_preview_uses_peer_message_with_bounded_text_and_private_metadata(self):
        self.add_message(text="Earlier incoming")
        expected_id = self.add_message(text="Full incoming " * 100, filename="project.pdf", mime="application/pdf")
        self.add_message(sender=1, text="My later response", time="2026-10-24 10:00:00")
        self.add_message(sender=3, chat=2, text="Outside conversation")
        with patch.object(main, "run_security_analysis", side_effect=AssertionError("list reads must not analyze")), \
             patch.object(main, "_queue_received_message_analysis", side_effect=AssertionError("list reads must not queue")):
            for _ in range(2):
                rows = self.chats()
                self.assertEqual(len(rows), 1)
                row = rows[0]
                self.assertEqual(row["chat_id"], 1)
                self.assertIsNone(row["participant_name"])
                self.assertIsNone(row["participant_username"])
                self.assertEqual(row["last_message"], "My later response")
                self.assertEqual(row["latest_incoming"], {
                    "message_id": expected_id, "message_text": ("Full incoming " * 100)[:500],
                    "preview_truncated": True, "attachment_name": "project.pdf",
                    "attachment_type": "application/pdf", "sent_at": "2026-10-24 09:00:00",
                })
                self.assertNotIn("attachment_path", row["latest_incoming"])
                self.assertEqual(row["unread_count"], 2)
        self.assertEqual([row["chat_id"] for row in self.chats(3)], [2])
        connection = database.get_connection()
        for table in ("analysis_jobs", "ai_analysis", "reports"):
            self.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)
        connection.close()

    def test_clear_and_hide_watermarks_apply_to_incoming_preview_independently(self):
        self.add_message()
        self.add_message(sender=1, text="My reply")
        cleared = self.client.delete("/chats/1/messages", headers=self.headers())
        self.assertEqual(cleared.status_code, 200, cleared.text)
        self.assertIsNone(self.chats()[0]["latest_incoming"])
        self.add_message(sender=1, text="New outgoing", time="2026-10-24 11:00:00")
        self.assertIsNone(self.chats()[0]["latest_incoming"])
        new_id = self.add_message(text="New incoming", time="2026-10-24 11:00:00")
        self.assertEqual(self.chats()[0]["latest_incoming"]["message_id"], new_id)
        hidden = self.client.delete("/chats/1", headers=self.headers())
        self.assertEqual(hidden.status_code, 200, hidden.text)
        self.assertEqual(self.chats(), [])
        reappeared_id = self.add_message(text="After hide", time="2026-10-24 12:00:00")
        self.assertEqual(self.chats()[0]["latest_incoming"]["message_id"], reappeared_id)
        peer_row = next(row for row in self.chats(2) if row["chat_id"] == 1)
        self.assertEqual(peer_row["latest_incoming"]["message_text"], "New outgoing")

    def test_contacts_expose_real_saved_at_and_mutations_reclassify_only_the_owner(self):
        for target in (2, 3):
            response = self.client.post("/contacts/add", headers=self.headers(), json={"user_id": 1, "contact_user_id": target})
            self.assertEqual(response.status_code, 200, response.text)
        connection = database.get_connection()
        connection.execute("UPDATE contacts SET saved_at='2026-10-23 13:00:00' WHERE contact_user_id=2")
        connection.execute("UPDATE contacts SET saved_at='2026-10-24 13:00:00' WHERE contact_user_id=3")
        connection.commit()
        connection.close()
        contacts = self.client.get("/contacts/1", headers=self.headers()).json()["contacts"]
        self.assertEqual([row["user_id"] for row in contacts], [3, 2])
        self.assertEqual(contacts[0]["saved_at"], "2026-10-24 13:00:00")
        self.assertEqual(self.chats()[0]["classification"], "saved_contact")
        peer_row = next(row for row in self.chats(2) if row["chat_id"] == 1)
        self.assertEqual(peer_row["classification"], "unknown_sender")
        removed = self.client.request("DELETE", "/contacts/remove", headers=self.headers(), json={"user_id": 1, "contact_user_id": 2})
        self.assertEqual(removed.status_code, 200, removed.text)
        self.assertEqual(self.chats()[0]["classification"], "unknown_sender")

    def test_duplicate_add_requests_are_serialized_and_bad_contact_ids_are_validated(self):
        def add():
            return self.client.post("/contacts/add", headers=self.headers(), json={"user_id": 1, "contact_user_id": 2}).status_code
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _: add(), range(2))), [200, 400])
        for bad_id in (0, -1, 10 ** 100):
            response = self.client.post("/contacts/add", headers=self.headers(), json={"user_id": 1, "contact_user_id": bad_id})
            self.assertEqual(response.status_code, 422, response.text)
        missing = self.client.post("/contacts/add", headers=self.headers(), json={"user_id": 1, "contact_user_id": 9999})
        self.assertEqual(missing.status_code, 404)
        forged = self.client.post("/contacts/add", headers=self.headers(), json={"user_id": 3, "contact_user_id": 2})
        self.assertEqual(forged.status_code, 403)
        self.assertEqual(self.client.get("/contacts/1", headers=self.headers(3)).status_code, 403)
        connection = database.get_connection()
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM contacts WHERE user_id=1 AND contact_user_id=2").fetchone()[0], 1)
        connection.close()

    def test_timestamp_preview_lookup_uses_the_chat_timestamp_index(self):
        expected_id = self.add_message(text="Latest by timestamp", time="2026-10-24 12:00:00")
        self.add_message(text="Imported older timestamp", time="2026-10-24 09:00:00")
        statements = []

        def traced_connection():
            connection = database.get_connection()
            connection.set_trace_callback(statements.append)
            return connection

        # Inspect the actual route query so a standalone optimized query cannot
        # hide a planner regression in conversation previews.
        with patch.object(main, "get_connection", side_effect=traced_connection):
            row = self.chats()[0]
        self.assertEqual(row["latest_incoming"]["message_id"], expected_id)
        self.assertEqual(row["last_message"], "Latest by timestamp")
        queries = [sql for sql in statements if "AS incoming_message_id" in sql]
        self.assertEqual(len(queries), 1)
        connection = database.get_connection()
        try:
            details = [row["detail"] for row in connection.execute("EXPLAIN QUERY PLAN " + queries[0])]
        finally:
            # SQLite context managers only commit/rollback; close explicitly so
            # a failed assertion cannot leave Windows holding the temporary DB.
            connection.close()
        self.assertEqual(sum("idx_messages_chat_sent" in detail for detail in details), 4, details)
        # Only the outer ordering of conversations needs a sort. All four
        # timestamp-ordered message subqueries use the matching index directly.
        self.assertEqual(sum("TEMP B-TREE" in detail for detail in details), 1, details)

        self.assertEqual(self.client.delete("/chats/1/messages", headers=self.headers()).status_code, 200)
        visible_id = self.add_message(text="Visible after clear", time="2026-10-24 08:00:00")
        self.assertEqual(self.chats()[0]["latest_incoming"]["message_id"], visible_id)


if __name__ == "__main__":
    unittest.main()
