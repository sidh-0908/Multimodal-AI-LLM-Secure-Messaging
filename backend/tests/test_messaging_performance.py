"""Real persisted paging, account-scoped sockets, and SQLite concurrency."""
import json
import http.client
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend import database
from backend import auth
from backend import main
from backend.realtime import RealtimeHub, hub


class MessagingPerformanceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-message-perf-")
        self.previous_database = database.DATABASE_NAME
        database.DATABASE_NAME = str(Path(self.directory.name, "test.db"))
        database.initialize_database()
        self.connection = database.get_connection()
        self.connection.executemany(
            "INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,?)",
            [(index, f"Fixture {index}", f"fixture-{index}", "unused") for index in (1, 2, 3)],
        )
        self.connection.executemany("INSERT INTO chats(chat_id,user1_id,user2_id) VALUES(?,?,?)",
                                    [(1, 1, 2), (2, 1, 3)])
        self.connection.commit()
        self.tokens = {user: auth.create_access_token(user) for user in (1, 2, 3)}
        self.client = TestClient(main.app)
        self.schedule = patch.object(main, "_schedule_analysis_job")
        self.schedule.start()
        self.original_connection_count = hub.connection_count

    def tearDown(self):
        self.schedule.stop()
        self.client.close()
        self.connection.close()
        database.DATABASE_NAME = self.previous_database
        self.directory.cleanup()
        self.assertEqual(hub.connection_count, self.original_connection_count)

    def headers(self, user=2):
        return {"Authorization": f"Bearer {self.tokens[user]}"}

    def seed(self, total=320):
        self.connection.executemany(
            """INSERT INTO messages(chat_id,message_number,sender_id,message_text,sent_at)
               VALUES(1,?,1,?,'2026-01-01 12:00:00')""",
            [(number, f"message {number}") for number in range(1, total + 1)],
        )
        self.connection.commit()

    def send(self, text="Real persisted message", key=None):
        response = self.client.post("/messages/send", headers=self.headers(1), json={
            "chat_id": 1, "sender_id": 1, "recipient_id": 2,
            "message_text": text, "client_message_id": key,
        })
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def authenticate(self, socket, user):
        socket.send_json({"type": "authenticate", "token": self.tokens[user]})
        self.assertEqual(socket.receive_json(), {"type": "ready"})

    def test_recent_and_older_pages_recover_all_messages_once_in_chronological_order(self):
        self.seed()
        response = self.client.get("/messages/1?limit=50", headers=self.headers())
        self.assertEqual(response.status_code, 200, response.text)
        page = response.json()
        self.assertEqual([row["message_id"] for row in page["messages"]], list(range(271, 321)))
        self.assertTrue(page["has_more"])
        self.assertEqual(page["latest_message_id"], 320)
        collected = page["messages"]
        while page["has_more"]:
            page = self.client.get("/messages/1", params={"limit": 50,
                "before_message_id": page["next_before_message_id"]}, headers=self.headers()).json()
            collected = page["messages"] + collected
        self.assertEqual([row["message_id"] for row in collected], list(range(1, 321)))
        legacy = self.client.get("/messages/1", headers=self.headers()).json()
        self.assertEqual(len(legacy["messages"]), 320)

    def test_older_page_cursor_preserves_timestamp_order_for_imported_history(self):
        self.seed(3)
        self.connection.execute("UPDATE messages SET sent_at='2025-01-01 12:00:00' WHERE message_id=3")
        self.connection.commit()
        page = self.client.get("/messages/1?limit=2", headers=self.headers()).json()
        self.assertEqual([row["message_id"] for row in page["messages"]], [1, 2])
        older = self.client.get("/messages/1?limit=2&before_message_id=1", headers=self.headers()).json()
        self.assertEqual([row["message_id"] for row in older["messages"]], [3])

    def test_delta_pages_and_visibility_watermark_do_not_restore_cleared_history(self):
        self.seed(120)
        page = self.client.get("/messages/1?limit=50&after_message_id=50", headers=self.headers()).json()
        self.assertEqual([row["message_id"] for row in page["messages"]], list(range(51, 101)))
        self.assertTrue(page["has_more"])
        self.assertEqual(page["latest_message_id"], 100)
        self.client.delete("/chats/1/messages", headers=self.headers())
        page = self.client.get("/messages/1?limit=50&after_message_id=50", headers=self.headers()).json()
        self.assertEqual(page["messages"], [])
        self.assertEqual(page["cleared_before_message_id"], 120)
        sender_page = self.client.get("/messages/1?limit=50", headers=self.headers(1)).json()
        self.assertEqual(len(sender_page["messages"]), 50)
        self.assertEqual(sender_page["cleared_before_message_id"], 0)

    def test_zero_delta_cursor_receives_first_message_from_an_empty_conversation(self):
        response = self.client.get("/messages/1?limit=50&after_message_id=0", headers=self.headers())
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["messages"], [])
        self.assertIsNone(response.json()["latest_message_id"])
        sent = self.send("First message after opening an empty conversation")
        self.assertEqual(sent["message_id"], 1)
        response = self.client.get("/messages/1?limit=50&after_message_id=0", headers=self.headers())
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual([row["message_id"] for row in response.json()["messages"]], [sent["message_id"]])
        self.assertEqual(response.json()["latest_message_id"], sent["message_id"])

    def test_literal_search_reaches_older_history_and_attachment_names(self):
        self.seed(150)
        self.connection.execute("UPDATE messages SET message_text='Find 50%_\\ special' WHERE message_id=1")
        self.connection.execute("UPDATE messages SET attachment_name='ANNUAL_minutes.docx' WHERE message_id=2")
        self.connection.execute("UPDATE messages SET message_text='MEETING Δ ΑΡΧΕΙΟ résumé' WHERE message_id=4")
        self.connection.commit()
        for search, expected in (("50%_\\", [1]), ("annual_MINUTES", [2]), ("message 3", list(range(3, 4)) + list(range(30, 40))), ("δ αρχειο", [4]), ("RÉSUMÉ", [4])):
            page = self.client.get("/messages/1", params={"limit": 50, "search": search}, headers=self.headers()).json()
            self.assertEqual([row["message_id"] for row in page["messages"]], expected)

    def test_paging_validates_bounds_cursors_and_user_isolation(self):
        self.seed(2)
        for query in ("limit=0", "limit=201", "after_message_id=-1", "after_message_id=" + str(2 ** 80),
                      "before_message_id=0", "search=" + "x" * 501):
            response = self.client.get("/messages/1?" + query, headers=self.headers())
            self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(self.client.get("/messages/1?before_message_id=99", headers=self.headers()).status_code, 400)
        self.assertEqual(self.client.get("/messages/1?before_message_id=1&after_message_id=2", headers=self.headers()).status_code, 400)
        self.assertEqual(self.client.get("/messages/1?limit=50", headers=self.headers(3)).status_code, 403)
        self.assertEqual(self.client.get("/messages/1?limit=50").status_code, 401)

    def test_incoming_page_uses_constant_connections_and_hides_receiver_analysis(self):
        self.seed()
        with patch.object(main, "get_connection", wraps=database.get_connection) as connections:
            response = self.client.get("/messages/1?limit=50", headers=self.headers())
        self.assertEqual(response.status_code, 200, response.text)
        self.assertLessEqual(connections.call_count, 2)
        self.assertTrue(all(row["sender_status"] == "unknown_sender" and row["sender_username"] is None
                            for row in response.json()["messages"]))

    def test_wal_read_transaction_does_not_block_send_and_cursor_index_avoids_sort(self):
        self.seed()
        self.assertEqual(self.connection.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.connection.execute("BEGIN")
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 320)
        self.send()
        # Existing readers retain their consistent snapshot while the new row commits.
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 320)
        self.connection.rollback()
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 321)
        plan = " ".join(row[3] for row in self.connection.execute("EXPLAIN QUERY PLAN SELECT message_id FROM messages WHERE chat_id=1 AND message_id>0 ORDER BY message_id DESC LIMIT 51"))
        self.assertIn("idx_messages_chat_id_cursor", plan)
        self.assertNotIn("TEMP B-TREE", plan)
        number_plan = " ".join(row[3] for row in self.connection.execute("EXPLAIN QUERY PLAN SELECT MAX(message_number) FROM messages WHERE chat_id=1 AND message_number>0"))
        self.assertIn("idx_messages_chat_message_number", number_plan)

    def test_socket_authentication_delivery_idempotency_and_account_isolation(self):
        with self.client.websocket_connect("/ws/messages") as receiver, self.client.websocket_connect("/ws/messages") as sender, self.client.websocket_connect("/ws/messages") as outsider:
            self.authenticate(receiver, 2)
            self.authenticate(sender, 1)
            self.authenticate(outsider, 3)
            key = str(uuid.uuid4())
            sent = self.send(key=key)
            event = receiver.receive_json()
            self.assertEqual(event["type"], "message.created")
            self.assertEqual(event["message_id"], sent["message_id"])
            self.assertEqual(sender.receive_json(), event)
            self.assertNotIn("message_text", event)
            duplicate = self.send(key=key)
            self.assertEqual(duplicate["message_id"], sent["message_id"])
            for socket in (receiver, sender, outsider):
                socket.send_json({"type": "ping"})
                self.assertEqual(socket.receive_json(), {"type": "pong"})

    def test_invalid_and_expired_socket_tokens_are_rejected(self):
        expired = auth.jwt.encode({"sub": "1", "exp": 1}, auth.SECRET_KEY, algorithm=auth.ALGORITHM)
        for frame in ({"type": "authenticate", "token": "invalid"}, {"type": "authenticate", "token": expired}, {"type": "ping"}, ["bad frame"]):
            with self.subTest(frame=frame), self.client.websocket_connect("/ws/messages") as socket:
                socket.send_json(frame)
                with self.assertRaises(WebSocketDisconnect) as caught:
                    socket.receive_json()
                self.assertEqual(caught.exception.code, 4401)

    def test_reconnect_catches_up_committed_messages_and_read_events_are_private(self):
        with self.client.websocket_connect("/ws/messages") as receiver:
            self.authenticate(receiver, 2)
            first = self.send()
            self.assertEqual(receiver.receive_json()["message_id"], first["message_id"])
        second = self.send("While offline")
        with self.client.websocket_connect("/ws/messages") as receiver, self.client.websocket_connect("/ws/messages") as sender:
            self.authenticate(receiver, 2)
            self.authenticate(sender, 1)
            page = self.client.get(f"/messages/1?limit=50&after_message_id={first['message_id']}", headers=self.headers()).json()
            self.assertEqual([item["message_id"] for item in page["messages"]], [second["message_id"]])
            read = self.client.post("/chats/1/read", headers=self.headers(), json={"through_message_id": second["message_id"]})
            self.assertEqual(read.status_code, 200, read.text)
            self.assertEqual(receiver.receive_json(), {"type": "chat.read", "chat_id": 1, "message_id": second["message_id"]})
            sender.send_json({"type": "ping"})
            self.assertEqual(sender.receive_json(), {"type": "pong"})

    def test_analysis_progress_invalidation_is_recipient_only(self):
        sent = self.send()
        job_id = self.connection.execute("SELECT job_id FROM analysis_jobs WHERE message_id=?", (sent["message_id"],)).fetchone()[0]
        with self.client.websocket_connect("/ws/messages") as receiver, self.client.websocket_connect("/ws/messages") as sender:
            self.authenticate(receiver, 2)
            self.authenticate(sender, 1)
            main._update_persistent_analysis_job(job_id, status="running")
            event = receiver.receive_json()
            self.assertEqual(event, {"type": "analysis.updated", "chat_id": 1, "message_id": sent["message_id"], "status": "running"})
            sender.send_json({"type": "ping"})
            self.assertEqual(sender.receive_json(), {"type": "pong"})

    def test_bounded_job_snapshot_keeps_older_active_jobs(self):
        self.seed(310)
        self.connection.executemany(
            "INSERT INTO analysis_jobs(job_id,message_id,recipient_id,status) VALUES(?,?,2,?)",
            [(f"fixture-{number}", number, "running" if number == 1 else "completed")
             for number in range(1, 311)],
        )
        self.connection.commit()
        response = self.client.get("/chats/1/analysis-jobs?limit=200", headers=self.headers())
        self.assertEqual(response.status_code, 200, response.text)
        jobs = response.json()["jobs"]
        self.assertEqual([job["message_id"] for job in jobs], [1] + list(range(111, 311)))
        self.assertEqual(response.json()["status"], "running")
        legacy = self.client.get("/chats/1/analysis-jobs", headers=self.headers()).json()
        self.assertEqual(len(legacy["jobs"]), 310)

    def test_actual_uvicorn_wsproto_transport_delivers_committed_http_message(self):
        # TestClient alone cannot catch a missing server WebSocket transport.
        import uvicorn
        from wsproto import WSConnection
        from wsproto.connection import ConnectionType
        from wsproto.events import Request, AcceptConnection, TextMessage

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(main.app, host="127.0.0.1", port=port,
            lifespan="off", ws="wsproto", access_log=False, log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(server.started)
            with socket.create_connection(("127.0.0.1", port), timeout=3) as stream:
                ws = WSConnection(ConnectionType.CLIENT)
                stream.sendall(ws.send(Request(host=f"127.0.0.1:{port}", target="/ws/messages")))
                while True:
                    ws.receive_data(stream.recv(8192))
                    if any(isinstance(event, AcceptConnection) for event in ws.events()):
                        break

                def receive_json():
                    text = ""
                    while True:
                        ws.receive_data(stream.recv(8192))
                        for event in ws.events():
                            if isinstance(event, TextMessage):
                                text += event.data
                                if event.message_finished:
                                    return json.loads(text)

                stream.sendall(ws.send(TextMessage(data=json.dumps({"type": "authenticate", "token": self.tokens[2]}))))
                self.assertEqual(receive_json(), {"type": "ready"})
                request = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    request.request("POST", "/messages/send", json.dumps({"chat_id": 1, "sender_id": 1,
                        "recipient_id": 2, "message_text": "Real HTTP plus WebSocket transport"}),
                        {"Authorization": f"Bearer {self.tokens[1]}", "Content-Type": "application/json"})
                    response = request.getresponse()
                    payload = json.loads(response.read())
                    self.assertEqual(response.status, 200, payload)
                    event = receive_json()
                    self.assertEqual(event["type"], "message.created")
                    self.assertEqual(event["message_id"], payload["message_id"])
                finally:
                    request.close()
        finally:
            server.should_exit = True
            thread.join(timeout=5)
            listener.close()
        self.assertFalse(thread.is_alive())


class LocalSigningKeyTests(unittest.TestCase):
    def test_default_key_survives_independent_process_restart_and_environment_override(self):
        with tempfile.TemporaryDirectory(prefix="securechat-key-test-") as directory:
            environment = dict(os.environ)
            environment.pop("SECURE_MESSAGING_SECRET_KEY", None)
            environment["SECURECHAT_SECRET_KEY_FILE"] = str(Path(directory, "private", "jwt.key"))
            issue = "from backend.auth import create_access_token; print(create_access_token(99))"
            token = subprocess.check_output([sys.executable, "-c", issue], env=environment, text=True).strip()
            verify = "import sys; from backend.auth import SECRET_KEY, ALGORITHM, jwt; print(jwt.decode(sys.stdin.read().strip(),SECRET_KEY,algorithms=[ALGORITHM])['sub'])"
            result = subprocess.check_output([sys.executable, "-c", verify], input=token,
                                             env=environment, text=True).strip()
            self.assertEqual(result, "99")
            # An explicit deployment secret does not create or read a local key.
            environment["SECURE_MESSAGING_SECRET_KEY"] = "synthetic-explicit-test-key-for-environment-override"
            environment["SECURECHAT_SECRET_KEY_FILE"] = str(Path(directory, "unused.key"))
            code = "import os; from backend.auth import SECRET_KEY; print(SECRET_KEY==os.environ['SECURE_MESSAGING_SECRET_KEY'])"
            self.assertEqual(subprocess.check_output([sys.executable, "-c", code], env=environment, text=True).strip(), "True")
            self.assertFalse(Path(environment["SECURECHAT_SECRET_KEY_FILE"]).exists())

    def test_concurrent_initialization_chooses_one_secret_without_rotation(self):
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory(prefix="securechat-key-race-") as directory:
            path = Path(directory, "private", "jwt.key")
            with ThreadPoolExecutor(max_workers=8) as pool:
                keys = list(pool.map(lambda _: auth._load_or_create_secret(path), range(32)))
            self.assertEqual(len(set(keys)), 1)
            self.assertGreaterEqual(len(keys[0]), 32)


class RealtimeQueueTests(unittest.IsolatedAsyncioTestCase):
    async def test_slow_socket_has_bounded_queue_and_requires_resync(self):
        hub = RealtimeHub()
        subscription = hub.subscribe(1)
        for index in range(257):
            hub._enqueue(subscription, {"type": "message.created", "message_id": index})
        self.assertLessEqual(subscription.queue.qsize(), 256)
        self.assertEqual(await subscription.queue.get(), {"type": "resync.required"})
        hub.unsubscribe(subscription)
        self.assertEqual(hub.connection_count, 0)


if __name__ == "__main__":
    unittest.main()
