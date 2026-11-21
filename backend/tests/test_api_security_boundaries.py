"""Real FastAPI/SQLite security boundaries on an isolated database; no inference."""
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

from fastapi.testclient import TestClient
from fastapi.routing import APIWebSocketRoute
from starlette.websockets import WebSocketDisconnect

from backend import database, main
from backend.auth import create_access_token


class ApiSecurityBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="securechat-security-boundaries-")
        self.database_patch = patch.object(database, "DATABASE_NAME", os.path.join(self.folder.name, "test.db"))
        self.worker_patch = patch.object(main, "_analysis_worker_ready", False)
        self.database_patch.start()
        self.worker_patch.start()
        database.initialize_database()
        connection = database.get_connection()
        with connection:
            connection.executemany(
                "INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,'unused')",
                [(1, "Owner", "boundary-owner"), (2, "Peer", "boundary-peer"), (3, "Outside", "boundary-outside")],
            )
            connection.execute("INSERT INTO chats(chat_id,user1_id,user2_id) VALUES(1,1,2)")
        connection.close()
        self.client = TestClient(main.app, raise_server_exceptions=False)
        self.headers = {"Authorization": "Bearer " + create_access_token(1)}

    def tearDown(self):
        self.client.close()
        self.worker_patch.stop()
        self.database_patch.stop()
        self.folder.cleanup()

    def test_every_private_route_rejects_missing_or_invalid_authentication(self):
        public_routes = {"/", "/health", "/register", "/login", "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}
        tested = set()
        for route in main.app.routes:
            if route.path in public_routes:
                continue
            path = route.path
            for name in ("user_id", "chat_id", "report_id", "message_id"):
                path = path.replace("{" + name + "}", "1")
            path = path.replace("{request_id}", "invalid").replace("{stored_filename}", "invalid.txt")
            if isinstance(route, APIWebSocketRoute):
                for authentication in ({"type": "authenticate"},
                                       {"type": "authenticate", "token": "invalid-token"}):
                    with self.subTest(method="WEBSOCKET", path=path, authentication=authentication):
                        with self.client.websocket_connect(path) as socket:
                            socket.send_json(authentication)
                            with self.assertRaises(WebSocketDisconnect) as rejected:
                                socket.receive_json()
                            self.assertEqual(rejected.exception.code, 4401)
                tested.add(("WEBSOCKET", route.path))
                continue
            for method in route.methods - {"HEAD", "OPTIONS"}:
                for authorization in ({}, {"Authorization": "Bearer invalid-token"}):
                    with self.subTest(method=method, path=path, headers=authorization):
                        response = self.client.request(method, path, headers=authorization)
                        self.assertEqual(response.status_code, 401, response.text)
                tested.add((method, route.path))
        self.assertGreaterEqual(len(tested), 25)

    def test_oversized_identifiers_are_validation_errors_instead_of_database_500s(self):
        huge = 2 ** 80
        cases = [
            ("GET", f"/chats/{huge}?user_id=1", {}),
            ("GET", f"/messages/{huge}", {}),
            ("GET", f"/chats/{huge}/analysis-jobs", {}),
            ("POST", f"/chats/{huge}/read", {}),
            ("DELETE", f"/chats/{huge}/messages", {}),
            ("DELETE", f"/chats/{huge}", {}),
            ("DELETE", f"/reports/{huge}", {}),
            ("POST", f"/messages/{huge}/analysis/refresh", {}),
            ("POST", "/chats/create", {"json": {"user1_id": 1, "user2_id": huge}}),
            ("POST", "/messages/send", {"json": {"chat_id": huge, "sender_id": 1, "recipient_id": 2, "message_text": "synthetic"}}),
            ("POST", "/messages/send", {"json": {"chat_id": 1, "sender_id": 1, "recipient_id": huge, "message_text": "synthetic"}}),
            ("POST", "/chats/1/read", {"json": {"through_message_id": huge}}),
            ("POST", "/messages/send-attachment", {"data": {"chat_id": huge, "sender_id": 1, "recipient_id": 2}, "files": {"file": ("synthetic.txt", b"synthetic", "text/plain")}}),
        ]
        for method, path, arguments in cases:
            with self.subTest(method=method, path=path, arguments=arguments):
                response = self.client.request(method, path, headers=self.headers, **arguments)
                self.assertEqual(response.status_code, 422, response.text)

    def test_sql_injection_and_path_traversal_do_not_cross_account_or_file_boundaries(self):
        injected = self.client.post("/login", json={"username": "' OR 1=1 --", "password": "synthetic-password"})
        self.assertEqual(injected.status_code, 401, injected.text)
        self.assertEqual(self.client.get("/contacts/2", headers=self.headers).status_code, 403)
        outside_headers = {"Authorization": "Bearer " + create_access_token(3)}
        for path in ("/messages/1", "/chats/1?user_id=3", "/chats/1/analysis-jobs"):
            self.assertEqual(self.client.get(path, headers=outside_headers).status_code, 403)
        for name in ("..%5C..%5Cdatabase%5Csecure_messaging.db", "%2E%2E%2Fdatabase%2Fsecure_messaging.db", "C:%5CWindows%5Cwin.ini"):
            with self.subTest(name=name):
                self.assertEqual(self.client.get("/attachments/" + name, headers=self.headers).status_code, 404)
        connection = database.get_connection()
        try:
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM users").fetchone()[0], 3)
        finally:
            connection.close()

    def test_concurrent_registration_returns_one_account_and_duplicate_errors(self):
        barrier = Barrier(4)

        def register(_):
            barrier.wait(timeout=10)
            return self.client.post("/register", json={
                "name": "Synthetic concurrent account", "username": "concurrent-registration",
                "password": "synthetic-password-only",
            })

        with ThreadPoolExecutor(max_workers=4) as executor:
            responses = list(executor.map(register, range(4)))
        self.assertEqual(sorted(response.status_code for response in responses), [200, 400, 400, 400],
                         [response.text for response in responses])
        connection = database.get_connection()
        try:
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM users WHERE username='concurrent-registration'"
            ).fetchone()[0], 1)
        finally:
            connection.close()

    def test_concurrent_chat_creation_has_one_conversation_per_pair(self):
        barrier = Barrier(8)

        def create(index):
            barrier.wait(timeout=10)
            user1, user2 = (1, 3) if index % 2 else (3, 1)
            headers = {"Authorization": "Bearer " + create_access_token(user1)}
            return self.client.post("/chats/create", headers=headers,
                                    json={"user1_id": user1, "user2_id": user2})

        with ThreadPoolExecutor(max_workers=8) as executor:
            responses = list(executor.map(create, range(8)))
        for response in responses:
            self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(len({response.json()["chat_id"] for response in responses}), 1)
        connection = database.get_connection()
        try:
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM chats WHERE (user1_id=1 AND user2_id=3) OR (user1_id=3 AND user2_id=1)"
            ).fetchone()[0], 1)
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
