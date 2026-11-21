"""Upload policy and authenticated transfers use isolated data, without inference."""
import asyncio
import io
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException, UploadFile
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

from backend import database, main
from backend.auth import create_access_token


class AttachmentPolicyTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="securechat-upload-policy-")
        self.database_patch = patch.object(database, "DATABASE_NAME", os.path.join(self.folder.name, "test.db"))
        self.files_patch = patch.object(main, "FILES_DIR", os.path.join(self.folder.name, "files"))
        self.worker_patch = patch.object(main, "_analysis_worker_ready", False)
        self.database_patch.start()
        self.files_patch.start()
        self.worker_patch.start()
        os.makedirs(main.FILES_DIR)
        database.initialize_database()
        connection = database.get_connection()
        try:
            connection.executemany(
                "INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,'unused')",
                [(1, "Sender", "sender"), (2, "Receiver", "receiver"), (3, "Outside", "outside")],
            )
            connection.execute("INSERT INTO chats(chat_id,user1_id,user2_id) VALUES(1,1,2)")
            connection.commit()
        finally:
            connection.close()
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        self.worker_patch.stop()
        self.files_patch.stop()
        self.database_patch.stop()
        self.folder.cleanup()

    @staticmethod
    def headers(user_id=1):
        return {"Authorization": f"Bearer {create_access_token(user_id)}"}

    def upload(self, route, name, payload, media_type):
        data = {"chat_id": 1, "sender_id": 1, "recipient_id": 2} if route != "/upload" else {}
        return self.client.post(route, headers=self.headers(), data=data, files={"file": (name, payload, media_type)})

    def assert_no_uploads(self):
        self.assertEqual(os.listdir(main.FILES_DIR), [])
        connection = database.get_connection()
        try:
            for table in ("messages", "uploaded_files", "analysis_jobs"):
                self.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)
        finally:
            connection.close()

    def test_advertised_configured_limit_is_enforced_by_both_upload_routes(self):
        with patch.object(main, "MAX_PRIMARY_FILE_BYTES", 8), patch.object(
            main, "check_local_model_availability", side_effect=AssertionError("Upload configuration must not query the model")
        ):
            response = self.client.get("/settings/application", headers=self.headers())
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["max_upload_bytes"], 8)
            for route in ("/upload", "/messages/send-attachment"):
                with self.subTest(route=route):
                    rejected = self.upload(route, "too-large.txt", b"123456789", "text/plain")
                    self.assertEqual(rejected.status_code, 413, rejected.text)
        self.assert_no_uploads()

    def test_invalid_filename_and_media_type_are_rejected_without_persistence(self):
        for route in ("/upload", "/messages/send-attachment"):
            for name, media_type in (("   ", "text/plain"), ("valid.txt", "not-a-media-type")):
                with self.subTest(route=route, name=name, media_type=media_type):
                    rejected = self.upload(route, name, b"fixture", media_type)
                    self.assertEqual(rejected.status_code, 400, rejected.text)
        self.assert_no_uploads()

    def test_stream_limit_cleans_up_partial_file_without_declared_size(self):
        path = os.path.join(main.FILES_DIR, "partial.txt")
        upload = UploadFile(file=io.BytesIO(b"123456789"), filename="valid.txt", headers=Headers({"content-type": "text/plain"}))
        with patch.object(main, "MAX_PRIMARY_FILE_BYTES", 8), self.assertRaises(HTTPException) as failure:
            asyncio.run(main.save_upload_with_limit(upload, path))
        self.assertEqual(failure.exception.status_code, 413)
        self.assertFalse(os.path.exists(path))

    def test_unknown_file_format_is_preserved_and_download_requires_participation(self):
        payload = b"static fixture in an unrecognized format"
        response = self.upload("/messages/send-attachment", "fixture.custom", payload, "application/x-custom")
        self.assertEqual(response.status_code, 200, response.text)
        route = f"/attachments/{response.json()['stored_filename']}"
        for user_id in (1, 2):
            downloaded = self.client.get(route, headers=self.headers(user_id))
            self.assertEqual(downloaded.status_code, 200, downloaded.text)
            self.assertEqual(downloaded.content, payload)
            self.assertEqual(downloaded.headers["content-type"], "application/octet-stream")
        self.assertEqual(self.client.get(route, headers=self.headers(3)).status_code, 404)
        self.assertEqual(self.client.get(route).status_code, 401)


if __name__ == "__main__":
    unittest.main()
