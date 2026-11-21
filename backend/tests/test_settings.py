import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import database, main
from backend.auth import create_access_token, hash_password


class SettingsApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-settings-tests-")
        self.database_path = os.path.join(self.temp_dir.name, "settings.db")
        self.database_patch = patch.object(database, "DATABASE_NAME", self.database_path)
        self.database_patch.start()
        database.initialize_database()
        self.connection = database.get_connection()
        self.connection.executemany(
            "INSERT INTO users (user_id, name, username, password_hash) VALUES (?, ?, ?, ?)",
            [(1, "Settings owner", "settings-owner", "fixture-hash"),
             (2, "Other owner", "settings-other", "other-fixture-hash")],
        )
        self.connection.commit()
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        self.connection.close()
        self.database_patch.stop()
        self.temp_dir.cleanup()

    @staticmethod
    def headers(user_id=1):
        return {"Authorization": f"Bearer {create_access_token(user_id)}"}

    def test_defaults_and_all_settings_operations_require_authentication(self):
        for path in ("/settings/security", "/settings/application"):
            self.assertEqual(self.client.get(path).status_code, 401)
        self.assertEqual(self.client.patch("/settings/security", json={"dark_mode_enabled": False}).status_code, 401)
        response = self.client.get("/settings/security", headers=self.headers())
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()["dark_mode_enabled"])
        self.assertTrue(response.json()["ai_protection_enabled"])
        self.assertFalse(response.json()["saved_contact_analysis_enabled"])
        self.assertFalse(response.json()["saved_contact_analysis_supported"])

    def test_theme_persists_per_account_and_security_updates_preserve_it(self):
        response = self.client.patch("/settings/security", headers=self.headers(), json={"dark_mode_enabled": False})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()["dark_mode_enabled"])
        response = self.client.patch("/settings/security", headers=self.headers(), json={"security_notifications_enabled": False})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()["dark_mode_enabled"])
        self.assertFalse(response.json()["security_notifications_enabled"])
        persisted = self.connection.execute("SELECT * FROM user_security_settings WHERE user_id = 1").fetchone()
        self.assertEqual(persisted["dark_mode_enabled"], 0)
        self.assertEqual(persisted["security_notifications_enabled"], 0)
        self.assertFalse(self.client.get("/settings/security", headers=self.headers()).json()["dark_mode_enabled"])
        self.assertTrue(self.client.get("/settings/security", headers=self.headers(2)).json()["dark_mode_enabled"])

    def test_setting_types_and_cross_account_identifiers_are_rejected(self):
        for payload in ({"dark_mode_enabled": "false"}, {"dark_mode_enabled": 0},
                        {"user_id": 2, "dark_mode_enabled": False}, {"saved_contact_analysis_enabled": True}):
            with self.subTest(payload=payload):
                response = self.client.patch("/settings/security", headers=self.headers(), json=payload)
                self.assertEqual(response.status_code, 422, response.text)
        self.assertTrue(self.client.get("/settings/security", headers=self.headers(2)).json()["dark_mode_enabled"])

    def test_concurrent_partial_updates_do_not_overwrite_other_preferences(self):
        start = Barrier(3)

        # Do not enter TestClient as a context: that would launch background
        # analysis workers and retention tasks unrelated to these requests.
        def isolated_update(payload):
            start.wait(timeout=5)
            client = TestClient(main.app)
            try:
                return client.patch("/settings/security", headers=self.headers(), json=payload)
            finally:
                client.close()

        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = [executor.submit(isolated_update, payload) for payload in (
                {"dark_mode_enabled": False},
                {"security_notifications_enabled": False},
                {"unknown_sender_scanning_enabled": False},
            )]
            for future in futures:
                response = future.result(timeout=15)
                self.assertEqual(response.status_code, 200, response.text)
        settings = self.client.get("/settings/security", headers=self.headers()).json()
        self.assertFalse(settings["dark_mode_enabled"])
        self.assertFalse(settings["security_notifications_enabled"])
        self.assertFalse(settings["unknown_sender_scanning_enabled"])
        self.assertTrue(settings["ai_protection_enabled"])

    def test_application_metadata_uses_configured_model_without_health_or_inference(self):
        with (
            patch.object(main, "MODEL_NAME", "configured-model:custom"),
            patch.object(main, "check_local_model_availability", side_effect=AssertionError("metadata must not query Ollama")),
            patch.object(main, "run_security_analysis", side_effect=AssertionError("metadata must not run analysis")),
        ):
            response = self.client.get("/settings/application", headers=self.headers())
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {
            "application": "SecureChat AI",
            "project": main.app.title,
            "version": main.app.version,
            "model": "configured-model:custom",
            "runtime": "Ollama",
            "ai_type": "Local / Open-Source",
            "project_type": "B.Tech CSE (AIML) Research",
            "max_upload_bytes": main.MAX_PRIMARY_FILE_BYTES,
            "analysis_request_timeout_seconds": max(main.PRIORITY_BUDGET_SECONDS, main.NON_PRIORITY_BUDGET_SECONDS) + 30,
        })

    def test_account_deletion_requires_own_password_revokes_token_and_removes_only_own_preferences(self):
        owner_password = "temporary-settings-owner-password"
        other_password = "temporary-settings-other-password"
        self.connection.executemany("UPDATE users SET password_hash = ? WHERE user_id = ?", [
            (hash_password(owner_password), 1), (hash_password(other_password), 2),
        ])
        self.connection.commit()
        for user_id in (1, 2):
            self.client.patch("/settings/security", headers=self.headers(user_id), json={"dark_mode_enabled": False})
        self.assertEqual(self.client.request("DELETE", "/account", json={"password": owner_password}).status_code, 401)
        denied = self.client.request("DELETE", "/account?user_id=2", headers=self.headers(), json={"password": other_password})
        self.assertEqual(denied.status_code, 403, denied.text)
        deleted = self.client.request("DELETE", "/account?user_id=2", headers=self.headers(), json={"password": owner_password})
        self.assertEqual(deleted.status_code, 200, deleted.text)
        self.assertEqual(self.client.get("/settings/security", headers=self.headers()).status_code, 401)
        self.assertIsNone(self.connection.execute("SELECT 1 FROM user_security_settings WHERE user_id = 1").fetchone())
        self.assertEqual(self.connection.execute("SELECT is_active FROM users WHERE user_id = 2").fetchone()["is_active"], 1)
        self.assertFalse(self.client.get("/settings/security", headers=self.headers(2)).json()["dark_mode_enabled"])


class SettingsMigrationTests(unittest.TestCase):
    def test_existing_security_preferences_are_preserved_and_theme_defaults_to_dark(self):
        with tempfile.TemporaryDirectory(prefix="securechat-settings-migration-") as temp_dir:
            database_path = os.path.join(temp_dir, "legacy-settings.db")
            connection = sqlite3.connect(database_path)
            connection.executescript("""
                CREATE TABLE users (user_id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                    username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
                INSERT INTO users VALUES (1, 'Legacy user', 'legacy', 'hash');
                CREATE TABLE user_security_settings (
                    user_id INTEGER PRIMARY KEY REFERENCES users(user_id),
                    ai_protection_enabled INTEGER NOT NULL DEFAULT 1,
                    unknown_sender_scanning_enabled INTEGER NOT NULL DEFAULT 1,
                    security_notifications_enabled INTEGER NOT NULL DEFAULT 1,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);
                INSERT INTO user_security_settings VALUES (1, 0, 1, 0, '2026-01-01 12:00:00');
            """)
            connection.close()
            # The migration must be safe on every ordinary application startup.
            database.initialize_database(database_path)
            database.initialize_database(database_path)
            connection = database.get_connection(database_path)
            try:
                row = dict(connection.execute("SELECT * FROM user_security_settings WHERE user_id = 1").fetchone())
                self.assertEqual(row, {"user_id": 1, "ai_protection_enabled": 0,
                    "unknown_sender_scanning_enabled": 1, "security_notifications_enabled": 0,
                    "updated_at": "2026-01-01 12:00:00", "dark_mode_enabled": 1})
                with self.assertRaises(sqlite3.IntegrityError):
                    connection.execute("UPDATE user_security_settings SET dark_mode_enabled = 2 WHERE user_id = 1")
            finally:
                connection.close()


if __name__ == "__main__":
    unittest.main()
