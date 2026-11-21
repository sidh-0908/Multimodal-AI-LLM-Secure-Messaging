import json
import os
import sqlite3
import tempfile
import unittest

from backend.database import CONFIDENCE_FIELDS, get_connection, initialize_database


class ReportSnapshotMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-report-migration-")
        self.database_path = os.path.join(self.temp_dir.name, "legacy.db")
        self._create_legacy_database()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _create_legacy_database(self):
        connection = sqlite3.connect(self.database_path)
        connection.executescript(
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
                sent_at TEXT
            );
            CREATE TABLE analysis_jobs (
                job_id TEXT PRIMARY KEY,
                message_id INTEGER NOT NULL,
                recipient_id INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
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
            );
            CREATE TABLE ai_analysis (
                analysis_id INTEGER PRIMARY KEY,
                message_id INTEGER NOT NULL,
                analysis_time TEXT,
                threat_category TEXT,
                risk_level TEXT,
                confidence REAL,
                explanation TEXT,
                analysis_result TEXT
            );
            CREATE TABLE reports (
                report_id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_id INTEGER NOT NULL,
                sender_id INTEGER NOT NULL,
                sender_status TEXT,
                analysis_date TEXT,
                analysis_time TEXT,
                content_analyzed TEXT,
                threat_category TEXT,
                risk_level TEXT,
                evidence TEXT,
                explanation TEXT,
                created_at TEXT,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (analysis_id) REFERENCES ai_analysis(analysis_id),
                FOREIGN KEY (sender_id) REFERENCES users(user_id)
            );
            INSERT INTO users VALUES (1, 'Receiver', 'receiver', 'hash');
            INSERT INTO users VALUES (2, 'Sender', 'sender', 'hash');
            INSERT INTO chats VALUES (3, 2, 1);
            INSERT INTO messages VALUES (4, 3, 2, 'first', '2026-10-20 10:00:00');
            INSERT INTO messages VALUES (5, 3, 2, 'second', '2026-10-20 10:01:00');
            INSERT INTO analysis_jobs
                (job_id, message_id, recipient_id, status, progress_json)
                VALUES ('legacy-job', 4, 1, 'queued', '[]');
            INSERT INTO ai_analysis VALUES
                (7, 4, '2026-10-20 10:00:00', 'Test', 'Low', NULL, 'first detail',
                 '{"llm_analysis":{"analysis_status":"complete"},"evidence":{"message_text":"first"}}');
            INSERT INTO ai_analysis VALUES
                (8, 5, '2026-10-20 10:01:00', 'Test', 'Medium', NULL, 'second detail',
                 '{"llm_analysis":{"analysis_status":"complete"},"evidence":{"message_text":"second"}}');
            INSERT INTO reports VALUES
                (41, 7, 2, 'unknown_sender', '2026-10-20', '10:00:00', 'first content',
                 'Test', 'Low', '{"first":true}', 'first detail', '2026-10-20 10:00:00',
                 '2099-01-01 00:00:00');
            INSERT INTO reports VALUES
                (42, 8, 2, 'unknown_sender', '2026-10-20', '10:01:00', 'second content',
                 'Test', 'Medium', '{"second":true}', 'second detail', '2026-10-20 10:01:00',
                 '2099-01-01 00:00:00');
            """
        )
        connection.commit()
        connection.close()

    def test_migration_snapshots_existing_reports_and_removes_analysis_dependency(self):
        initialize_database(self.database_path)
        connection = get_connection(self.database_path)
        try:
            reports = connection.execute(
                "SELECT report_id, report_number, analysis_id, content_analyzed, explanation, analysis_result FROM reports ORDER BY report_id"
            ).fetchall()
            self.assertEqual(
                [(row["report_id"], row["report_number"], row["analysis_id"]) for row in reports],
                [(41, 1, 7), (42, 2, 8)],
            )
            self.assertEqual([row["content_analyzed"] for row in reports], ["first content", "second content"])
            self.assertEqual([row["explanation"] for row in reports], ["first detail", "second detail"])
            self.assertEqual(
                json.loads(reports[0]["analysis_result"])["evidence"]["message_text"],
                "first",
            )
            self.assertNotIn(
                "ai_analysis",
                [row["table"] for row in connection.execute("PRAGMA foreign_key_list(reports)")],
            )
            job = connection.execute(
                "SELECT job_id, message_id, recipient_id, status FROM analysis_jobs"
            ).fetchone()
            self.assertEqual(
                (job["job_id"], job["message_id"], job["recipient_id"], job["status"]),
                ("legacy-job", 4, 1, "queued"),
            )
            self.assertIn(
                "deleted",
                connection.execute(
                    "SELECT sql FROM sqlite_master WHERE name = 'analysis_jobs'"
                ).fetchone()["sql"],
            )
            migrated_job_schema = connection.execute(
                "SELECT sql FROM sqlite_master WHERE name = 'analysis_jobs'"
            ).fetchone()["sql"]
            for terminal_status in ("partial", "unsupported", "timeout"):
                self.assertIn(terminal_status, migrated_job_schema)
                connection.execute(
                    "UPDATE analysis_jobs SET status = ? WHERE job_id = 'legacy-job'",
                    (terminal_status,),
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT status FROM analysis_jobs WHERE job_id = 'legacy-job'"
                    ).fetchone()["status"],
                    terminal_status,
                )
            connection.execute(
                "UPDATE analysis_jobs SET status = 'deleted' WHERE job_id = 'legacy-job'"
            )
            self.assertEqual(
                connection.execute(
                    "SELECT status FROM analysis_jobs WHERE job_id = 'legacy-job'"
                ).fetchone()["status"],
                "deleted",
            )
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])

            connection.execute("DELETE FROM ai_analysis WHERE analysis_id IN (7, 8)")
            connection.execute("DELETE FROM messages WHERE message_id IN (4, 5)")
            connection.commit()
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0],
                2,
            )
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM analysis_jobs").fetchone()[0],
                0,
            )
        finally:
            connection.close()

        initialize_database(self.database_path)
        restarted = get_connection(self.database_path)
        try:
            self.assertEqual(
                [row["report_id"] for row in restarted.execute("SELECT report_id FROM reports ORDER BY report_id")],
                [41, 42],
            )
        finally:
            restarted.close()

    def _assert_deleted_report_high_water_survives_migration(self, *, empty_reports):
        connection = get_connection(self.database_path)
        try:
            connection.execute(
                """INSERT INTO reports (report_id, analysis_id, sender_id, expires_at)
                   VALUES (500, 8, 2, '2099-01-01 00:00:00')"""
            )
            connection.execute("DELETE FROM reports WHERE report_id = 500")
            if empty_reports:
                connection.execute("DELETE FROM reports")
            original_rows = [tuple(row) for row in connection.execute(
                "SELECT report_id, analysis_id, content_analyzed, created_at, expires_at FROM reports ORDER BY report_id"
            )]
            original_sequence = connection.execute(
                "SELECT seq FROM sqlite_sequence WHERE name = 'reports'"
            ).fetchone()["seq"]
            self.assertEqual(original_sequence, 500)
            connection.commit()
        finally:
            connection.close()

        # A restart must preserve both retained history and the high-water
        # mark, including when no report rows remain to carry that history.
        for _ in range(2):
            initialize_database(self.database_path)
            connection = get_connection(self.database_path)
            try:
                self.assertEqual([tuple(row) for row in connection.execute(
                    "SELECT report_id, analysis_id, content_analyzed, created_at, expires_at FROM reports ORDER BY report_id"
                )], original_rows)
                self.assertEqual(connection.execute(
                    "SELECT seq FROM sqlite_sequence WHERE name = 'reports'"
                ).fetchone()["seq"], original_sequence)
                self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
                self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            finally:
                connection.close()

        connection = get_connection(self.database_path)
        try:
            # Use the migrated synthetic assessment to satisfy the ordinary
            # confidence guards while letting SQLite allocate the new ID.
            analysis = connection.execute(
                "SELECT * FROM ai_analysis WHERE analysis_id = 7"
            ).fetchone()
            report = {
                "report_number": len(original_rows) + 1,
                "analysis_id": 7,
                "sender_id": 2,
                "recipient_id": 1,
                "sender_status": "unknown_sender",
                "expires_at": "2099-01-01 00:00:00",
                "analysis_result": analysis["analysis_result"],
                **{field: analysis[field] for field in CONFIDENCE_FIELDS},
            }
            columns = ", ".join(report)
            placeholders = ", ".join("?" for _ in report)
            cursor = connection.execute(
                f"INSERT INTO reports ({columns}) VALUES ({placeholders})",
                tuple(report.values()),
            )
            self.assertGreater(cursor.lastrowid, original_sequence)
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            connection.commit()
        finally:
            connection.close()

    def test_migration_preserves_deleted_report_ids_above_retained_history(self):
        self._assert_deleted_report_high_water_survives_migration(empty_reports=False)

    def test_migration_preserves_deleted_report_ids_when_reports_are_empty(self):
        self._assert_deleted_report_high_water_survives_migration(empty_reports=True)

    def test_confidence_migration_replaces_legacy_checklist_with_retrospective_score_without_losing_assessment(self):
        initialize_database(self.database_path)
        legacy_assessment = {
            "score": 50,
            "display": "50%",
            "status": "scored",
            "method": "deterministic_evidence_support_rubric_v1",
            "explanation": "Old checklist score.",
            "criteria": {
                "direct_deterministic_support": True,
                "independent_cross_source_corroboration": False,
                "direct_finding_count": 1,
                "independent_source_count": 1,
                "cross_source_match_count": 0,
            },
        }
        legacy_result = {
            "analysis_status": "partial",
            "threat_assessment": {
                "outcome": "Threat Detected",
                "risk_level": "Medium",
                "recommended_action": "Do Not Open Until Verified",
            },
            "confidence_assessment": legacy_assessment,
            "deterministic_findings": ["Source-linked phishing evidence."],
            "llm_analysis": {"threat_category": "Phishing", "confidence": 0.97},
            "report_metadata": {
                "confidence": 50,
                "confidence_status": "scored",
                "confidence_display": "50%",
                "confidence_method": legacy_assessment["method"],
                "confidence_explanation": "Old checklist score.",
                "confidence_assessment": legacy_assessment,
            },
        }
        connection = get_connection(self.database_path)
        try:
            # Model a database written before mandatory confidence enforcement.
            for table in ("ai_analysis", "reports"):
                connection.execute(f"DROP TRIGGER enforce_{table}_confidence_update")
            serialized = json.dumps(legacy_result)
            connection.execute(
                "UPDATE ai_analysis SET confidence = 50, confidence_method = NULL, analysis_result = ? WHERE analysis_id = 7",
                (serialized,),
            )
            connection.execute(
                "UPDATE reports SET confidence_method = NULL, analysis_result = ? WHERE report_id = 41",
                (serialized,),
            )
            connection.commit()
        finally:
            connection.close()

        initialize_database(self.database_path)
        connection = get_connection(self.database_path)
        try:
            saved_analysis = connection.execute(
                "SELECT confidence, analysis_result FROM ai_analysis WHERE analysis_id = 7"
            ).fetchone()
            saved_report = connection.execute(
                "SELECT analysis_result FROM reports WHERE report_id = 41"
            ).fetchone()
            self.assertIsInstance(saved_analysis["confidence"], (int, float))
            for stored in (saved_analysis["analysis_result"], saved_report["analysis_result"]):
                result = json.loads(stored)
                self.assertEqual(result["analysis_status"], "partial")
                self.assertEqual(result["threat_assessment"]["outcome"], "Threat Detected")
                self.assertEqual(result["deterministic_findings"], ["Source-linked phishing evidence."])
                score = result["confidence_assessment"]["score"]
                self.assertIsInstance(score, int)
                self.assertEqual(result["confidence_assessment"]["display"], f"{score}%")
                self.assertEqual(result["confidence_method"], "evidence_weighted_classification_v3")
                self.assertIn("not an original historical score", result["confidence_explanation"])
                self.assertEqual(result["report_metadata"]["confidence"], score)
                self.assertIsNone(result["llm_analysis"]["confidence"])
        finally:
            connection.close()

    def test_undetermined_report_migration_preserves_model_output_as_provisional(self):
        initialize_database(self.database_path)
        legacy_result = {
            "analysis_status": "partial",
            "file_analysis": {
                "analysis_status": "partial",
                "error": "Some encrypted archive members were not inspected.",
                "security_analysis": {
                    "message": "Inspected 0 of 1 members; 1 encrypted and 1 incomplete."
                },
            },
            "processing_stages": [
                {"id": "file_inspection", "status": "warning"},
                {"id": "report_persistence", "status": "completed"},
            ],
            "threat_assessment": {
                "outcome": "Unable to Determine",
                "risk_level": "Undetermined",
                "recommended_action": "Cannot Determine Safely",
            },
            "report_metadata": {
                "threat_category": "No Threat Detected",
                "risk_level": "Low",
            },
            "llm_analysis": {
                "threat_category": "No Threat Detected",
                "risk_level": "Low",
                "recommended_action": "May Open",
            },
        }
        connection = get_connection(self.database_path)
        try:
            for table in ("ai_analysis", "reports"):
                connection.execute(f"DROP TRIGGER enforce_{table}_confidence_update")
            serialized = json.dumps(legacy_result)
            connection.execute(
                "UPDATE ai_analysis SET threat_category = ?, risk_level = ?, confidence_method = NULL, analysis_result = ? WHERE analysis_id = 7",
                ("No Threat Detected", "Undetermined", serialized),
            )
            connection.execute(
                "UPDATE reports SET threat_category = ?, risk_level = ?, confidence_method = NULL, analysis_result = ? WHERE report_id = 41",
                ("No Threat Detected", "Undetermined", serialized),
            )
            connection.execute(
                "UPDATE analysis_jobs SET status = ?, progress_json = ?, progress_percent = ?, error = ? WHERE job_id = ?",
                (
                    "failed",
                    json.dumps(legacy_result["processing_stages"]),
                    99,
                    "Legacy generic failure for partial file inspection.",
                    "legacy-job",
                ),
            )
            connection.commit()
        finally:
            connection.close()

        initialize_database(self.database_path)

        connection = get_connection(self.database_path)
        try:
            analysis_row = connection.execute(
                "SELECT threat_category, risk_level, analysis_result FROM ai_analysis WHERE analysis_id = 7"
            ).fetchone()
            report_row = connection.execute(
                "SELECT report_number, threat_category, risk_level, analysis_result FROM reports WHERE report_id = 41"
            ).fetchone()
            job_row = connection.execute(
                "SELECT status, progress_percent, error, finished_at, progress_json FROM analysis_jobs WHERE job_id = 'legacy-job'"
            ).fetchone()
            self.assertEqual(
                (analysis_row["threat_category"], analysis_row["risk_level"]),
                ("Unknown", "Undetermined"),
            )
            self.assertEqual(
                (report_row["report_number"], report_row["threat_category"], report_row["risk_level"]),
                (1, "Unknown", "Undetermined"),
            )
            self.assertEqual(job_row["status"], "partial")
            self.assertLess(job_row["progress_percent"], 100)
            self.assertTrue(job_row["finished_at"])
            self.assertIn("encrypted archive members", job_row["error"])
            self.assertEqual(
                json.loads(job_row["progress_json"])[0]["status"],
                "warning",
            )
            for serialized_result in (analysis_row["analysis_result"], report_row["analysis_result"]):
                result = json.loads(serialized_result)
                llm = result["llm_analysis"]
                self.assertEqual(result["threat_assessment"]["outcome"], "Unable to Determine")
                self.assertEqual(llm["threat_category"], "Unknown")
                self.assertEqual(llm["risk_level"], "Undetermined")
                self.assertEqual(llm["model_threat_category"], "No Threat Detected")
                self.assertEqual(llm["model_risk_level"], "Low")
                self.assertEqual(llm["recommended_action"], "Cannot Determine Safely")
                self.assertEqual(result["report_metadata"]["threat_category_scope"], "final_assessment")
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
