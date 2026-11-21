"""Mandatory numeric confidence, conservative history, and SQL enforcement."""
import copy
from contextlib import closing
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import database, main
from backend.tests.confidence_fixtures import insert_security_fixture


class ConfidencePersistenceTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="confidence-persistence-")
        self.path = str(Path(self.folder.name, "records.db"))
        self.database_patch = patch.object(database, "DATABASE_NAME", self.path)
        self.database_patch.start()
        database.initialize_database()
        self.connection = database.get_connection()
        self.connection.executemany("INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,'unused')",
            [(1,"Receiver","receiver"),(2,"Sender","sender")])
        self.connection.execute("INSERT INTO chats(chat_id,user1_id,user2_id) VALUES(1,1,2)")
        self.connection.execute("INSERT INTO messages(message_id,chat_id,sender_id,message_text) VALUES(1,1,2,'Routine meeting at noon')")
        self.connection.commit()

    def tearDown(self):
        self.connection.close()
        self.database_patch.stop()
        self.folder.cleanup()

    @staticmethod
    def result():
        return {"analysis_status":"completed", "deterministic_analysis_status":"completed",
            "evidence":{"message_text":"Routine meeting at noon","url_analysis":[]},
            "cross_verification":{"normalized_evidence":[]}, "consistency_check":{"is_consistent":True},
            "llm_analysis":{"analysis_status":"complete","model_verification_status":"verified",
                "threat_category":"No Threat Detected","risk_level":"Low","evidence":[],"explanation":"No suspicious wording observed."}}

    def save(self, result=None, **options):
        return main.save_ai_analysis(1,2,1,"unknown_sender",result or self.result(),**options)

    def test_new_analysis_and_report_have_valid_matching_confidence_everywhere(self):
        result = self.result()
        saved = self.save(result)
        rows = [self.connection.execute(f"SELECT * FROM {table}").fetchone() for table in ("ai_analysis","reports")]
        for row in rows:
            with self.subTest(row=dict(row)):
                self.assertGreaterEqual(row["confidence_score"],0)
                self.assertLessEqual(row["confidence_score"],100)
                snapshot=json.loads(row["analysis_result"])
                self.assertEqual(row["confidence_score"],snapshot["confidence_assessment"]["score"])
                self.assertEqual(snapshot["confidence_score"],saved["confidence_score"])
                self.assertEqual(row["confidence_method"],"evidence_weighted_classification_v3")
                self.assertEqual(row["confidence_calibration_status"],"provisional_methodology_based")
                self.assertEqual(json.loads(row["confidence_components"]),snapshot["confidence_components"])
        from backend.report_summary import build_report_summary
        detail=main._report_response(rows[1])
        summary,_=build_report_summary(rows[1])
        self.assertEqual(detail["confidence_assessment"],summary["confidence_assessment"])
        duplicate=self.save(copy.deepcopy(result))
        self.assertTrue(duplicate["already_analyzed"])
        self.assertEqual(duplicate["confidence_score"],saved["confidence_score"])

    def test_sql_rejects_omitted_and_invalid_scores_or_metadata(self):
        for table,values in (("ai_analysis",{"message_id":1,"recipient_id":1}),
                ("reports",{"analysis_id":1,"sender_id":2,"recipient_id":1,"expires_at":"2099-01-01"})):
            columns=", ".join(values)
            placeholders=", ".join("?" for _ in values)
            with self.assertRaisesRegex(sqlite3.IntegrityError,"confidence"):
                self.connection.execute(f"INSERT INTO {table} ({columns}) VALUES ({placeholders})",tuple(values.values()))
            self.connection.rollback()
        self.save()
        for table,key in (("ai_analysis","analysis_id"),("reports","report_id")):
            for invalid in (None,-1,101,float("inf"),float("nan"),"missing"):
                with self.subTest(table=table,invalid=invalid):
                    with self.assertRaises(sqlite3.IntegrityError):
                        self.connection.execute(f"UPDATE {table} SET confidence_score=? WHERE {key}=1",(invalid,))
            for field,value in (("confidence_explanation",""),("confidence_method",None),
                    ("confidence_components","[]"),("analysis_result","{}")):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.connection.execute(f"UPDATE {table} SET {field}=? WHERE {key}=1",(value,))
            original = json.loads(self.connection.execute(f"SELECT analysis_result FROM {table} WHERE {key}=1").fetchone()[0])
            for field, value in (("method", "different_method"), ("explanation", "Different explanation"),
                                 ("calibration_status", "calibrated"), ("components", {}),
                                 ("components", json.dumps(original["confidence_components"]))):
                corrupted = copy.deepcopy(original)
                corrupted["confidence_assessment"][field] = value
                with self.subTest(table=table, nested_field=field), self.assertRaises(sqlite3.IntegrityError):
                    self.connection.execute(f"UPDATE {table} SET analysis_result=? WHERE {key}=1", (json.dumps(corrupted),))

    def test_refresh_updates_all_columns_without_new_report_or_retention_change(self):
        original=self.save()
        before=self.connection.execute("SELECT report_id,created_at,expires_at FROM reports").fetchone()
        changed=self.result()
        changed.update(analysis_status="failed",model_verification_status="unavailable")
        changed["llm_analysis"].update(analysis_status="incomplete",threat_category="Unknown",risk_level="Unknown",model_verification_status="unavailable")
        current=self.save(changed,force_refresh=True)
        self.assertEqual(current["report_id"],original["report_id"])
        self.assertEqual(tuple(before),tuple(self.connection.execute("SELECT report_id,created_at,expires_at FROM reports").fetchone()))
        row=self.connection.execute("SELECT * FROM reports").fetchone()
        self.assertLessEqual(row["confidence_score"],49)
        self.assertEqual(json.loads(row["analysis_result"])["confidence_score"],row["confidence_score"])

    def test_history_preserves_exact_original_snapshot_and_is_idempotent(self):
        legacy_path=str(Path(self.folder.name,"legacy.db"))
        original='{ "analysis_status":"partial", "evidence":{"message_text":"retained source"}, "confidence_assessment":{"score":99,"method":"old_unverified"} }'
        with closing(sqlite3.connect(legacy_path)) as c, c:
            c.execute("CREATE TABLE users(user_id INTEGER PRIMARY KEY,name TEXT NOT NULL,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL)")
            c.execute("INSERT INTO users VALUES(2,'Sender','sender','unused')")
            c.execute("""CREATE TABLE reports(report_id INTEGER PRIMARY KEY,analysis_id INTEGER NOT NULL,
                sender_id INTEGER NOT NULL,recipient_id INTEGER,sender_status TEXT,analysis_date TEXT,analysis_time TEXT,
                content_analyzed TEXT,threat_category TEXT,risk_level TEXT,evidence TEXT,explanation TEXT,
                created_at TEXT,expires_at TEXT NOT NULL,analysis_result TEXT)""")
            for identity,snapshot in ((41,original),(42,"malformed source snapshot")):
                c.execute("""INSERT INTO reports VALUES(?,1,2,1,'unknown_sender','2026-01-01','00:00:00',
                    'retained text','Historical category','Undetermined','[]','Original explanation',
                    '2026-01-01','2099-01-01',?)""",(identity,snapshot))
        database.initialize_database(legacy_path)
        c=database.get_connection(legacy_path)
        rows=c.execute("SELECT * FROM reports ORDER BY report_id").fetchall()
        self.assertEqual([row["report_id"] for row in rows],[41,42])
        self.assertEqual([row["threat_category"] for row in rows],["Historical category"]*2)
        self.assertEqual(c.execute("SELECT original_analysis_result FROM confidence_history WHERE entity_id=41").fetchone()[0],original)
        self.assertEqual(rows[1]["confidence_score"],0)
        self.assertIn("not an original historical score",rows[1]["confidence_explanation"])
        snapshot=rows[0]["analysis_result"]
        c.close()
        database.initialize_database(legacy_path)
        c=database.get_connection(legacy_path)
        self.assertEqual(c.execute("SELECT analysis_result FROM reports WHERE report_id=41").fetchone()[0],snapshot)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM confidence_history").fetchone()[0],2)
        c.close()

    def test_current_method_rows_are_revalidated_without_losing_origin_or_identity(self):
        self.save()
        for retrospective, legacy_flag in ((False, False), (True, True), (True, False)):
            with self.subTest(retrospective=retrospective, legacy_flag=legacy_flag):
                for table, key in (("ai_analysis", "analysis_id"), ("reports", "report_id")):
                    row = self.connection.execute(f"SELECT * FROM {table} WHERE {key}=1").fetchone()
                    result = json.loads(row["analysis_result"])
                    if legacy_flag:
                        result["confidence_recomputed_from_history"] = True
                    else:
                        result.pop("confidence_recomputed_from_history", None)
                    result["confidence_assessment"]["origin"] = "retrospective_saved_evidence" if retrospective else "current_analysis"
                    # Emulate a score persisted before source-accounting fixes
                    # within v3. Keep a complete, internally consistent record.
                    result["confidence"] = result["confidence_score"] = 100
                    result["confidence_assessment"].update(score=100, display="100%")
                    result["report_metadata"].update(confidence=100, confidence_score=100)
                    self.connection.execute(f"DROP TRIGGER enforce_{table}_confidence_update")
                    alias = ", confidence=100" if table == "ai_analysis" else ""
                    self.connection.execute(f"UPDATE {table} SET confidence_score=100{alias}, analysis_result=? WHERE {key}=1", (json.dumps(result),))
                self.connection.commit()
                database.initialize_database()
                snapshots = []
                for table, key in (("ai_analysis", "analysis_id"), ("reports", "report_id")):
                    row = self.connection.execute(f"SELECT * FROM {table} WHERE {key}=1").fetchone()
                    result = json.loads(row["analysis_result"])
                    self.assertLess(row["confidence_score"], 100)
                    self.assertEqual(row["confidence_score"], result["confidence_assessment"]["score"])
                    self.assertEqual(result["confidence_assessment"].get("origin") == "retrospective_saved_evidence", retrospective)
                    response = main._normalize_saved_analysis_for_response(copy.deepcopy(result))
                    self.assertEqual(response["confidence_assessment"]["origin"], result["confidence_assessment"]["origin"])
                    snapshots.append(row["analysis_result"])
                database.initialize_database()
                for (table, key), snapshot in zip((("ai_analysis", "analysis_id"), ("reports", "report_id")), snapshots):
                    self.assertEqual(self.connection.execute(f"SELECT analysis_result FROM {table} WHERE {key}=1").fetchone()[0], snapshot)
                self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
