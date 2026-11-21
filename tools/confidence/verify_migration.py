"""Verify current confidence migration on a SQLite backup, leaving live data alone."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from backend import database


def source_fields(value):
    if isinstance(value, dict):
        return {key: source_fields(item) for key, item in value.items()
                if key != "confidence" and not key.startswith("confidence_")}
    if isinstance(value, list):
        return [source_fields(item) for item in value]
    return value


def snapshot(connection):
    result = {}
    for table, key in (("ai_analysis", "analysis_id"), ("reports", "report_id")):
        result[table] = {row[key]: dict(row) for row in connection.execute(f"SELECT * FROM {table}")}
    result["history"] = [tuple(row) for row in connection.execute(
        "SELECT * FROM confidence_history ORDER BY entity_table, entity_id")]
    result["counts"] = {table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                        for table in ("users", "messages", "ai_analysis", "reports")}
    return result


def main():
    artifacts = ROOT / ".validation-confidence"
    artifacts.mkdir(exist_ok=True)
    application = ROOT / "database/secure_messaging.db"
    before_hash = hashlib.sha256(application.read_bytes()).hexdigest()
    source = sqlite3.connect(application.as_uri() + "?mode=ro", uri=True)
    copied = artifacts / "migration-copy.db"
    target = sqlite3.connect(copied)
    source.backup(target)
    source.close()
    target.close()

    connection = database.get_connection(str(copied))
    before = snapshot(connection)
    connection.close()
    database.initialize_database(str(copied))
    connection = database.get_connection(str(copied))
    after = snapshot(connection)
    integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
    connection.close()
    assert before["counts"] == after["counts"], "Migration changed account/message/security record counts"
    assert before["history"] == after["history"], "Original historical snapshots changed"
    changed_scores = {}
    for table in ("ai_analysis", "reports"):
        changed_scores[table] = 0
        for identity, row in before[table].items():
            current = after[table][identity]
            assert {key: value for key, value in row.items()
                    if key not in database.CONFIDENCE_FIELDS and key not in {"analysis_result", "confidence"}} == {
                        key: value for key, value in current.items()
                        if key not in database.CONFIDENCE_FIELDS and key not in {"analysis_result", "confidence"}
                    }, f"Non-confidence columns changed: {table} {identity}"
            assert source_fields(json.loads(row["analysis_result"])) == source_fields(json.loads(current["analysis_result"])), (
                f"Original verdict, evidence, or metadata changed: {table} {identity}")
            saved = json.loads(current["analysis_result"])
            assert current["confidence_score"] == saved["confidence_assessment"]["score"]
            assert json.loads(current["confidence_components"]) == saved["confidence_components"]
            assert saved["confidence_assessment"]["origin"] == json.loads(row["analysis_result"])["confidence_assessment"]["origin"]
            changed_scores[table] += current["confidence_score"] != row["confidence_score"]
    database.initialize_database(str(copied))
    connection = database.get_connection(str(copied))
    repeated = snapshot(connection)
    connection.close()
    assert after == repeated, "Repeated initialization changed saved rows"
    after_hash = hashlib.sha256(application.read_bytes()).hexdigest()
    assert before_hash == after_hash, "Application database changed"
    assert integrity == "ok", integrity
    summary = {"successful": True, "row_counts": after["counts"], "historical_snapshots_preserved": len(after["history"]),
               "changed_scores_on_copy": changed_scores, "source_fields_preserved": True,
               "idempotent": True, "sqlite_integrity": integrity,
               "application_database_unchanged": True, "application_database_sha256": after_hash}
    (artifacts / "migration-copy-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
