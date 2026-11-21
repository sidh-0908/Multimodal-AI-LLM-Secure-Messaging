"""Explicit canonical security rows for tests that do not exercise inference."""
import json

from ai_engine.confidence import ensure_result_confidence


def confidence_fixture_fields(result=None):
    result = result if isinstance(result, dict) else {}
    ensure_result_confidence(result)
    fields = {name: result[name] for name in (
        "confidence_score", "confidence_method", "confidence_explanation",
        "confidence_calibration_status", "confidence_components",
    )}
    fields["confidence_components"] = json.dumps(fields["confidence_components"], allow_nan=False)
    fields["analysis_result"] = json.dumps(result, allow_nan=False)
    return fields


def insert_security_fixture(connection, table, values):
    if table not in {"ai_analysis", "reports"}:
        raise ValueError("Only security fixtures are supported")
    values = dict(values)
    serialized = values.get("analysis_result")
    if isinstance(serialized, str):
        serialized = json.loads(serialized)
    values.update(confidence_fixture_fields(serialized))
    if table == "ai_analysis":
        values["confidence"] = values["confidence_score"]
    columns = ", ".join(values)
    placeholders = ", ".join("?" for _ in values)
    return connection.execute(f"INSERT INTO {table} ({columns}) VALUES ({placeholders})", tuple(values.values()))


def update_security_fixture(connection, table, identity, result):
    if table not in {"ai_analysis", "reports"}:
        raise ValueError("Only security fixtures are supported")
    fields = confidence_fixture_fields(result)
    if table == "ai_analysis":
        fields["confidence"] = fields["confidence_score"]
    key = "analysis_id" if table == "ai_analysis" else "report_id"
    assignments = ", ".join(f"{name} = ?" for name in fields)
    return connection.execute(f"UPDATE {table} SET {assignments} WHERE {key} = ?", (*fields.values(), identity))
