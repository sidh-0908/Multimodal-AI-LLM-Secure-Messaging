import sqlite3
import os
import json
import copy
from collections.abc import Mapping
from datetime import datetime
from zoneinfo import ZoneInfo


# ============================================================
# PROJECT PATHS
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

DATABASE_DIR = os.path.join(
    BASE_DIR,
    "database"
)

DATABASE_NAME = os.path.join(
    DATABASE_DIR,
    "secure_messaging.db"
)


CURRENT_CONFIDENCE_METHOD = "evidence_weighted_classification_v3"
CONFIDENCE_FIELDS = (
    "confidence_score", "confidence_method", "confidence_explanation",
    "confidence_calibration_status", "confidence_components",
)


def is_historical_confidence(result):
    """Retain retrospective provenance across older confidence storage shapes."""
    if not isinstance(result, Mapping):
        return True
    if (result.get("confidence_recomputed_from_history") is True
            or result.get("confidence_method") != CURRENT_CONFIDENCE_METHOD):
        return True
    for scope in (result, result.get("report_metadata")):
        if not isinstance(scope, Mapping):
            continue
        assessment = scope.get("confidence_assessment")
        if isinstance(assessment, Mapping):
            if assessment.get("origin") == "retrospective_saved_evidence":
                return True
            components = assessment.get("components")
            if isinstance(components, Mapping) and components.get("historical_recalculation") is True:
                return True
        components = scope.get("confidence_components")
        if isinstance(components, Mapping) and components.get("historical_recalculation") is True:
            return True
    return False


def _preserve_legacy_confidence_history(connection):
    """Keep the exact original snapshot before any legacy migration rewrites it."""
    connection.execute("""CREATE TABLE IF NOT EXISTS confidence_history (
        entity_table TEXT NOT NULL CHECK(entity_table IN ('ai_analysis', 'reports')),
        entity_id INTEGER NOT NULL,
        original_analysis_result TEXT,
        original_confidence REAL,
        original_row_json TEXT NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(entity_table, entity_id)
    )""")
    for table, key in (("ai_analysis", "analysis_id"), ("reports", "report_id")):
        columns = {row["name"] for row in connection.execute(f"PRAGMA table_info({table})")}
        if not columns:
            continue
        where = "WHERE confidence_method IS NULL OR confidence_method != ?" if "confidence_method" in columns else ""
        args = (CURRENT_CONFIDENCE_METHOD,) if where else ()
        for row in connection.execute(f"SELECT * FROM {table} {where}", args).fetchall():
            original = dict(row)
            connection.execute("""INSERT OR IGNORE INTO confidence_history
                (entity_table, entity_id, original_analysis_result, original_confidence, original_row_json)
                VALUES (?, ?, ?, ?, ?)""", (
                table, row[key], original.get("analysis_result"), original.get("confidence"),
                json.dumps(original, ensure_ascii=False),
            ))


def _migrate_confidence_fields(connection):
    """Add mandatory scores and retain original evidence in a separate audit snapshot.

    Legacy scores are current, explicitly retrospective support estimates from
    saved evidence. They are never described as an original measured probability.
    New writes are enforced by SQLite triggers as well as backend validation.
    """
    from ai_engine.confidence import ensure_result_confidence, validate_confidence_assessment

    for table, key in (("ai_analysis", "analysis_id"), ("reports", "report_id")):
        columns = {row["name"] for row in connection.execute(f"PRAGMA table_info({table})")}
        for field in CONFIDENCE_FIELDS:
            if field not in columns:
                datatype = "REAL" if field == "confidence_score" else "TEXT"
                connection.execute(f"ALTER TABLE {table} ADD COLUMN {field} {datatype}")
        rows = connection.execute(f"SELECT * FROM {table}").fetchall()
        for row in rows:
            try:
                result = json.loads(row["analysis_result"])
            except (TypeError, ValueError):
                result = {}
            if not isinstance(result, dict):
                result = {}
            original = copy.deepcopy(result)
            historical = (row["confidence_method"] != CURRENT_CONFIDENCE_METHOD
                          or is_historical_confidence(result))
            if historical:
                result["confidence_recomputed_from_history"] = True
            # Revalidate current-version rows too: evidence accounting and caps
            # can be corrected without changing the public method identifier.
            # Keep retrospective origin and archived originals unchanged.
            ensure_result_confidence(result, historical=historical)
            if (isinstance(result.get("llm_analysis"), dict)
                    and any(field in result["llm_analysis"] for field in ("confidence", "confidence_status"))):
                result["llm_analysis"]["confidence"] = None
                result["llm_analysis"]["confidence_status"] = "not_calibrated"
            validate_confidence_assessment(result["confidence_assessment"])
            fields = [result[field] for field in CONFIDENCE_FIELDS]
            fields[-1] = json.dumps(fields[-1], ensure_ascii=False, allow_nan=False)
            unchanged = result == original and all(row[field] == value for field, value in zip(CONFIDENCE_FIELDS, fields))
            if unchanged and (table != "ai_analysis" or row["confidence"] == result["confidence_score"]):
                continue
            assignments = ", ".join(f"{field} = ?" for field in CONFIDENCE_FIELDS)
            if table == "ai_analysis":
                assignments += ", confidence = ?"
                fields.append(result["confidence_score"])
            connection.execute(
                f"UPDATE {table} SET {assignments}, analysis_result = ? WHERE {key} = ?",
                (*fields, json.dumps(result, ensure_ascii=False, allow_nan=False), row[key]),
            )

        # Triggers cover both fresh schemas and additive upgrades without a
        # destructive table rebuild or a default that conceals omitted scores.
        validation = """
            SELECT CASE WHEN typeof(NEW.confidence_score) NOT IN ('integer', 'real')
                OR NEW.confidence_score < 0 OR NEW.confidence_score > 100
                THEN RAISE(ABORT, 'confidence_score must be a number from 0 to 100') END;
            SELECT CASE WHEN typeof(NEW.confidence_method) != 'text' OR length(trim(NEW.confidence_method)) = 0
                OR typeof(NEW.confidence_explanation) != 'text' OR length(trim(NEW.confidence_explanation)) = 0
                OR typeof(NEW.confidence_calibration_status) != 'text' OR length(trim(NEW.confidence_calibration_status)) = 0
                THEN RAISE(ABORT, 'confidence metadata is mandatory') END;
            SELECT CASE WHEN json_valid(NEW.confidence_components) IS NOT 1
                THEN RAISE(ABORT, 'confidence_components must be valid JSON') END;
            SELECT CASE WHEN json_type(NEW.confidence_components) != 'object'
                THEN RAISE(ABORT, 'confidence_components must be a JSON object') END;
            SELECT CASE WHEN json_valid(NEW.analysis_result) IS NOT 1
                THEN RAISE(ABORT, 'analysis_result must contain confidence JSON') END;
            SELECT CASE WHEN json_type(NEW.analysis_result, '$.confidence_assessment.score') NOT IN ('integer','real')
                OR json_type(NEW.analysis_result, '$.confidence_components') IS NOT 'object'
                OR json_type(NEW.analysis_result, '$.confidence_assessment.components') IS NOT 'object'
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.score') IS NOT NEW.confidence_score
                OR json_extract(NEW.analysis_result, '$.confidence_score') IS NOT NEW.confidence_score
                OR json_extract(NEW.analysis_result, '$.confidence_method') IS NOT NEW.confidence_method
                OR json_extract(NEW.analysis_result, '$.confidence_explanation') IS NOT NEW.confidence_explanation
                OR json_extract(NEW.analysis_result, '$.confidence_calibration_status') IS NOT NEW.confidence_calibration_status
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.method') IS NOT NEW.confidence_method
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.explanation') IS NOT NEW.confidence_explanation
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.calibration_status') IS NOT NEW.confidence_calibration_status
                OR json(json_extract(NEW.analysis_result, '$.confidence_components')) IS NOT json(NEW.confidence_components)
                OR json(json_extract(NEW.analysis_result, '$.confidence_assessment.components')) IS NOT json(NEW.confidence_components)
                THEN RAISE(ABORT, 'saved confidence must match its validated score and metadata') END;
        """
        if table == "ai_analysis":
            validation += """SELECT CASE WHEN NEW.confidence IS NOT NEW.confidence_score
                THEN RAISE(ABORT, 'analysis confidence aliases must match') END;"""
        for event in ("INSERT", "UPDATE"):
            connection.execute(f"DROP TRIGGER IF EXISTS enforce_{table}_confidence_{event.lower()}")
            connection.execute(f"""CREATE TRIGGER enforce_{table}_confidence_{event.lower()}
                BEFORE {event} ON {table} BEGIN {validation} END""")
        connection.execute(f"""CREATE TRIGGER IF NOT EXISTS delete_{table}_confidence_history
            AFTER DELETE ON {table} BEGIN DELETE FROM confidence_history
            WHERE entity_table = '{table}' AND entity_id = OLD.{key}; END""")


def _separate_provisional_model_output(serialized_result, fallback_category=None, fallback_risk=None):
    """Preserve provisional model output while aligning saved fields to an undetermined verdict."""
    try:
        result = json.loads(serialized_result)
    except (TypeError, json.JSONDecodeError):
        return serialized_result, None, None, False
    if not isinstance(result, dict):
        return serialized_result, None, None, False

    assessment = result.get("threat_assessment")
    llm_result = result.get("llm_analysis")
    if (
        not isinstance(assessment, dict)
        or assessment.get("outcome") != "Unable to Determine"
        or not isinstance(llm_result, dict)
    ):
        return serialized_result, None, None, False

    if not llm_result.get("threat_category") and fallback_category:
        llm_result["threat_category"] = fallback_category
    if not llm_result.get("risk_level") and fallback_risk:
        llm_result["risk_level"] = fallback_risk

    from ai_engine.assessment import align_model_result_with_assessment

    assessment["risk_level"] = "Undetermined"
    assessment["recommended_action"] = "Cannot Determine Safely"
    model_category, model_risk = align_model_result_with_assessment(
        llm_result,
        assessment,
    )
    llm_result["threat_assessment"] = assessment
    llm_result["recommended_action"] = assessment["recommended_action"]
    result["threat_assessment"] = assessment
    result["llm_analysis"] = llm_result

    metadata = result.get("report_metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    metadata.update({
        "threat_category": llm_result["threat_category"],
        "risk_level": assessment["risk_level"],
        "recommended_action": assessment["recommended_action"],
        "threat_category_scope": "final_assessment",
    })
    if model_category != llm_result["threat_category"]:
        metadata["model_threat_category"] = model_category
    if model_risk != assessment["risk_level"]:
        metadata["model_risk_level"] = model_risk
    result["report_metadata"] = metadata

    normalized = json.dumps(result, ensure_ascii=False)
    return normalized, llm_result["threat_category"], assessment["risk_level"], normalized != serialized_result


def _saved_analysis_job_terminal_state(serialized_result):
    """Map persisted analysis evidence to a precise terminal progress state."""
    try:
        result = json.loads(serialized_result)
    except (TypeError, json.JSONDecodeError):
        return None, None, None
    if not isinstance(result, dict):
        return None, None, None

    file_analysis = result.get("file_analysis")
    file_analysis = file_analysis if isinstance(file_analysis, dict) else {}
    file_status = str(file_analysis.get("analysis_status") or "").lower()
    file_security = file_analysis.get("security_analysis")
    file_security = file_security if isinstance(file_security, dict) else {}
    llm_result = result.get("llm_analysis")
    llm_result = llm_result if isinstance(llm_result, dict) else {}
    llm_status = str(llm_result.get("analysis_status") or "").lower()
    explanation = str(llm_result.get("explanation") or "")

    if llm_status in {"incomplete", "failed"}:
        target = (
            "timeout"
            if "timed out" in explanation.lower() or "timeout" in explanation.lower()
            else "failed"
        )
        detail = explanation or "The local AI could not complete this security analysis."
    elif file_status in {"unsupported", "unsupported_or_corrupt"}:
        target = "unsupported"
        detail = (
            file_analysis.get("error")
            or file_security.get("message")
            or "This file format could not be fully inspected. Do not treat it as safe."
        )
    elif file_status == "partial":
        target = "partial"
        detail = (
            file_analysis.get("error")
            or file_security.get("message")
            or "File inspection was partial. Do not treat this attachment as cleared or safe."
        )
    elif file_status == "failed":
        target = "failed"
        detail = (
            file_analysis.get("error")
            or file_security.get("message")
            or "Supported file processing failed. Do not treat this attachment as cleared or safe."
        )
    else:
        return None, None, None

    stages = result.get("processing_stages")
    stages = [dict(stage) for stage in stages if isinstance(stage, dict)] if isinstance(stages, list) else []
    if not stages:
        stages = []
    for stage in stages:
        stage_id = stage.get("id")
        if target == "partial" and stage_id == "file_inspection":
            stage["status"] = "warning"
        elif target in {"unsupported", "failed"} and stage_id == "file_inspection":
            stage["status"] = "failed"
        elif target == "timeout" and stage_id == "local_llm_analysis":
            stage["status"] = "failed"
        elif stage.get("status") in {"pending", "running", "waiting"}:
            stage["status"] = "skipped"

    return target, str(detail), json.dumps(stages, ensure_ascii=False)


# ============================================================
# TIME
# ============================================================

def get_ist_time():
    """
    Return current time in Indian Standard Time.
    """
    return datetime.now(
        ZoneInfo("Asia/Kolkata")
    ).strftime("%Y-%m-%d %H:%M:%S")


# ============================================================
# DATABASE CONNECTION
# ============================================================

def get_connection(database_path=None):
    """
    Create and return a SQLite database connection.
    """
    path = database_path or DATABASE_NAME
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    connection = sqlite3.connect(
        path, timeout=10
    )

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")

    return connection


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

def initialize_database(database_path=None):

    database_path = database_path or DATABASE_NAME
    os.makedirs(
        os.path.dirname(os.path.abspath(database_path)),
        exist_ok=True
    )

    connection = get_connection(database_path)
    try:
        # WAL lets a message commit while other connections read histories or
        # saved reports. Set it once at initialization, never on each request.
        connection.execute("PRAGMA journal_mode = WAL")
        _initialize_database_schema(connection)
    finally:
        # Failed migrations must release SQLite locks as well as successful ones.
        connection.close()


def _initialize_database_schema(connection):

    _preserve_legacy_confidence_history(connection)

    existing_tables = {
        row["name"]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    existing_chat_state_columns = (
        {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(user_chat_state)"
            ).fetchall()
        }
        if "user_chat_state" in existing_tables
        else set()
    )
    seed_existing_chats_as_read = (
        "messages" in existing_tables
        and "last_read_message_id" not in existing_chat_state_columns
    )

    # ========================================================
    # 1. USERS
    # ========================================================

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    user_columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(users)").fetchall()
    }
    if "is_active" not in user_columns:
        connection.execute(
            "ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1"
        )

    # Account protection preferences are additive; saved-contact analysis is a
    # fixed privacy policy and cannot be enabled through persisted settings.
    connection.execute("""
        CREATE TABLE IF NOT EXISTS user_security_settings (
            user_id INTEGER PRIMARY KEY REFERENCES users(user_id),
            ai_protection_enabled INTEGER NOT NULL DEFAULT 1 CHECK (ai_protection_enabled IN (0, 1)),
            unknown_sender_scanning_enabled INTEGER NOT NULL DEFAULT 1 CHECK (unknown_sender_scanning_enabled IN (0, 1)),
            security_notifications_enabled INTEGER NOT NULL DEFAULT 1 CHECK (security_notifications_enabled IN (0, 1)),
            dark_mode_enabled INTEGER NOT NULL DEFAULT 1 CHECK (dark_mode_enabled IN (0, 1)),
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)

    settings_columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(user_security_settings)").fetchall()
    }
    if "dark_mode_enabled" not in settings_columns:
        connection.execute(
            "ALTER TABLE user_security_settings ADD COLUMN dark_mode_enabled "
            "INTEGER NOT NULL DEFAULT 1 CHECK (dark_mode_enabled IN (0, 1))"
        )

    # ========================================================
    # 2. CONTACTS
    # ========================================================

    connection.execute("""
        CREATE TABLE IF NOT EXISTS contacts (
            contact_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            contact_user_id INTEGER NOT NULL,
            saved_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            UNIQUE(user_id, contact_user_id),

            FOREIGN KEY (user_id)
                REFERENCES users(user_id),

            FOREIGN KEY (contact_user_id)
                REFERENCES users(user_id)
        )
    """)

    # ========================================================
    # 3. CHATS
    # ========================================================

    connection.execute("""
        CREATE TABLE IF NOT EXISTS chats (
            chat_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user1_id INTEGER NOT NULL,
            user2_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (user1_id)
                REFERENCES users(user_id),

            FOREIGN KEY (user2_id)
                REFERENCES users(user_id)
        )
    """)

    # ========================================================
    # 4. MESSAGES
    # ========================================================

    connection.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            message_id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id INTEGER NOT NULL,
            message_number INTEGER NOT NULL DEFAULT 0,
            sender_id INTEGER NOT NULL,
            message_text TEXT,
            attachment_type TEXT,
            attachment_path TEXT,
            attachment_name TEXT,
            client_message_id TEXT,
            url TEXT,
            sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (chat_id)
                REFERENCES chats(chat_id),

            FOREIGN KEY (sender_id)
                REFERENCES users(user_id)
        )
    """)

    message_columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(messages)").fetchall()
    }
    if "message_number" not in message_columns:
        connection.execute(
            "ALTER TABLE messages ADD COLUMN message_number INTEGER NOT NULL DEFAULT 0"
        )
        # Existing message IDs remain immutable primary keys. This separate
        # per-chat display sequence is backfilled once for legacy databases.
        for chat in connection.execute(
            "SELECT DISTINCT chat_id FROM messages ORDER BY chat_id"
        ).fetchall():
            rows = connection.execute(
                "SELECT message_id FROM messages WHERE chat_id = ? ORDER BY message_id",
                (chat["chat_id"],),
            ).fetchall()
            connection.executemany(
                "UPDATE messages SET message_number = ? WHERE message_id = ?",
                [(number, row["message_id"]) for number, row in enumerate(rows, 1)],
            )

    # Per-user state keeps shared messages available to the other participant.
    connection.execute("""
        CREATE TABLE IF NOT EXISTS user_chat_state (
            user_id INTEGER NOT NULL,
            chat_id INTEGER NOT NULL,
            cleared_through_message_id INTEGER NOT NULL DEFAULT 0,
            deleted_through_message_id INTEGER,
            message_number_offset INTEGER NOT NULL DEFAULT 0,
            last_read_message_id INTEGER NOT NULL DEFAULT 0,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (user_id, chat_id),
            FOREIGN KEY (user_id) REFERENCES users(user_id),
            FOREIGN KEY (chat_id) REFERENCES chats(chat_id)
        )
    """)

    chat_state_columns = {
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(user_chat_state)"
        ).fetchall()
    }
    if "last_read_message_id" not in chat_state_columns:
        connection.execute(
            "ALTER TABLE user_chat_state ADD COLUMN last_read_message_id INTEGER NOT NULL DEFAULT 0"
        )
    if "message_number_offset" not in chat_state_columns:
        connection.execute(
            "ALTER TABLE user_chat_state ADD COLUMN message_number_offset INTEGER NOT NULL DEFAULT 0"
        )
        connection.execute("""
            UPDATE user_chat_state
            SET message_number_offset = COALESCE((
                SELECT MAX(messages.message_number)
                FROM messages
                WHERE messages.chat_id = user_chat_state.chat_id
                  AND messages.message_id <= MAX(
                      user_chat_state.cleared_through_message_id,
                      COALESCE(user_chat_state.deleted_through_message_id, 0)
                  )
            ), 0)
        """)

    # Authenticated standalone uploads can be removed with their owning account.
    connection.execute("""
        CREATE TABLE IF NOT EXISTS uploaded_files (
            file_id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            file_path TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (owner_id) REFERENCES users(user_id)
        )
    """)

    message_columns = {
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(messages)"
        ).fetchall()
    }
    if "attachment_name" not in message_columns:
        connection.execute(
            "ALTER TABLE messages ADD COLUMN attachment_name TEXT"
        )
    if "client_message_id" not in message_columns:
        connection.execute(
            "ALTER TABLE messages ADD COLUMN client_message_id TEXT"
        )
    connection.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_sender_client_message_id
        ON messages(sender_id, client_message_id)
        WHERE client_message_id IS NOT NULL
        """
    )

    # ========================================================
    # 5. AI ANALYSIS
    # ========================================================

    connection.execute("""
        CREATE TABLE IF NOT EXISTS ai_analysis (
            analysis_id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id INTEGER NOT NULL,
            analysis_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            threat_category TEXT,
            risk_level TEXT,
            confidence REAL,
            explanation TEXT,
            analysis_result TEXT,

            FOREIGN KEY (message_id)
                REFERENCES messages(message_id)
        )
    """)

    # Automatic receiver-side analysis is tied to the persistent message ID,
    # not to a chat-fetch request. This lets a worker survive navigation and
    # lets startup recover jobs interrupted by a backend restart.
    connection.execute("""
        CREATE TABLE IF NOT EXISTS analysis_jobs (
            job_id TEXT PRIMARY KEY,
            message_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'unsupported', 'timeout', 'failed', 'cancelled', 'deleted')),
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
            FOREIGN KEY (message_id) REFERENCES messages(message_id) ON DELETE CASCADE,
            FOREIGN KEY (recipient_id) REFERENCES users(user_id)
        )
    """)

    analysis_job_columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(analysis_jobs)").fetchall()
    }
    if "force_refresh" not in analysis_job_columns:
        connection.execute(
            "ALTER TABLE analysis_jobs ADD COLUMN force_refresh INTEGER NOT NULL DEFAULT 0"
        )

    analysis_jobs_schema = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'analysis_jobs'"
    ).fetchone()["sql"] or ""
    analysis_jobs_foreign_keys = connection.execute(
        "PRAGMA foreign_key_list(analysis_jobs)"
    ).fetchall()
    message_foreign_key_cascades = any(
        row["table"] == "messages"
        and row["from"] == "message_id"
        and row["to"] == "message_id"
        and str(row["on_delete"]).upper() == "CASCADE"
        for row in analysis_jobs_foreign_keys
    )
    normalized_analysis_jobs_schema = analysis_jobs_schema.lower()
    supports_terminal_analysis_states = all(
        f"'{status}'" in normalized_analysis_jobs_schema
        for status in ("partial", "unsupported", "timeout")
    )
    if (
        "deleted" not in normalized_analysis_jobs_schema
        or not message_foreign_key_cascades
        or not supports_terminal_analysis_states
    ):
        connection.execute("""
            CREATE TABLE analysis_jobs_migration (
                job_id TEXT PRIMARY KEY,
                message_id INTEGER NOT NULL,
                recipient_id INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN ('queued', 'running', 'completed', 'partial', 'unsupported', 'timeout', 'failed', 'cancelled', 'deleted')
                ),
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
                FOREIGN KEY (message_id) REFERENCES messages(message_id) ON DELETE CASCADE,
                FOREIGN KEY (recipient_id) REFERENCES users(user_id)
            )
        """)
        connection.execute("""
            INSERT INTO analysis_jobs_migration
                (job_id, message_id, recipient_id, status, progress_json,
                 progress_percent, error, force_refresh, attempt_count,
                 worker_token, created_at, updated_at, started_at, finished_at)
            SELECT job_id, message_id, recipient_id, status, progress_json,
                   progress_percent, error, force_refresh, attempt_count,
                   worker_token, created_at, updated_at, started_at, finished_at
            FROM analysis_jobs
        """)
        connection.execute("DROP TABLE analysis_jobs")
        connection.execute(
            "ALTER TABLE analysis_jobs_migration RENAME TO analysis_jobs"
        )

    # Additive migration for databases created by earlier project versions.
    analysis_columns = {
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(ai_analysis)"
        ).fetchall()
    }
    if "analysis_result" not in analysis_columns:
        connection.execute(
            "ALTER TABLE ai_analysis ADD COLUMN analysis_result TEXT"
        )
    if "recipient_id" not in analysis_columns:
        connection.execute(
            "ALTER TABLE ai_analysis ADD COLUMN recipient_id INTEGER REFERENCES users(user_id)"
        )

    # ========================================================
    # 6. REPORTS
    # ========================================================

    connection.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            report_id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_number INTEGER NOT NULL DEFAULT 0,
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
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL,
            FOREIGN KEY (sender_id)
                REFERENCES users(user_id)
        )
    """)

    report_columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(reports)").fetchall()
    }
    if "recipient_id" not in report_columns:
        connection.execute(
            "ALTER TABLE reports ADD COLUMN recipient_id INTEGER REFERENCES users(user_id)"
        )

    report_columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(reports)").fetchall()
    }
    report_number_missing_before_snapshot_migration = "report_number" not in report_columns
    if "analysis_result" not in report_columns:
        connection.execute("ALTER TABLE reports ADD COLUMN analysis_result TEXT")

    # Backfill legacy analysis/report ownership from the receiving side of each
    # shared chat so old reports remain visible only to their intended recipient.
    connection.execute("""
        UPDATE ai_analysis
        SET recipient_id = (
            SELECT CASE
                WHEN chats.user1_id = messages.sender_id THEN chats.user2_id
                ELSE chats.user1_id
            END
            FROM messages
            JOIN chats ON chats.chat_id = messages.chat_id
            WHERE messages.message_id = ai_analysis.message_id
        )
        WHERE recipient_id IS NULL
    """)
    connection.execute("""
        UPDATE reports
        SET recipient_id = (
            SELECT ai_analysis.recipient_id
            FROM ai_analysis
            WHERE ai_analysis.analysis_id = reports.analysis_id
        )
        WHERE recipient_id IS NULL
    """)

    # Reports are historical records. Copy the complete assessment into each
    # report and remove the analysis foreign key from legacy schemas so report
    # access does not depend on the source analysis or message still existing.
    connection.execute("""
        UPDATE reports
        SET analysis_result = (
            SELECT ai_analysis.analysis_result
            FROM ai_analysis
            WHERE ai_analysis.analysis_id = reports.analysis_id
        )
        WHERE analysis_result IS NULL
    """)
    report_foreign_keys = connection.execute(
        "PRAGMA foreign_key_list(reports)"
    ).fetchall()
    reports_rebuilt_for_snapshot = any(
        row["table"] == "ai_analysis" for row in report_foreign_keys
    )
    if reports_rebuilt_for_snapshot:
        report_columns = [
            row["name"]
            for row in connection.execute("PRAGMA table_info(reports)").fetchall()
        ]
        columns_sql = ", ".join(f'"{name}"' for name in report_columns)
        connection.execute("SAVEPOINT reports_historical_snapshot")
        try:
            # Copying retained rows cannot recover IDs of deleted reports. Keep
            # the AUTOINCREMENT high-water mark across the legacy table rebuild
            # so an old report URL can never identify a newly created report.
            previous_report_sequence = None
            if connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'"
            ).fetchone():
                previous_report_sequence = connection.execute(
                    "SELECT MAX(seq) AS seq FROM sqlite_sequence WHERE name = 'reports'"
                ).fetchone()["seq"]
            connection.execute("""
                CREATE TABLE reports_without_analysis_fk (
                    report_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    report_number INTEGER NOT NULL DEFAULT 0,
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
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP NOT NULL,
                    recipient_id INTEGER REFERENCES users(user_id),
                    analysis_result TEXT,
                    FOREIGN KEY (sender_id) REFERENCES users(user_id)
                )
            """)
            connection.execute(
                f"INSERT INTO reports_without_analysis_fk ({columns_sql}) "
                f"SELECT {columns_sql} FROM reports"
            )
            connection.execute("DROP TABLE reports")
            connection.execute(
                "ALTER TABLE reports_without_analysis_fk RENAME TO reports"
            )
            if previous_report_sequence is not None:
                sequence_update = connection.execute(
                    "UPDATE sqlite_sequence SET seq = MAX(COALESCE(seq, 0), ?) WHERE name = 'reports'",
                    (previous_report_sequence,),
                )
                if sequence_update.rowcount == 0:
                    connection.execute(
                        "INSERT INTO sqlite_sequence(name, seq) VALUES ('reports', ?)",
                        (previous_report_sequence,),
                    )
            connection.execute("RELEASE SAVEPOINT reports_historical_snapshot")
        except Exception:
            connection.execute("ROLLBACK TO SAVEPOINT reports_historical_snapshot")
            connection.execute("RELEASE SAVEPOINT reports_historical_snapshot")
            raise

    if reports_rebuilt_for_snapshot and report_number_missing_before_snapshot_migration:
        recipients = connection.execute(
            "SELECT DISTINCT recipient_id FROM reports WHERE recipient_id IS NOT NULL"
        ).fetchall()
        for recipient in recipients:
            rows = connection.execute(
                "SELECT report_id FROM reports WHERE recipient_id = ? ORDER BY created_at, report_id",
                (recipient["recipient_id"],),
            ).fetchall()
            connection.executemany(
                "UPDATE reports SET report_number = ? WHERE report_id = ?",
                [(number, row["report_id"]) for number, row in enumerate(rows, 1)],
            )

    report_columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(reports)").fetchall()
    }
    if "report_number" not in report_columns:
        connection.execute(
            "ALTER TABLE reports ADD COLUMN report_number INTEGER NOT NULL DEFAULT 0"
        )
        recipients = connection.execute(
            "SELECT DISTINCT recipient_id FROM reports WHERE recipient_id IS NOT NULL"
        ).fetchall()
        for recipient in recipients:
            rows = connection.execute(
                "SELECT report_id FROM reports WHERE recipient_id = ? ORDER BY created_at, report_id",
                (recipient["recipient_id"],),
            ).fetchall()
            connection.executemany(
                "UPDATE reports SET report_number = ? WHERE report_id = ?",
                [(number, row["report_id"]) for number, row in enumerate(rows, 1)],
            )

    connection.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_chat_message_number
        ON messages(chat_id, message_number)
        WHERE message_number > 0
    """)
    # Conversation previews use timestamp ordering, including incoming-only
    # previews. Avoid sorting each complete history during repeated list polls.
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_messages_chat_sent
        ON messages(chat_id, sent_at DESC, message_id DESC)
    """)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_messages_chat_id_cursor
        ON messages(chat_id, message_id DESC)
    """)
    # Participant lookups power the chat list and the distinct unknown-sender
    # dashboard metric. Keep both sides indexed for the user1 OR user2 filter.
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_chats_user1_id
        ON chats(user1_id)
    """)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_chats_user2_id
        ON chats(user2_id)
    """)
    # Dashboard aggregates and recent report lookups are scoped by recipient.
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_reports_recipient_status_expiry
        ON reports(recipient_id, sender_status, expires_at)
    """)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_reports_recipient_analysis_report
        ON reports(recipient_id, analysis_id, sender_status, report_id DESC)
    """)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_reports_recipient_recent_snapshot
        ON reports(recipient_id, analysis_date DESC, analysis_time DESC, report_id DESC)
    """)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_ai_analysis_recipient_message
        ON ai_analysis(recipient_id, message_id, analysis_id DESC)
    """)
    # Recent activity is sorted by the same timestamp expression as the
    # dashboard query; this avoids sorting every job for the current user.
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_analysis_jobs_recipient_recent
        ON analysis_jobs(
            recipient_id,
            COALESCE(finished_at, updated_at) DESC,
            job_id DESC
        )
    """)
    connection.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_reports_recipient_report_number
        ON reports(recipient_id, report_number)
        WHERE recipient_id IS NOT NULL AND report_number > 0
    """)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_analysis_jobs_recipient_message
        ON analysis_jobs(recipient_id, message_id)
    """)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_analysis_jobs_status_updated
        ON analysis_jobs(status, updated_at)
    """)

    if seed_existing_chats_as_read:
        # The previous schema had no read tracking. Seed the one-time migration
        # at each chat's current end so old history does not appear newly unread.
        connection.execute("""
            UPDATE user_chat_state
            SET last_read_message_id = MAX(
                COALESCE(last_read_message_id, 0),
                COALESCE((
                    SELECT MAX(messages.message_id)
                    FROM messages
                    WHERE messages.chat_id = user_chat_state.chat_id
                ), 0)
            )
        """)
        connection.execute("""
            INSERT OR IGNORE INTO user_chat_state
                (user_id, chat_id, cleared_through_message_id,
                 deleted_through_message_id, last_read_message_id, updated_at)
            SELECT participant.user_id,
                   participant.chat_id,
                   0,
                   NULL,
                   COALESCE(MAX(messages.message_id), 0),
                   CURRENT_TIMESTAMP
            FROM (
                SELECT chat_id, user1_id AS user_id FROM chats
                UNION ALL
                SELECT chat_id, user2_id AS user_id FROM chats
            ) AS participant
            LEFT JOIN messages ON messages.chat_id = participant.chat_id
            GROUP BY participant.user_id, participant.chat_id
        """)

    # Earlier reports stored the model's "No Threat Detected" / "Low" output
    # beside an "Unable to Determine" verdict. Preserve that output in explicit
    # model_* fields and align saved category/risk columns with the final verdict.
    for table_name, id_column in (("ai_analysis", "analysis_id"), ("reports", "report_id")):
        legacy_rows = connection.execute(
            f"SELECT {id_column}, threat_category, risk_level, analysis_result "
            f"FROM {table_name} WHERE analysis_result LIKE ?",
            ("%Unable to Determine%",),
        ).fetchall()
        for row in legacy_rows:
            normalized_result, category, risk, changed = _separate_provisional_model_output(
                row["analysis_result"],
                fallback_category=row["threat_category"],
                fallback_risk=row["risk_level"],
            )
            if not changed:
                continue
            connection.execute(
                f"UPDATE {table_name} SET threat_category = ?, risk_level = ?, analysis_result = ? "
                f"WHERE {id_column} = ?",
                (category, risk, normalized_result, row[id_column]),
            )

    # Old workers collapsed partial, unsupported, and timeout results into
    # "failed". Recover the precise terminal state from the saved analysis.
    stale_jobs = connection.execute(
        """
        SELECT analysis_jobs.job_id, analysis_jobs.status,
               analysis_jobs.progress_json, analysis_jobs.progress_percent,
               analysis_jobs.error, ai_analysis.analysis_result
        FROM analysis_jobs
        JOIN ai_analysis
          ON ai_analysis.message_id = analysis_jobs.message_id
         AND ai_analysis.recipient_id = analysis_jobs.recipient_id
        WHERE analysis_jobs.status IN ('completed', 'failed')
        """
    ).fetchall()
    from backend.analysis_progress import calculate_stage_progress

    for row in stale_jobs:
        terminal_status, detail, serialized_stages = _saved_analysis_job_terminal_state(
            row["analysis_result"]
        )
        if terminal_status is None or terminal_status == row["status"]:
            continue
        try:
            stages = json.loads(serialized_stages or "[]")
        except (TypeError, json.JSONDecodeError):
            stages = []
        metrics = calculate_stage_progress(stages, terminal_status)
        connection.execute(
            """
            UPDATE analysis_jobs
            SET status = ?, progress_json = ?, progress_percent = ?,
                error = ?, finished_at = COALESCE(finished_at, ?),
                worker_token = NULL, updated_at = ?
            WHERE job_id = ?
            """,
            (
                terminal_status,
                serialized_stages,
                metrics["progress_percent"],
                detail,
                get_ist_time(),
                get_ist_time(),
                row["job_id"],
            ),
        )

    _migrate_confidence_fields(connection)

    # Lists read this small derived projection instead of parsing every saved
    # evidence tree. Backfill is additive and never changes report identities.
    from backend.report_summary import initialize_report_summary_index
    initialize_report_summary_index(connection)
    connection.execute("CREATE INDEX IF NOT EXISTS idx_reports_expiry ON reports(expires_at)")

    connection.commit()


# ============================================================
# DIRECT EXECUTION
# ============================================================

if __name__ == "__main__":

    initialize_database()

    print("Database initialized successfully.")
    print(f"Database location: {DATABASE_NAME}")
