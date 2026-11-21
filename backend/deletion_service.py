"""Transactional, receiver-scoped deletion operations for SecureChat."""

import os
import sqlite3
from typing import Any


class ChatNotFoundError(LookupError):
    pass


class NotChatParticipantError(PermissionError):
    pass


class AccountNotFoundError(LookupError):
    pass


class AccountAlreadyDeletedError(ValueError):
    pass


class ReportNotFoundError(LookupError):
    pass


def _begin_immediate(connection: sqlite3.Connection) -> None:
    if not connection.in_transaction:
        connection.execute("BEGIN IMMEDIATE")


def renumber_reports_for_user(connection: sqlite3.Connection, user_id: int) -> None:
    """Compact saved display numbers without changing report primary keys."""
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(reports)").fetchall()
    }
    if "report_number" not in columns:
        return

    report_ids = [
        row["report_id"]
        for row in connection.execute(
            "SELECT report_id FROM reports WHERE recipient_id = ? ORDER BY created_at, report_id",
            (user_id,),
        ).fetchall()
    ]
    # Move out of the positive unique-index range before compacting so even
    # unusual legacy numberings cannot collide during the update.
    connection.executemany(
        "UPDATE reports SET report_number = ? WHERE report_id = ? AND recipient_id = ?",
        [(-report_id, report_id, user_id) for report_id in report_ids],
    )
    connection.executemany(
        "UPDATE reports SET report_number = ? WHERE report_id = ? AND recipient_id = ?",
        [(number, report_id, user_id) for number, report_id in enumerate(report_ids, 1)],
    )


def prune_expired_reports_for_user(
    connection: sqlite3.Connection,
    user_id: int,
    now: str,
) -> int:
    """Apply existing retention before a user reads compact report numbers.

    Most reads return after an indexed existence check. Only a collection with
    expired records acquires the write transaction needed to delete and compact
    it; report IDs and the remaining saved snapshots are never rewritten.
    """
    expired = connection.execute(
        "SELECT 1 FROM reports WHERE recipient_id = ? AND expires_at <= ? LIMIT 1",
        (user_id, now),
    ).fetchone()
    if expired is None:
        return 0

    _begin_immediate(connection)
    with connection:
        cursor = connection.execute(
            "DELETE FROM reports WHERE recipient_id = ? AND expires_at <= ?",
            (user_id, now),
        )
        if cursor.rowcount:
            renumber_reports_for_user(connection, user_id)
        return cursor.rowcount


def delete_report_for_user(
    connection: sqlite3.Connection,
    user_id: int,
    report_id: int,
) -> int:
    """Permanently remove one report owned by the authenticated recipient."""
    _begin_immediate(connection)
    with connection:
        cursor = connection.execute(
            "DELETE FROM reports WHERE report_id = ? AND recipient_id = ?",
            (report_id, user_id),
        )
        if cursor.rowcount == 0:
            raise ReportNotFoundError("Report not found")
        renumber_reports_for_user(connection, user_id)
        return cursor.rowcount


def delete_all_reports_for_user(
    connection: sqlite3.Connection,
    user_id: int,
) -> int:
    """Permanently remove all reports owned by the authenticated recipient."""
    _begin_immediate(connection)
    with connection:
        cursor = connection.execute(
            "DELETE FROM reports WHERE recipient_id = ?",
            (user_id,),
        )
        return cursor.rowcount


def _require_chat_participant(
    connection: sqlite3.Connection,
    user_id: int,
    chat_id: int,
) -> sqlite3.Row:
    chat = connection.execute(
        "SELECT chat_id, user1_id, user2_id FROM chats WHERE chat_id = ?",
        (chat_id,),
    ).fetchone()
    if chat is None:
        raise ChatNotFoundError("Chat not found")
    if user_id not in (chat["user1_id"], chat["user2_id"]):
        raise NotChatParticipantError("User is not a participant in this chat")
    return chat


def _mark_hidden_analysis_jobs_deleted(
    connection: sqlite3.Connection,
    user_id: int,
    chat_id: int,
    through_message_id: int,
) -> None:
    tables = {
        row["name"]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    if "analysis_jobs" not in tables or through_message_id <= 0:
        return
    connection.execute(
        """
        UPDATE analysis_jobs
        SET status = 'deleted', progress_percent = MIN(progress_percent, 99),
            error = 'The source message was cleared or deleted for this recipient.',
            worker_token = NULL, finished_at = CURRENT_TIMESTAMP,
            updated_at = CURRENT_TIMESTAMP
        WHERE recipient_id = ?
          AND status IN ('queued', 'running')
          AND message_id IN (
              SELECT message_id FROM messages
              WHERE chat_id = ? AND message_id <= ?
          )
        """,
        (user_id, chat_id, through_message_id),
    )


def clear_chat_for_user(
    connection: sqlite3.Connection,
    user_id: int,
    chat_id: int,
) -> dict[str, Any]:
    """Hide existing chat messages for one user and retain report history."""
    _begin_immediate(connection)
    _require_chat_participant(connection, user_id, chat_id)
    max_message_id = connection.execute(
        "SELECT COALESCE(MAX(message_id), 0) AS max_id FROM messages WHERE chat_id = ?",
        (chat_id,),
    ).fetchone()["max_id"]
    max_message_number = connection.execute(
        "SELECT COALESCE(MAX(message_number), 0) AS max_number FROM messages WHERE chat_id = ?",
        (chat_id,),
    ).fetchone()["max_number"] if "message_number" in {
        row["name"] for row in connection.execute("PRAGMA table_info(messages)").fetchall()
    } else 0
    _mark_hidden_analysis_jobs_deleted(
        connection, user_id, chat_id, max_message_id
    )
    connection.execute(
        """
        INSERT INTO user_chat_state
            (user_id, chat_id, cleared_through_message_id,
             deleted_through_message_id, message_number_offset,
             last_read_message_id, updated_at)
        VALUES (?, ?, ?, NULL, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(user_id, chat_id) DO UPDATE SET
            cleared_through_message_id = excluded.cleared_through_message_id,
            deleted_through_message_id = NULL,
            message_number_offset = excluded.message_number_offset,
            last_read_message_id = MAX(
                user_chat_state.last_read_message_id,
                excluded.last_read_message_id
            ),
            updated_at = CURRENT_TIMESTAMP
        """,
        (user_id, chat_id, max_message_id, max_message_number, max_message_id),
    )
    return {
        "chat_id": chat_id,
        "cleared_through_message_id": max_message_id,
        "analyses_removed": 0,
    }


def delete_chat_for_user(
    connection: sqlite3.Connection,
    user_id: int,
    chat_id: int,
) -> dict[str, Any]:
    """Hide a chat for one user while retaining its analysis report history."""
    _begin_immediate(connection)
    _require_chat_participant(connection, user_id, chat_id)
    previous = connection.execute(
        """
        SELECT cleared_through_message_id, deleted_through_message_id
        FROM user_chat_state WHERE user_id = ? AND chat_id = ?
        """,
        (user_id, chat_id),
    ).fetchone()
    max_message_id = connection.execute(
        "SELECT COALESCE(MAX(message_id), 0) AS max_id FROM messages WHERE chat_id = ?",
        (chat_id,),
    ).fetchone()["max_id"]
    max_message_number = connection.execute(
        "SELECT COALESCE(MAX(message_number), 0) AS max_number FROM messages WHERE chat_id = ?",
        (chat_id,),
    ).fetchone()["max_number"] if "message_number" in {
        row["name"] for row in connection.execute("PRAGMA table_info(messages)").fetchall()
    } else 0
    _mark_hidden_analysis_jobs_deleted(
        connection, user_id, chat_id, max_message_id
    )
    deleted_through = max(
        max_message_id,
        previous["deleted_through_message_id"] or 0 if previous else 0,
    )
    cleared_through = previous["cleared_through_message_id"] if previous else 0
    connection.execute(
        """
        INSERT INTO user_chat_state
            (user_id, chat_id, cleared_through_message_id,
             deleted_through_message_id, message_number_offset, updated_at)
        VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(user_id, chat_id) DO UPDATE SET
            deleted_through_message_id = excluded.deleted_through_message_id,
            message_number_offset = excluded.message_number_offset,
            updated_at = CURRENT_TIMESTAMP
        """,
        (user_id, chat_id, cleared_through, deleted_through, max_message_number),
    )
    return {
        "chat_id": chat_id,
        "deleted_through_message_id": deleted_through,
        "analyses_removed": 0,
    }


def delete_account_for_user(
    connection: sqlite3.Connection,
    user_id: int,
    tombstone_username: str,
    replacement_password_hash: str,
) -> list[str]:
    """Revoke account credentials and remove data owned solely by that user.

    The inactive user row remains as a pseudonymous tombstone because shared
    chats and messages use its stable ID as a foreign key for the other party.
    """
    account = connection.execute(
        "SELECT user_id, is_active FROM users WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    if account is None:
        raise AccountNotFoundError("Account not found")
    if not account["is_active"]:
        raise AccountAlreadyDeletedError("Account is already deleted")

    owned_paths = [
        row["file_path"]
        for row in connection.execute(
            "SELECT file_path FROM uploaded_files WHERE owner_id = ?",
            (user_id,),
        ).fetchall()
    ]
    with connection:
        connection.execute(
            "DELETE FROM contacts WHERE user_id = ? OR contact_user_id = ?",
            (user_id, user_id),
        )
        connection.execute(
            "DELETE FROM user_chat_state WHERE user_id = ?",
            (user_id,),
        )
        connection.execute(
            "DELETE FROM user_security_settings WHERE user_id = ?",
            (user_id,),
        )
        connection.execute(
            "DELETE FROM reports WHERE recipient_id = ?",
            (user_id,),
        )
        connection.execute(
            "DELETE FROM ai_analysis WHERE recipient_id = ?",
            (user_id,),
        )
        connection.execute(
            "DELETE FROM uploaded_files WHERE owner_id = ?",
            (user_id,),
        )
        connection.execute(
            """
            UPDATE users
            SET name = 'Deleted Account', username = ?, password_hash = ?,
                is_active = 0, created_at = NULL
            WHERE user_id = ?
            """,
            (tombstone_username, replacement_password_hash, user_id),
        )
    return owned_paths


def unreferenced_file_paths(
    connection: sqlite3.Connection,
    candidate_paths: list[str],
    files_dir: str,
) -> list[str]:
    """Return safe candidates that have no remaining database references."""
    root = os.path.realpath(files_dir)
    candidates: list[str] = []
    seen: set[str] = set()
    for candidate in candidate_paths:
        path = os.path.realpath(candidate)
        if path in seen:
            continue
        seen.add(path)
        try:
            if os.path.commonpath((root, path)) != root:
                continue
        except ValueError:
            continue

        referenced = connection.execute(
            """
            SELECT 1 FROM messages WHERE attachment_path = ?
            UNION ALL
            SELECT 1 FROM uploaded_files WHERE file_path = ?
            LIMIT 1
            """,
            (path, path),
        ).fetchone()
        if referenced or not os.path.isfile(path):
            continue
        candidates.append(path)
    return candidates


def remove_unreferenced_files(
    connection: sqlite3.Connection,
    candidate_paths: list[str],
    files_dir: str,
) -> list[str]:
    """Remove tracked files only when no message or upload row still uses them."""
    removed: list[str] = []
    for path in unreferenced_file_paths(connection, candidate_paths, files_dir):
        try:
            os.remove(path)
            removed.append(path)
        except OSError:
            # The account is already disabled; leave a file-level cleanup
            # failure visible in the result without restoring credentials.
            continue
    return removed
