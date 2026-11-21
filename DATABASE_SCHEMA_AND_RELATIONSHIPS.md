# Database Schema and Relationships

**Database:** database/secure_messaging.db
**Backend implementation:** backend/database.py
**Inspection:** SQLite schema metadata opened with mode=ro. No application rows, usernames, message bodies, tokens, or secrets were displayed. The inspected database returned integrity_check=ok and zero foreign_key_check violations.

## Tables

The following is the inspected live database schema. It is not an ORM model. Timestamps are stored as SQLite timestamp/text values; backend-generated timestamps use India Standard Time in most application paths.

| Table | Primary key | Important columns and purpose |
|---|---|---|
| users | user_id | name, username (unique), password_hash, is_active, created_at. Inactive rows remain as pseudonymous tombstones after account deletion because shared messages and chats reference stable user IDs. |
| contacts | contact_id | user_id, contact_user_id, saved_at; unique directional pair. Both IDs reference users. |
| chats | chat_id | user1_id, user2_id, created_at. Both participants reference users. |
| messages | message_id | chat_id, sender_id, message_text, attachment_type/path/name, url, sent_at, client_message_id, message_number. Sender and chat references. |
| uploaded_files | file_id | owner_id, file_path, created_at. Tracks standalone uploads separately from message attachments. |
| ai_analysis | analysis_id | message_id, recipient_id, analysis_time, threat_category, risk_level, confidence, explanation, serialized analysis_result. Analysis is receiver scoped in application queries. |
| analysis_jobs | job_id | message_id, recipient_id, status, serialized stages, progress_percent, error, force_refresh, attempt_count, worker_token, created/updated/started/finished timestamps. UNIQUE(message_id, recipient_id). |
| reports | report_id | report_number, analysis_id, sender and receiver IDs/status, summary fields, evidence, explanation, created_at, expires_at, serialized analysis_result snapshot. |
| user_chat_state | composite (user_id, chat_id) | cleared/deleted/read message-ID watermarks, per-user message_number_offset, updated_at. |

The complete field list and actual SQLite types are available from PRAGMA table_info. The report snapshot migrations in backend/database.py add report ownership/snapshot fields and rebuild legacy report tables to remove a foreign key that would couple history to ai_analysis.

## Relationships

    users ──< contacts.user_id
    users ──< contacts.contact_user_id
    users ──< chats.user1_id / chats.user2_id
    chats ──< messages
    users ──< messages.sender_id
    messages ──< ai_analysis
    users ──< ai_analysis.recipient_id
    messages ──< analysis_jobs
    users ──< analysis_jobs.recipient_id
    users ──< reports.sender_id / reports.recipient_id
    users ──< uploaded_files.owner_id
    users + chats ──< user_chat_state

reports.analysis_id is a historical lookup value, not a foreign key. The live reports table has no FK to ai_analysis, messages, or chats. A report includes analysis_result and summary/evidence snapshots so the report list can still render if the source analysis row is unavailable.

## Actual foreign-key behavior

Every foreign key returned by PRAGMA foreign_key_list for the inspected live database uses NO ACTION. No ON DELETE CASCADE or SET NULL action was present. This includes analysis_jobs.message_id and report ownership references.

There is a concrete fresh-schema/live-schema mismatch:

- Fresh table creation in backend/database.py declares analysis_jobs.message_id REFERENCES messages(message_id) ON DELETE CASCADE.
- The current application DB has no ON DELETE action for that relationship.
- The additive migration rebuilds analysis_jobs only if its status CHECK lacks deleted. Because the inspected table already includes deleted, it does not reconcile the FK action.
- The current app’s chat clear/hide operations do not physically delete messages, so this difference does not cause the tested route to cascade-delete reports or jobs.
- A future physical message deletion would be constrained by the current NO ACTION foreign key while dependent job/analysis rows exist. It would not cascade in this live database.

This is a migration-consistency issue. Before any hard-delete feature, define whether analysis jobs should be deleted, marked deleted, or retained; preserve report snapshots if that is a requirement; then migrate a copy and run integrity and regression checks.

## Indexes observed

- idx_messages_sender_client_message_id: unique sender/client_message_id where client_message_id is not null.
- idx_messages_chat_message_number: unique chat/message_number where message_number > 0.
- idx_analysis_jobs_recipient_message: recipient_id, message_id.
- idx_analysis_jobs_status_updated: status, updated_at.
- idx_reports_recipient_report_number: unique recipient_id/report_number for non-null recipient and positive number.

The schema also includes constraints for unique usernames, unique contact pairs, unique analysis job pairs, and the analysis-job status CHECK. The persistent status values are queued, running, completed, failed, cancelled, and deleted.

## Message IDs versus display numbers

message_id is an immutable AUTOINCREMENT primary key across the whole database. message_number is a separate per-chat sequence assigned when a message is inserted. When a user clears or hides their view, user_chat_state.message_number_offset makes the displayed sequence start over for that user without renumbering the underlying rows.

Analysis jobs store message_id as their foreign key and return message_number separately. UI cards must be joined by message_id and label the message with message_number. A database ID such as 106 and display number such as 16 can both correctly refer to the same message; the bug occurs only if code treats these fields as interchangeable.

Reports use report_id as stable primary key and report_number as a recipient-specific display sequence. Deleting or expiring one report can renumber display numbers while report_id remains unchanged.

## Chat/message deletion and report survival

- DELETE /chats/{chat_id}/messages raises a per-user clear watermark. Existing shared messages remain in messages; the other participant’s view is not cleared. Active jobs for the cleared receiver are marked deleted.
- DELETE /chats/{chat_id} raises a per-user hidden watermark and hides the chat from that participant’s list. The chat row, shared messages, analysis rows, and reports are not physically removed.
- Reports have no message/chat foreign key and carry a data snapshot. The report endpoint uses the snapshot first and a LEFT JOIN fallback to ai_analysis.
- Therefore a report can survive deletion or hiding of its source conversation, subject to 30-day expiry and account deletion. Deleting the receiving account explicitly removes that account’s reports and receiver-owned analysis rows. This is a privacy/data-erasure policy, not a chat deletion side effect.
- Direct report deletion and delete-all-reports affect only the authenticated recipient’s reports.

## Report retention and numbering

The backend sets expires_at to the analysis timestamp plus 30 days. Expired records are deleted at startup, every 24 hours, during GET /reports, and before creating a new report for that recipient. The cleanup renumbers only that recipient’s display report_number values. It does not reset report_id.

Retention is not a separate scheduled service or file export. Reports and snapshots reside in SQLite. The frontend’s “Download printable report” creates an HTML Blob in the browser and does not create a file on the backend.

## Schema initialization and test safety

backend.main calls initialize_database() on import. Tests that import the app must redirect backend.database.DATABASE_NAME before import/discovery if the project database must remain untouched. The audit’s full backend suite did so and verified that the workspace DB timestamp did not change.

The standalone root script retention_test.py inserts a test report into database/secure_messaging.db and contains no cleanup. It was not executed.
