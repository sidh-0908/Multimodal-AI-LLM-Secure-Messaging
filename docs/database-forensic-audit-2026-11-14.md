# SecureChat AI database forensic audit — before repairs

Audit date: 14 November 2026, Asia/Calcutta. This report was saved before application code or historical data repairs. Implementation and final checks are recorded separately in [repair verification](database-forensic-repair-verification-2026-11-14.md).

## A. Database, running application, and backup

The application database is `C:\Users\Sidhu\Multimodal-AI-LLM-Secure-Messaging\database\secure_messaging.db`. `backend/database.py:14–28` derives this absolute path from the module location, not the working directory. `get_connection` uses it unless an explicit test path is supplied. No separate environment-selected development/production database is configured in the checked code.

The running Uvicorn process listens on `127.0.0.1:8000`, imports `backend.main:app`, and runs from this exact checkout. Its launcher uses this checkout's Python environment. Process IDs observed: 13828 (launcher), 10624 (reloader/listener), 20544 (worker). Process working directories were independently inspected with psutil. No SQLite handle happened to remain open during that inspection because connections are short-lived. Stronger runtime confirmation comes from authenticated, read-only API comparison: all 178 report keys, analysis keys, sender keys and collection numbers matched the backup across full lists, summary lists, ID feeds and every individual report endpoint. Tokens were held in memory and not logged.

A consistent backup was made using Python's `sqlite3.Connection.backup` from a `mode=ro`, `query_only=ON` source connection, before inventory or repairs:

- Backup: `.validation-database-audit/20261114T180132+0530/secure_messaging.backup.db`.
- Source size: 96,808,960 bytes; backup size: 96,808,960 bytes.
- Original source modification time: `2026-11-14T12:27:19.240248+00:00`.
- Backup metadata records source `PRAGMA database_list`, paths, sizes and timestamp.
- Backup opened successfully; `PRAGMA integrity_check` returned `ok`.

Other SQLite files exist under `.validation-*`: synthetic browser/performance databases, earlier application copies, and Chromium databases. These are distinct from the running application's deterministic path. Earlier application copies were read only as corroborating historical evidence; their records were not merged into the current database.

## B. Complete inventory

All 14 tables were inspected: 13 application tables and SQLite's internal sequence table. Total rows: **1,344**, comprising **1,338 application rows** and six sequence entries. All 178 existing reports were inspected, not sampled.

| Table | Rows | Purpose |
| --- | ---: | --- |
| users | 4 | Account principals |
| contacts | 2 | Directional saved contacts |
| chats | 3 | Participant pairs |
| messages | 308 | Chat messages and attachment references |
| uploaded_files | 0 | Standalone upload registry |
| ai_analysis | 181 | Receiver-owned analyses |
| analysis_jobs | 159 | Durable receiver workflow jobs |
| reports | 178 | Independent retained report snapshots |
| report_list_index | 178 | Derived list/search projection |
| report_list_index_metadata | 1 | Projection policy version |
| user_chat_state | 6 | Per-user visibility/read state |
| user_security_settings | 1 | Persisted receiver preferences |
| confidence_history | 317 | Archived original confidence snapshots |
| sqlite_sequence | 6 | AUTOINCREMENT high-water marks |

The complete [schema appendix](database-forensic-schema-2026-11-14.md) records every column/type/default/NOT NULL/primary key, foreign key action, UNIQUE index, CHECK expression and trigger. It includes per-column NULL and duplicate-frequency statistics without exposing account credentials or message bodies. There are 23 indexes, including implicit unique indexes, and seven triggers. The original CREATE statements are in [full schema SQL](database-forensic-schema-2026-11-14.sql).

Inspection used `sqlite_master`, `table_info`, `foreign_key_list`, `index_list`/`index_xinfo`, `sqlite_sequence`, `foreign_key_check` and `integrity_check`. Every declared CHECK expression and every PK/UNIQUE constraint was evaluated against existing rows: zero violations. Every stored JSON-bearing analysis/report/history/progress/summary field was parsed: zero malformed records.

`user_version=0`, `application_id=0`; the database has no complete versioned migration ledger. Current migrations infer legacy shapes through schema introspection. `schema_version` is SQLite's schema cookie, not a trustworthy application migration history.

## C. Relationships, attachments, duplicates and orphans

`PRAGMA foreign_key_check` returned no violations. Additional semantic joins found zero missing report analyses/owners/senders, wrong analysis owners, wrong message senders, report receivers outside the chat, nonparticipant message senders, duplicate chat pairs, duplicate contacts, duplicate client retry keys, duplicate message numbers per chat, duplicate analysis/message/recipient pairs, duplicate report/analysis/recipient pairs, or duplicate job/message/recipient pairs. All 178 reports have their list-index rows; there are no orphan list projections.

Reports intentionally retain snapshots without message/chat/analysis foreign keys. That preserves report history when source visibility changes; missing source rows would require context, not automatic deletion. In this snapshot, every current report's source analysis and message is present. `confidence_history` is likewise an archive, not an ordinary child table; all 157 archived original report identities match their current entity keys. The archive has 317 rows across both entity types.

All 289 distinct message attachment references resolve to existing files within `uploads/files`; zero missing or outside-managed files were found. Their absence from `uploaded_files` is supported by the code: the standalone upload route registers a row, while direct attachment sends use the message's attachment path. It is not a demonstrated dangling file relationship and no registry backfill is recommended.

The live `analysis_jobs.message_id` foreign key already uses `ON DELETE CASCADE`; the older general bug document's NO ACTION warning does not describe this snapshot. No schema rebuild is needed to reconcile it.

## D. Every report's identity and chronological history

The [complete report history CSV](database-forensic-report-history-2026-11-14.csv) contains all 178 rows in creation order, including permanent key, collection number, pre-fix label, observed API identity, analysis/message/chat/sender/recipient/file, classification, confidence, status, creation/analysis/expiry times, and snapshot hash. No update/delete timestamp column exists; those fields are recorded as unavailable rather than invented.

- Permanent report keys range from 137 through 317; all are distinct and strictly increasing with observed creation order.
- `sqlite_sequence.reports=317`, equal to the current maximum retained key.
- Recipient 1 owns 175 reports, with collection numbers 1–175. Recipient 3 owns three reports, with collection numbers 1–3. Collection numbers may repeat across different recipients; permanent keys do not.
- **All 178 reports have `report_number != report_id`.** This is the affected presentation count, not 178 corrupted primary keys.
- Example: report key **137**, collection number **1**, analysis 137, message 127, chat 1, sender 2, recipient 1. The pre-fix card says **Report #1**; the API and detail route identify **137**.
- Example: report key **317**, collection number **175**, analysis 317, message 308, chat 1, sender 2, recipient 1. The pre-fix card says **Report #175**; full/summary/detail/ID-feed APIs identify **317**.
- There are zero embedded report/analysis/message/sender/recipient identity contradictions and zero exact duplicate saved report snapshots.

Creation dates span `2026-10-20 14:42:53` to `2026-11-14 12:27:18` in UTC. `created_at` uses SQLite's UTC default; analysis/expiry fields use naive IST. After that documented conversion, all expiry deadlines are approximately 30 days from creation, with 0–5 seconds of analysis-to-insert delay. These are not 5½-hour timestamp corruptions. Refresh preserves the original expiry and creation fields even when analysis fields change.

Missing permanent ID ranges are **1–136**, **149**, **255**, and **260**. All four ranges were already absent in four older application-copy databases, including the available October 27 copy. Analyses 149/255/260 and their messages still exist, consistent with report-only deletion retaining source analysis. However, the exact deletion event/reason is not recorded and cannot be proved. Deleted/expired rows are not recoverable from the current table alone. AUTOINCREMENT gaps are legitimate and do not justify renumbering or restoring rows. There is no current evidence that retained keys were reused or rewritten.

## E. End-to-end identity trace

| Stage | Implementation and identity |
| --- | --- |
| Send text/attachment | `backend/main.py` send handlers commit the message and queue an eligible receiver job; sender/client UUID uniqueness makes repeated sends idempotent. |
| Unknown-sender policy | Queue creation checks directional saved contacts and receiver scanning preferences; one job per message/recipient. |
| Analyze/save | `_save_analysis_and_report` uses `BEGIN IMMEDIATE`, checks existing receiver analysis, inserts analysis and report in the same transaction. |
| Generate keys | Analysis uses `cursor.lastrowid`; report INSERT omits `report_id`, allowing SQLite AUTOINCREMENT to assign it. The persisted key is selected by analysis and recipient before commit. |
| Collection metadata | `MAX(report_number)+1` allocates an ordinal only. Insertion/deletion/expiry compact ordinals; this never generates permanent report keys. |
| Chat | `get_messages` joins the receiver's analysis, selects the actual matching `reports.report_id` and writes it into the chat analysis payload. |
| Lists/IDs/details | `/reports`, `/reports/ids`, `/reports/{report_id}` return the actual row key and enforce recipient ownership. Summary pages retain both fields. |
| Frontend | `formatReportLabel` currently labels with `report_number`; routes, keys, selection, delete, chat links and exports already use `report_id`. |
| Delete/expiry | Deletion scopes permanent key by authenticated recipient. Thirty-day cleanup selects `expires_at`, deletes only reports, and compacts remaining ordinals without changing their keys. |

Read-only live API comparison covered **all 178 report details**, both owners' full/summary lists and ID feeds. Every identity matched SQLite. Chat snapshots exposed 120 matching report links; 58 reports were not shown as active message analyses because of user visibility/contact policy. They remained retrievable by their report keys. No mismatch was observed in any visible chat link. No real reports were generated, deleted, expired or refreshed for this audit.

## F. Confirmed issues and minimum repairs

| Issue | Severity | Affected records/code | Root cause and recommended repair |
| --- | --- | --- | --- |
| Mutable ordinal presented as report identity | Medium | All 178 reports; `frontend/src/utils/reportNumber.ts`, Reports card/modal/delete headings | Card labels use `report_number`, while route/detail/export use `report_id`. Change labels to the permanent key and clarify the page subtitle. Preserve collection metadata and every database value. |
| Legacy migration can lower AUTOINCREMENT high-water | High for installations taking that migration; no proven affected retained rows here | `backend/database.py`, legacy reports snapshot rebuild | DROP/rename discards the old sequence when deleted IDs exceed retained MAX. An isolated reproduction deleted synthetic report 42, then real initialization lowered sequence 42→41, permitting reuse of 42. Preserve `max(previous_sequence, resulting_sequence)` transactionally, including an empty retained table; never lower/reset the sequence. |

The first issue is the confirmed cause of the reported display discrepancy. Historical documentation from October 25 explicitly described an ordinal label opening a different permanent-ID route. This establishes design provenance; the request's illustrative numbers are not asserted as actual affected records.

No historical key or foreign-reference repair is justified by the evidence. **Recommended historical record changes: zero.** The current schema already has the intended permanent key; no live table recreation or destructive migration is required. Before any later repair, preserve exact originals and a transactional mapping. Uncertain historical deletion/reuse provenance must remain flagged rather than guessed.

## G. Requested possible causes: evidence and disposition

| # | Hypothesis | Finding |
| ---: | --- | --- |
| 1 | Array index displayed as database ID | Eliminated: array index affects animation only. The confusing label comes from persisted collection metadata. |
| 2 | COUNT(*)+1 report keys | Eliminated in all inspected report creation paths. |
| 3 | MAX(id)+1 report keys | Eliminated; MAX is used only for the separate ordinal. |
| 4 | Concurrent report creation | Serialized by `BEGIN IMMEDIATE` and receiver-job uniqueness; no duplicate live pairs. Verify concurrent synthetic saves in regression tests. |
| 5 | Different inserted/returned key variable | Eliminated by transaction trace and all 178 live API comparisons. |
| 6 | Incorrect lastrowid capture | No demonstrated misuse; report ID is selected from the persisted row inside the transaction. |
| 7 | Message ID substituted | Eliminated in inspected chat/report paths and live visible links. |
| 8 | Report ID/array index confusion | No index-based routing or deletion. Mutable ordinal labels are confirmed. |
| 9 | Mixed legacy/current schema | Legacy migration exists; current rows and serialization are consistent. |
| 10 | Migration changes identifiers | Sequence preservation defect reproduced on synthetic legacy data. Actual historical reuse unverified; no retained-key rewrite found. |
| 11 | Another SQLite file used | Runtime checkout/path evidence and all-record live API comparison identify the audited database. Other files are isolated copies/fixtures. |
| 12 | Duplicate creation on retry | Current saves reuse receiver analysis; client retry IDs prevent duplicate sends. Zero duplicate current pairs. |
| 13 | Stale frontend cache | No proven identity defect: caches are account/revision scoped, mutations invalidate, wrong detail IDs are rejected. |
| 14 | Sorting/filtering wrong identity | Eliminated: sorting preserves keys; page merge uses report_id. Search currently accepts both identifiers but does not change lookup identity. |
| 15 | Deletion/cleanup changes numbering | Confirmed for ordinals only; permanent report keys stay stable. |
| 16 | API serializes wrong key column | Eliminated by full/summary/ID/detail checks against every report. |
| 17 | Cross-user/chat key sharing | Permanent keys unique, owned routes scoped; all semantic owner/chat checks passed. Shared ordinal values across recipients are intentional metadata. |

## H. Risks, limits and repair boundary

No actual primary-key corruption, missing attachment, invalid reference or malformed historical report was found. The absence of a full migration/deletion ledger limits proof of past deletion reasons and primary-key reuse. Current sequence correctness does not erase the demonstrated legacy migration risk.

The API write transaction currently prevents duplicate analysis/report pairs despite no separate unique index on those two historical tables. Since all pairs are consistent and the existing write path serializes retries, adding new live uniqueness constraints is not necessary for this focused repair. Concurrency and rollback behavior must be exercised using new synthetic records in a temporary database.

All deletion, expiration, concurrency and restart tests will use separate synthetic databases. The live database remains evidence, not destructive test data. The implementation must retain the existing security analysis, receiver ownership and 30-day policy, and prove that every original row is unchanged after verification.

Raw evidence, per-row fingerprints, full inventory, attachment checks, constraints and live API observations are stored beside the backup under `.validation-database-audit/20261114T180132+0530/`. These artifacts are ignored by Git. Password hashes, signing keys, tokens and message bodies are not printed in this report.
