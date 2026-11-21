# Known Bugs and Fix Plan

This report separates the reported historical symptoms from the current checked-out behavior. The current implementation has already replaced request-triggered analysis with persistent receiver jobs and snapshot-first message loading. No application fixes were made during this documentation audit.

## A. Phantom analysis card when opening a chat

**Historical symptom:** The chat showed “Waiting for the active security analysis” even though no new incoming analysis was underway.

**Historical cause:** In the earlier request-scoped flow, GET /messages/{chat_id} could run receiver analysis while fetching conversation history. The progress session could also represent a waiter without tying it to a currently visible eligible message. A normal chat open or refresh could therefore create or retain progress that looked like active work.

**Current status:** Addressed in source. Current GET /messages/{chat_id} builds a chronological database snapshot and does not call the analysis scheduler. It returns receiver-owned saved analysis. Automatic work is created during a successful message-send transaction. The separate GET /chats/{chat_id}/analysis-jobs route returns persisted jobs and filters them to the authenticated recipient’s visible incoming unknown-sender messages. The UI maps cards to message_id.

**Evidence:** backend/main.py comments immediately above the snapshot route and handlers get_messages, _queue_received_message_analysis, get_chat_analysis_jobs; frontend/src/pages/Chats.tsx snapshot-first flow; frontend/src/components/chat/AnalysisProgress.tsx.

**Regression test:** Existing backend test_chat_sections_unread.py verifies that opening/fetching a chat does not call run_security_analysis and that only sent unknown-sender messages queue jobs. Keep a route-level test asserting GET /messages never inserts/schedules work and no progress card appears when the jobs endpoint returns no eligible rows.

## B. Reopening a chat loses the saved result and shows stale waiting

**Historical symptom:** After navigation away and back, a completed result could be replaced by a waiting indicator.

**Historical cause:** Progress was attached to an in-memory request ID with a time-to-live. That session was not a durable result record and could be missing after navigation, timeout, or backend restart. If the UI used the progress snapshot as the source of truth, it could not reconstruct completed state reliably.

**Current status:** Addressed in source. ai_analysis persists the receiver result; get_messages joins only the authenticated receiver’s analysis row. analysis_jobs persists stage/status/progress, and its unique key is (message_id, recipient_id). The chat page loads the message snapshot first, then job state. A completed analysis is rendered on its message; the premium progress card is rendered only for the matching queued/running job and uses its persisted stage states and calculated percentage. Terminal jobs never leave a live progress card.

**Evidence:** backend/database.py ai_analysis and analysis_jobs schema; backend/main.py get_messages and get_chat_analysis_jobs; frontend/src/services/chatService.ts getMessages/getAnalysisJobs; frontend/src/pages/Chats.tsx merge by message_id; frontend/src/components/chat/AnalysisProgress.tsx renders actual stage data without timer/random progress.

**Regression test:** Existing backend tests cover persisted receiver results, reopen/re-fetch snapshots, and job status. Add a real browser reload test after a completed analysis and verify the result remains attached to the same message with no active spinner. The browser test was not run in this audit.

## C. Message number in UI differs from the status identifier

**Observed behavior:** A message can be shown as “Message #16” while backend diagnostics contain ID 106.

**Confirmed cause:** These are different database fields with different purposes. message_id is a global persistent primary key. message_number is a per-chat display sequence. user_chat_state.message_number_offset adjusts visible numbering after that user clears or hides history. The values can legitimately differ.

**Historical defect:** Earlier UI/status paths mixed internal IDs with display labels or rendered the job at a different timeline position. The distinction was obscured by request-scoped progress data.

**Current status:** Correctly modeled in primary progress payloads: backend returns both IDs; frontend keys by message_id and labels with message_number. The focused frontend test supplies message_id=900 and message_number=2 and asserts that “Message #900” is absent while “Message #2” is present. Transient refresh text should still be reviewed because some progress strings are constructed with the internal ID.

**Evidence:** backend/database.py message_number migration/index; backend/main.py get_messages and get_chat_analysis_jobs; frontend/src/pages/Chats.tsx analysisJobsByMessageId; frontend/tests/analysis-progress.test.mjs.

**Regression test:** Preserve the existing mismatch test and add cases after chat clear/hide offsets, asserting association by message_id and display of the adjusted message_number.

## D. Endless “Waiting for local model capacity”

**Observed behavior:** Reported by the user, but no current stuck job, incident trace, or model request log was provided for this audit.

**Root cause status:** Not confirmed for the reported runtime incident. Current code contains bounded wait and terminal failure paths, so a persistent spinner cannot be explained by the checked source alone. It could reflect a process that was killed before failure persistence, a frontend polling/rendering problem, or a local Ollama call/runtime issue. These remain hypotheses until reproduced with logs and the job row.

**Current controls:** Analysis executor defaults to two workers; Ollama request concurrency defaults to one. Both queue waits are bounded to 30 seconds or remaining budget. Ollama requests have a 120-second timeout; shared budgets default to 300 seconds or 600 seconds depending on file priority. Running jobs are requeued at backend startup. Exceptions persist failed state. The model health request has a 3-second timeout.

**Environment evidence:** ollama list confirmed qwen3:4b is installed. No actual inference call or long-running job was made in this audit.

**Regression test:** In a temporary DB, occupy the model semaphore, submit a job, and assert the queue wait terminates as failed below 100%; simulate Ollama timeout and malformed output; verify report/result status is incomplete and unsafe; restart the API with a running row and verify it is requeued and eventually terminal. Add a browser assertion that polling stops or displays an error if the job endpoint fails.

## E. Chat deletion removes security reports

**Historical symptom:** Deleting a chat appeared to remove its associated reports.

**Historical cause:** The earlier deletion behavior explicitly removed associated ai_analysis and reports; report retrieval also depended on a join to the source analysis/message, so deleting source rows made the report disappear even when an independent history was expected.

**Current status:** The checked code no longer physically deletes messages when a user clears or hides a chat. backend/deletion_service.py advances that user’s visibility watermark and marks active jobs deleted. It returns analyses_removed=0. The chat and message rows stay available to the other participant. Reports store an independent analysis_result snapshot and have no message/chat/ai_analysis foreign key; GET /reports uses a LEFT JOIN fallback. Thus chat clear/hide is designed to preserve report history. Account deletion intentionally deletes the account’s own reports and analysis rows.

**Database caveat:** The live DB’s analysis_jobs message FK is NO ACTION, while fresh schema code declares ON DELETE CASCADE. Current hide/clear avoids hard deletion. Do not add physical deletion without deciding analysis retention and migrating the live schema.

**Regression test:** Existing test_report_deletion.py and test_deletion_service.py check recipient ownership, report deletion, retention, and preserved records after user-scoped chat clear/hide. Keep a test that clears and hides a chat, then fetches the report from an independent recipient session and verifies the stored snapshot is returned.

## F. Security settings look like controls but are local preferences

**Update, 23 October 2026:** Resolved in the Security Center work. Protection and scanning preferences now persist through authenticated account APIs and gate future automatic jobs on the server. Saved-contact analysis remains disabled by server policy. Regression coverage and real browser persistence checks passed; see [the current contract](security-center-contract.md) and [verification results](security-center-verification.md). The observations below describe the earlier audit state.

**Observed behavior:** Settings displays “AI Security Protection” and “Unknown Sender Scanning” toggles. These values are stored by SettingsContext in localStorage. Chats does not send them to the API, and the backend automatically queues every eligible unknown-sender message.

**Confirmed issue:** The controls do not enable or disable server-side scanning. The Settings page calls them preferences and says the pipeline independently enforces sender status, but the control labels can still lead users to believe a disabled scan preference is enforced.

**Recommendation:** Decide whether these are genuine controls. If they are, persist settings server-side and apply them in the same send transaction/job eligibility logic, with receiver ownership and audit tests. If automatic scanning is mandatory, relabel them as informational/unsupported preferences and remove any claim that they disable scanning.

**Regression test:** Change the preference and send an unknown-sender message; assert the documented behavior is enforced consistently by UI, API, and analysis_jobs. Also verify a sender cannot change the receiver’s preference.

## Additional reliability issue: database schema drift

The live SQLite analysis_jobs.message_id FK has NO ACTION. Fresh schema code specifies ON DELETE CASCADE, but its migration only rebuilds the table when the deleted status value is missing. The current table already includes deleted, so the migration does not reconcile the FK. Add a migration/schema verification test on a database copy and define intended deletion semantics before migrating.

## Fix order

1. Make the security preference behavior truthful and decide the deployment boundary before exposing the service beyond local use.
2. Perform browser and live-Ollama lifecycle verification: send, queue, complete, navigate away/back, reload, failure, restart recovery, clear/hide, report persistence, and download.
3. Reconcile schema migrations and verify current/fresh schemas using copies, preserving report snapshots and recipient ownership.
4. Install and validate optional parsers or label those file paths unavailable; keep partial analysis prominent.
5. Build a labeled evaluation set and measure detection performance before making research or confidence claims.
