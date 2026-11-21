# Project Questions and Answers

Answers reflect the inspected working tree and current local database schema on 2026-10-20. Unverified behavior is labeled directly.

1. **What is the actual end-to-end workflow?**
   A user signs in, sends a text or attachment into a two-participant chat, and the backend saves it. If the receiving user has not saved the sender as a contact, the same send transaction creates a unique receiver-owned analysis job. A background worker performs bounded static inspection, deterministic checks, cross-verification, and a local Ollama assessment, then stores receiver-only analysis and a report snapshot. The receiver UI separately loads messages and persisted job progress.

2. **Which components are fully functional today?**
   The source implements FastAPI/SQLite registration, bearer auth, contacts, chats, text and attachment messaging, upload/download ownership checks, persistent analysis-job scheduling, report retrieval/deletion/retention, and React screens. Backend tests and frontend checks passed. Actual browser operation was not verified, so this describes implemented and test-covered code, not a live end-to-end certification.

3. **Which features are incomplete, unreliable, or mocked?**
   In the application, the local Ollama integration is real, not a mock, but it depends on local service availability. This audit did not run inference. Parser coverage is bounded and partial for some formats; RAR/7z member content is metadata-only. QR decoding, AV scanning, labeled model evaluation, and browser E2E are absent. Settings scan switches are local preferences and do not control backend job creation. Python tests mock pipeline/model calls for many scenarios.

4. **What exactly triggers automatic analysis?**
   Successful POST /messages/send and POST /messages/send-attachment calls. After authenticating the sender and checking chat participants, the backend transaction checks whether the sender is in the receiver’s contacts. If not, it inserts one analysis_jobs row keyed by (message_id, recipient_id). Scheduling occurs after commit.

5. **Can opening a chat accidentally trigger or duplicate analysis? Why?**
   Not through the current message-history route: GET /messages/{chat_id} reads a snapshot and does not schedule analysis. It does not implement an analyze parameter; frontend analyze=false is ignored as an extra query parameter. Automatic work begins at message send, and a unique database key prevents duplicate receiver jobs. No browser interaction was run to confirm rendering.

6. **Why can a completed analysis appear to be running again?**
   Historically, the UI depended on request-scoped in-memory progress, which expires and cannot restore a result after route changes or restarts. The current design loads saved ai_analysis by message and persistent analysis_jobs separately, then joins job cards by message_id. Reopening in an actual browser remains unverified.

7. **Why do message numbers differ between the UI and analysis status?**
   message_id is the global persistent primary key; message_number is the per-chat sequence displayed to users and can be offset per user after clearing/hiding history. Both values can refer to the same row. Current API payloads carry both; frontend association uses message_id but labels with message_number. Do not compare these values as if they were one identifier.

8. **Does the Ollama queue run jobs in the background, or is it only a UI status?**
   It runs real work in a Python ThreadPoolExecutor. analysis_jobs stores queued/running/terminal state, stage JSON, errors, worker tokens, and timestamps in SQLite. The Ollama request semaphore limits model concurrency. This audit inspected code and tests but did not run a live inference job.

9. **What happens if Ollama is unavailable or the backend restarts?**
   Missing/unavailable Ollama and request timeouts produce incomplete results, retain deterministic findings, and are not treated as safe clearances. Exceptions update job state to failed. At startup, running jobs are reset to queued and scheduled. qwen3:4b was installed locally, but inference and real restart recovery were not exercised.

10. **How are file contents extracted and inspected recursively?**
    The file analyzer identifies formats and uses bounded parsers. Text, Office/OpenDocument, PDF, images/OCR, archives, source, and binaries are inspected within byte, entry, recursion-depth, page, time, and output limits. Archive members are recursively analyzed only where supported and within the shared budget. Details are in docs/supported_file_formats.md.

11. **Which file types receive only partial inspection?**
    RAR and 7-Zip member contents are metadata-only; legacy .doc/.ppt, some OLE/binaries, unsupported formats, encrypted/corrupt files, and content truncated by parser limits are partial or unsupported. The current environment is missing py7zr, pyelftools, and xlrd although requirements list them. Images use OCR; QR codes are not decoded. No AV engine is present.

12. **How is threat risk determined?**
    Deterministic checks extract URL, credential/MFA, financial, urgency, file, and cross-source indicators. A local LLM proposes structured classification; consistency validation checks output. backend/main.py maps the result through an evidence-gated outcome function: incomplete evidence cannot map to “No Threat Detected / Low,” while supported threat findings may remain threats. Heuristics and LLM output are risk signals, not proof of malware.

13. **How is confidence calculated, and is it validated against labeled data?**
    The backend discards model self-reported confidence. It displays “Insufficient evidence” for numeric confidence because no labeled validation set or calibration evaluation exists. Direct findings and cross-source corroboration remain visible as evidence criteria; they are not turned into arbitrary percentage points.

14. **How are reports persisted and retained for 30 days?**
    reports stores recipient-owned summary/evidence and a serialized analysis_result snapshot. expires_at is analysis time plus 30 days. Expired reports are deleted on startup, every 24 hours, when reports are fetched, and before a new report is created. report_number is re-compacted per recipient; report_id remains stable.

15. **Why does deleting a chat delete its reports?**
    In the current implementation, deleting/hiding a chat does not delete reports. It advances a per-user visibility watermark and marks active jobs deleted. Historical implementation explicitly deleted analysis/report rows and the report retrieval join depended on related source data; that behavior was changed. Account deletion does intentionally remove the deleted account’s own reports.

16. **What data and relationships must be preserved to fix that issue?**
    Keep reports independent of message/chat deletion: preserve reports.analysis_result, evidence and summary fields, recipient_id, sender snapshot/status, created/expiry times, and report numbering. Avoid an FK from reports to messages/chats/ai_analysis. If hard-deleting source rows, decide separately whether to keep/anonymize AI analysis and jobs. The current report snapshot and absence of source FKs already support chat-level survival.

17. **Can reports survive deletion of original messages and conversations?**
    Structurally yes: the live reports table has no message/chat/ai_analysis FK and stores a snapshot; report retrieval uses the snapshot with a LEFT JOIN fallback. Current chat “delete” is a hide watermark, not physical deletion. Reports still expire after 30 days and are removed when their recipient account is deleted.

18. **What are the five highest-priority technical problems?**
    (1) Security preference switches do not control backend scanning, so user expectations and behavior can diverge. (2) Production security is not established; the app uses local HTTP setup and localStorage bearer tokens. (3) Two-account API upload, persisted analysis, report equality, and local qwen3:4b were verified in the full-project audit; browser rendering was not. (4) Live database schema and fresh schema differ on the analysis-job FK action; optional parser dependencies are missing. (5) No labeled detection evaluation or confidence calibration exists, and several formats remain partial.

19. **What should be fixed first, second, and third?**
    First, make scanning controls truthful and enforce actual user privacy choices server-side if they are meant to control scanning; define deployment security requirements. Second, complete real browser plus live Ollama verification for send, completion, refresh/navigation, failures, restarts, clear/hide, and report persistence. Third, reconcile DB migrations and the target dependency environment using a database copy. Then expand labeled evaluation before research claims.

20. **What remains before reliable demonstration and research-publication evaluation?**
    A real two-account browser walkthrough with live Ollama, failure and restart cases; verified downloads and chat/report behavior; a clean dependency install including optional parsers; an explicit database migration policy; truthful server-enforced privacy controls; documented security/deployment assumptions; format-specific completeness evidence; and a labeled dataset with precision, recall, false-negative, false-positive, latency, and calibration results. No publication-level effectiveness claim follows from the current passing software tests alone.
