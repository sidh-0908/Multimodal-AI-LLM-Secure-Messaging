# Architecture and Data Flow

**Evidence date:** 2026-10-21. This describes the checked-out source and the schema inspected in read-only mode.

## Component diagram

    ┌─────────────────────────────────────────────┐
    │ React 18 + TypeScript + Vite                 │
    │ App routes, contexts, pages, chat cards      │
    │ REST services attach JWT from localStorage   │
    └──────────────────────┬──────────────────────┘
                           │ HTTP / JSON / multipart
                           ▼
    ┌─────────────────────────────────────────────┐
    │ FastAPI: backend.main                       │
    │ auth dependency, API handlers, file serving  │
    │ ThreadPoolExecutor + persistent job manager  │
    └────────────┬───────────────────────┬────────┘
                 │                       │
                 │ SQL                   │ Ollama HTTP
                 ▼                       ▼
    ┌────────────────────────┐  ┌────────────────────────┐
    │ SQLite                 │  │ Local Ollama            │
    │ messages, analysis,    │  │ qwen3:4b default        │
    │ jobs, reports, state   │  │ 127.0.0.1:11434         │
    └────────────────────────┘  └────────────────────────┘
                 │
                 ▼
    ┌─────────────────────────────────────────────┐
    │ ai_engine                                   │
    │ static parsers → evidence → cross-checks    │
    │ → local LLM → validation and outcome mapping│
    └──────────────────────┬──────────────────────┘
                           │
                           ▼
    ┌─────────────────────────────────────────────┐
    │ uploads/files                               │
    │ generated stored filename, opaque API ref   │
    └─────────────────────────────────────────────┘

There is no ORM or separate message broker. Persistent work is coordinated through SQLite rows and an in-process Python thread pool. Reports are stored in SQLite, not as files in the reports directory.

## Main source boundaries

| Layer | Implementation |
|---|---|
| React startup and routing | frontend/src/main.tsx, frontend/src/App.tsx |
| Session and settings state | frontend/src/context/AuthContext.tsx, SettingsContext.tsx, ToastContext.tsx, ChatUnreadContext.tsx |
| Screens | frontend/src/pages/Login.tsx, Register.tsx, Chats.tsx, Contacts.tsx, SecurityCenter.tsx, Reports.tsx, Settings.tsx |
| Chat/report components | frontend/src/components/chat/MessageBubble.tsx, SecurityResultCard.tsx, AnalysisProgress.tsx, AnalysisDetailsModal.tsx; frontend/src/components/analysis/ConfidenceAssessmentSummary.tsx |
| REST client | frontend/src/services/api.ts and service modules |
| Backend entry | backend/main.py; importing it calls initialize_database() |
| Authentication | backend/auth.py |
| SQLite schema | backend/database.py |
| Deletion/visibility | backend/deletion_service.py |
| Analysis | ai_engine/ai_pipeline.py, file_analyzer.py, evidence_extractor.py, cross_verifier.py, url_processor.py, llm_processor.py, consistency_checker.py, assessment.py, confidence.py, analysis_policy.py |
| File storage | uploads/files; response helpers publish only generated opaque file names |
| Reports | reports and ai_analysis tables; local printable HTML is generated in frontend/src/pages/Reports.tsx |

## Registration and authentication

1. Login and Register pages call authService.
2. POST /register validates an eight-character minimum and bcrypt’s 72-byte maximum, then stores a bcrypt hash.
3. POST /login verifies the hash and returns a 24-hour HS256 JWT whose subject is the immutable user ID.
4. AuthContext stores token and user in localStorage. api.ts adds the bearer header to API and attachment requests. HTTP 401 dispatches a session-expired event.
5. ProtectedRoute protects application routes; FastAPI get_current_user independently checks the JWT and confirms the active user still exists.

The default JWT secret is generated at process start if SECURE_MESSAGING_SECRET_KEY is absent. The docs/setup.md guide recommends a stable private secret for local restarts.

## Contacts, chats, messages, and receiver perspective

Contact rows are directional: a row (user_id=A, contact_user_id=B) means A saved B. On a message from B to A, only A’s row determines whether B is an unknown sender.

Message send flow:

1. frontend/src/pages/Chats.tsx sends text via chatService.sendMessage or a FormData attachment via sendAttachment.
2. POST /messages/send or POST /messages/send-attachment checks the authenticated sender and confirms the two users are participants of the specified chat.
3. The server inserts a message with immutable message_id and per-chat message_number. client_message_id is unique per sender when supplied.
4. In that same DB transaction, _queue_received_message_analysis checks the receiving user’s contact list. It inserts or reuses the unique (message_id, recipient_id) job only for an unknown sender.
5. The message and job commit together. The worker is scheduled after commit.

Saved-contact messages are not automatically analyzed. A change to the receiving user’s contact list before worker execution is checked again; a sender newly saved as a contact causes cancellation.

## Persistent analysis-job lifecycle

    send transaction
        → queued row (unique message_id + recipient_id)
        → ThreadPoolExecutor claim with worker token
        → running, persisted stages/percent/error
        → completed, failed, cancelled, or deleted
        → receiver reads job snapshot by chat

Job creation is idempotent because analysis_jobs has UNIQUE(message_id, recipient_id), with INSERT OR IGNORE used for automatic jobs. Explicit refresh reuses an active job or requeues the stable row with force_refresh set. The executor defaults to two workers, capped at 16 by SECURECHAT_MAX_CONCURRENT_ANALYSIS_JOBS. The Ollama request semaphore defaults to one model request.

At startup, _recover_and_schedule_analysis_jobs changes running rows back to queued, resets stage progress, and schedules queued rows. This recovery is implemented in backend/main.py; a live restart/recovery was not exercised in this audit.

Persistent state values supported by the database are queued, running, completed, failed, cancelled, and deleted. UI-only progress snapshots can also use unsupported and timeout, but the persistent worker maps unsuccessful/partial analysis to failed. Stage percentages are derived from completed stages; an incomplete terminal result must remain below 100 percent. Clearing or hiding a chat marks eligible active jobs deleted for that user’s visible history.

### Time limits and Ollama

- Model defaults: qwen3:4b, local host 127.0.0.1:11434, 120-second request timeout, 3-second health timeout.
- Local model concurrency defaults to one. Waiting for model capacity is bounded to 30 seconds or the remaining shared budget.
- Shared analysis budget defaults to 300 seconds for non-priority files and 600 seconds for priority files.
- Structured-output parse failures may trigger a larger-output retry. Long attachments are selected into labeled sections for one bounded model request, with coverage metadata for extracted, inspected, omitted content, and request count.
- Missing Ollama/model, timeouts, parser issues, and incomplete evidence should remain incomplete/failed; deterministic signals are retained and the result is not presented as a calibrated probability.
- This audit confirmed the local qwen3:4b model is installed using ollama list. It did not send inference content to Ollama.

## File and URL analysis

The pipeline order in ai_engine/ai_pipeline.py is URL detection, static file inspection, evidence extraction, cross-verification, local LLM assessment, and consistency validation, followed by report persistence in the backend.

Static URL analysis in ai_engine/url_processor.py parses URL scheme, hostname, path and query for indicators such as HTTP, IP-address hosts, brand-like labels, punycode, credential-related paths, and suspicious URL formatting. It does not visit the URL, resolve it, download it, or execute it.

File inspection in ai_engine/file_analyzer.py uses bounded content parsers and metadata checks. Uploaded files are not executed. Image analysis is OCR based; there is no image classifier or QR decoder. PDF pages and OCR are capped. ZIP/TAR and Office packages have entry, nesting, byte, time, and content limits. RAR/7z member content is metadata-only/partial. See supported_file_formats.md for the type-by-type parser matrix and limitations.

The live Python environment did not include py7zr, pyelftools, or xlrd although they appear in requirements. Thus source support for some 7z/ELF/XLS paths is not equivalent to installed runtime support.

## Analysis progress and chat rendering

The chat page first requests GET /messages/{chat_id} as a message snapshot, then gets GET /chats/{chat_id}/analysis-jobs. The history endpoint itself does not initiate analysis. It returns receiver analysis from ai_analysis for the authenticated receiver and suppresses it from the sender’s own view.

The normal attachment workflow has seven ordered progress stages: URL detection (find URLs in the message without contacting them), file inspection (identify and statically inspect the attachment), evidence extraction (collect indicators from message and file content), cross verification (compare independent evidence sources), local model analysis (request a bounded Ollama assessment), consistency validation (check that the assessment agrees with its evidence), and report persistence (save the receiver result and report). File inspection is omitted for text-only messages, so those jobs have six stages. The legacy image/PDF extraction stage is added only when the older direct image/PDF inputs are used.

Every progress percentage and stage counter is derived from the same ordered stage list. Only `completed` stages count toward the counter; `pending`, `running`, `waiting`, `warning`, `failed`, and `skipped` do not. The percentage is the nearest integer of completed stages divided by total stages. It remains below 100% until the job is terminally completed and every stage, including report persistence, is completed. Partial file inspection is a warning stage; unsupported or corrupt input is a failed stage. On a terminal failure, unfinished stages are marked skipped so they cannot keep an animation alive. The API recalculates these values from `progress_json` rather than trusting the separately stored percentage column.

The durable jobs endpoint filters by authenticated recipient, chat participation, message visibility, incoming sender, and current unknown-sender status. It returns both message_id and message_number. The frontend keys active progress cards by message_id and places each card immediately after its matching incoming message; it displays the per-chat message_number. The premium progress card renders only for a backend-confirmed queued or running job, uses the backend stage list and stage-derived percentage, and shows each actual stage status. Its subtle progress highlight runs only while a job is running and respects the global reduced-motion rule. Completed, failed, cancelled, and deleted jobs do not render a live progress card; saved security results remain attached to their message independently. A transient /analysis-progress/{request_id} session exists for explicit analysis refresh; it is in memory and may expire, while the durable analysis and job rows remain in SQLite.

Chats.tsx aborts requests on route changes, checks chat/request generation and progress revisions, and merges messages by message_id. The scroll logic uses the chat container, starts at the bottom, and only follows new size changes while the reader is near the bottom. The `Latest messages` control sits in a separate in-flow row below the scroll viewport so it cannot cover a progress card. The active chat continues syncing messages, but the durable analysis-jobs endpoint is polled only while a job is active or a new unknown-sender message needs verification. Browser behavior still requires visual browser testing.

## Chat clear, hide, and report retention

DELETE /chats/{chat_id}/messages and DELETE /chats/{chat_id} are recipient-specific visibility operations. They update user_chat_state watermarks; they do not physically delete shared message rows or chat rows. Active jobs hidden by a clear/hide are marked deleted. The other participant retains their view.

Reports have an independent recipient-owned snapshot in reports.analysis_result, together with evidence and summary columns. The reports table has no foreign key to messages, chats, or ai_analysis. GET /reports uses a LEFT JOIN to ai_analysis and COALESCE with the report snapshot, so deleting a source conversation does not inherently remove the report. Reports expire 30 days after analysis. Cleanup occurs at startup, every 24 hours, during report retrieval, and before adding a new report for that recipient. Account deletion intentionally deletes that account’s recipient-owned reports and analysis rows.

## UI route and state model

App.tsx uses BrowserRouter, AuthProvider, ToastProvider, SettingsProvider, ErrorBoundary, ProtectedRoute, and MainLayout. Public routes are /login and /register. Protected screens cover /chats and /chats/:chatId, /unknown and /unknown/:chatId, /contacts, /security, /reports and /reports/:reportId, and /settings.

The SettingsContext values are browser-local. The security toggles do not currently affect backend eligibility or job creation. The security pipeline enforces unknown-sender-only behavior on its own; the interface should not present local preferences as server-enforced controls.

## Important schema caveat

The live database inspected on 2026-10-21 has ON DELETE CASCADE on analysis_jobs.message_id, matching the current fresh-schema declaration in backend/database.py. No schema migration was performed for the progress UI or report-retention behavior. The chat hide/clear flow does not physically delete messages; any future physical-delete operation must still account for analysis-history retention semantics. See DATABASE_SCHEMA_AND_RELATIONSHIPS.md.
