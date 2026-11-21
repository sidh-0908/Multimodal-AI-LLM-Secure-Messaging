# SecureChat AI Project Understanding Report

**Evidence date:** 2026-10-21
**Repository:** `Multimodal-AI-LLM-Secure-Messaging`
**Scope:** Source, tests, current SQLite schema metadata, and local setup documentation. The application database was opened read-only; no database rows or uploaded files were changed during inspection.

## Executive summary

SecureChat AI is a local-first messaging application with a React 18/TypeScript/Vite frontend, a FastAPI backend, SQLite persistence, static multimodal file inspection, and optional local Ollama analysis (`qwen3:4b` by default). The backend creates receiver-scoped analysis jobs as part of successful incoming-message transactions for senders the recipient has not saved as contacts. Persistent jobs are processed by a bounded in-process thread pool, and their stage state is returned separately from saved message results.

The confirmed progress-bar defect is in the earlier progress component retained in the staged workspace version: it increments with `Math.random()` every 300 ms, maps hard-coded thresholds to generic stage names, and treats any returned analysis as 100%. Those values did not represent actual analysis stages. The current working component had already been changed to an actual-job-based slim progress strip, but it no longer displayed per-stage status. The minimal repair is to retain backend job tracking and rebuild the component as a premium, compact card using only persisted job stages and status.

Report retention is already independent from chat visibility. Chat deletion advances a per-user visibility watermark rather than deleting shared chat/message rows; saved reports carry an analysis-result snapshot and have no foreign key to messages or `ai_analysis`. Existing tests cover retention after chat deletion and database reinitialization. No report-retention migration is indicated by the inspected schema.

## 1. Repository structure and important files

| Path | Responsibility |
|---|---|
| `frontend/src/App.tsx`, `frontend/src/main.tsx` | React startup, providers, and route composition |
| `frontend/src/pages/` | Chats, Contacts, Reports, Security Center, Settings, Login, Register |
| `frontend/src/components/chat/` | Message bubbles, security result card, analysis progress, details modal, composer |
| `frontend/src/context/` | Authentication, settings, toast, and unread-message state |
| `frontend/src/services/` | Typed REST clients and authenticated API access |
| `frontend/src/utils/analysisProgress.ts` | Frontend progress calculation and analysis-job polling eligibility |
| `frontend/tests/analysis-progress.test.mjs` | Frontend progress/result presentation regression suite |
| `backend/main.py` | FastAPI routes, persistent job queue/worker, result/report persistence, retention |
| `backend/auth.py` | Password hashing and JWT authentication |
| `backend/database.py` | SQLite connection, schema creation, and additive/backward-compatible migrations |
| `backend/analysis_progress.py` | Backend progress calculation and terminal-stage normalization |
| `backend/deletion_service.py` | Report deletion and per-user chat visibility/deletion operations |
| `backend/tests/` | Python unit and FastAPI/database integration tests |
| `ai_engine/` | URL, file, OCR/PDF, evidence, cross-verification, Ollama, confidence, and assessment pipeline |
| `database/secure_messaging.db` | Current application SQLite database |
| `uploads/` | Stored uploaded content; message attachments use generated storage names |
| `docs/setup.md`, `docs/supported_file_formats.md` | Windows setup, test commands, parser support, and limits |

The backend uses direct `sqlite3` queries; no ORM or external message broker was found. The `reports/` directory is created by the backend, but security report records are stored in SQLite.

## 2. Frontend-to-backend architecture

1. React pages call typed service functions under `frontend/src/services/`.
2. The API client attaches the current bearer token and supports abort signals for request cancellation.
3. FastAPI handlers in `backend/main.py` validate the authenticated user and chat participation, then use SQLite.
4. CPU/file and model work is performed by `ai_engine/` and the local Ollama HTTP service.
5. Message fetches return saved receiver analysis. A separate chat analysis-jobs endpoint returns persisted job state.
6. The chat page associates messages, results, and jobs by persistent `message_id`; visible labels use per-chat `message_number`.

Frontend routing is React Router. Authentication and related UI state are held in React contexts and local storage. Chat page state handles route/request generations and aborts obsolete fetches. The Reports page reads saved reports and generates printable HTML in the browser; no separate server-side report-export route was found.

## 3. Database location, tables, and relationships

The configured default path in `backend/database.py` is `database/secure_messaging.db` relative to the repository root. Read-only inspection confirmed this exact database path, `PRAGMA integrity_check = ok`, and no rows from `PRAGMA foreign_key_check`. At inspection time the database contained 4 users, 3 chats, 155 messages, 28 `ai_analysis` rows, 6 `analysis_jobs` rows, and 27 reports. These counts are metadata only; user/report contents were not selected.

| Table | Observed purpose and relationships |
|---|---|
| `users` | Account identity and password hash; referenced by chats, contacts, reports, and jobs |
| `contacts` | Directional `(user_id, contact_user_id)` saved-contact relationship |
| `chats` | Two participant user IDs |
| `messages` | Chat and sender references, immutable `message_id`, per-chat `message_number`, content and attachment metadata |
| `user_chat_state` | Per-user clear/delete/read watermarks and message-number offset for a shared chat |
| `ai_analysis` | Receiver-specific saved analysis associated with a message; message FK is not cascading |
| `analysis_jobs` | Unique `(message_id, recipient_id)` persistent job, status, worker token, JSON stages, percent, errors, timestamps; message FK cascades in the inspected live DB |
| `reports` | Historical report snapshot with recipient/sender references and copied `analysis_result`; no FK to `messages` or `ai_analysis` |
| `uploaded_files` | Owner-associated uploaded-file records |

The inspected live `reports` foreign keys point only to users. Its `analysis_id` remains a historical identifier rather than a foreign-key dependency. A legacy migration in `database.py` copies analysis JSON into the report snapshot and rebuilds older report tables that had an `ai_analysis` foreign key. The live `analysis_jobs.message_id` foreign key uses `ON DELETE CASCADE`; initialization code also migrates older job schemas to that action. No schema migration was executed during this task’s inspection.

## 4. Incoming-message and attachment analysis workflow

1. The sender submits text or an attachment to `POST /messages/send` or `POST /messages/send-attachment`.
2. The backend validates the sender, recipient, and chat participants, and persists the message.
3. Within the message transaction, `_queue_received_message_analysis` checks the recipient’s contact relation. It creates/reuses an idempotent job for an unknown sender; it returns without queuing when that recipient saved the sender.
4. The backend schedules the committed job after the transaction. An idempotency constraint prevents duplicate jobs for a message/recipient pair.
5. A worker claims the queued job with a worker token and rechecks that the sender is not now a saved contact. A newly saved contact cancels the pending job.
6. `ai_engine/ai_pipeline.py` performs URL detection, safe static file inspection when present, evidence extraction, cross-verification, local LLM assessment, and consistency validation.
7. The receiver analysis and report snapshot are persisted. The report-persistence milestone is added to the job’s progress stages.
8. Chat reads return the saved result; the analysis-jobs endpoint returns the job’s actual stages/status independently.

Opening or refreshing a chat does not create an automatic analysis job. Message-fetch endpoints are snapshot reads; automatic job creation is attached to successful send operations. Explicit user-initiated refresh is a separate path.

File processing is static and bounded. The pipeline supports parser-specific text/document/spreadsheet/presentation/image/PDF paths, OCR via Tesseract for supported image/scanned-PDF content, and bounded recursive ZIP/TAR/Office inspection. Archive nesting, member count, extracted bytes, and processing time are limited; RAR/7z contents are metadata-only/partial. URL checks are local heuristics and do not fetch or execute URLs. Uploaded scripts, executables, and macros are not run. Detailed per-format limits are in `docs/supported_file_formats.md`.

## 5. Unknown senders and saved contacts

Contacts are directional: `(user_id=A, contact_user_id=B)` means A saved B. For a message from B to A, the recipient-side row determines whether B is a saved contact. This check occurs in the backend, not merely in frontend settings. The worker checks the relationship again before analysis, preventing an already-queued message from continuing through automatic analysis after the sender is saved.

The chat/report APIs scope analysis and reports to the receiving user. The analysis-jobs route filters out the current user’s own messages, hidden messages, and senders that are currently saved contacts.

## 6. Job creation, processing, tracking, and persistence

`analysis_jobs` has a unique `(message_id, recipient_id)` constraint, durable job ID, `queued/running/completed/failed/cancelled/deleted` states, worker token, attempt count, error, timestamps, and JSON-serialized stage state. A bounded `ThreadPoolExecutor` runs workers. Startup recovery changes abandoned `running` jobs to `queued`, resets their stage states, clears worker tokens, and schedules the queued work.

`backend/analysis_progress.py` derives percentage and stage counts from persisted stage records. Only `completed` stages count as complete; warnings, failures, pending, skipped, and active stages do not. A job cannot report 100% unless its status is completed and all of its stages are completed. Backend responses recalculate values from the stage JSON rather than trusting the cached percentage.

Ollama defaults to `qwen3:4b` at `http://127.0.0.1:11434`, with a 120-second request timeout, 3-second health/model-availability timeout, one concurrent model request, an 8,192-token context, and bounded prompt/output sizes. Model availability is checked before inference. Model unavailability, missing models, timeouts, queue-capacity wait expiry, malformed structured output, and context overflow produce explicit incomplete/failed results rather than successful verification. Model capacity waits are bounded to 30 seconds or the remaining analysis budget. Shared analysis budgets default to 300 seconds for ordinary files and 600 seconds for priority files.

For attachment messages, the expected ordinary job contains seven milestones: URL detection, file inspection, evidence extraction, cross-verification, local LLM analysis, consistency validation, and report persistence. Text-only messages omit file inspection; legacy extraction paths may add a stage. Therefore, the UI must display the backend-provided stage list rather than assume every job has exactly seven entries.

## 7. Progress component and confirmed root cause

The older progress implementation present in the staged workspace version of `frontend/src/components/chat/AnalysisProgress.tsx`:

- advanced `progress` with `Math.random()` on a 300 ms timer;
- displayed hard-coded threshold stages unrelated to backend stage IDs;
- marked stages complete based on those thresholds; and
- set progress to 100% whenever an analysis object appeared.

That behavior fabricated progress and could misrepresent failed or incomplete stages. It is the confirmed root cause for the incorrect historical percentage/stage display in that implementation.

The current working component had already been changed to use `AnalysisProgressJob` and `calculateAnalysisProgress`, and `Chats.tsx` keyed jobs by `message_id` and filtered to queued/running states. That fixed the fabricated progress source but left only the slim strip, without per-stage details. This repair restored the premium stage card in the same component, using actual job status, current stage, stage count, stage labels/statuses, and truthful indeterminate progress when stage data cannot support a percentage. No backend progress or report logic needed replacement.

## 8. Reports and relationship to chats, messages, attachments, and jobs

Reports are separate historical snapshots, not files or child rows requiring the source message or analysis row to remain. The save path copies the full analysis JSON into `reports.analysis_result`; the GET `/reports` handler uses that snapshot with a legacy analysis fallback. It also returns evidence, assessment, confidence, processing warnings/limitations, and recommended action.

The report retention period is 30 days (`expires_at` is set at report creation). Expired rows are removed on startup, during report retrieval, and by a daily background cleanup task. Individual and clear-all report deletion are recipient-scoped. Chat deletion/clear in `backend/deletion_service.py` changes per-user visibility state and marks active jobs deleted; it does not delete chat/message/report history. Account deletion intentionally removes that account’s own report and analysis data.

Threat assessment outcomes are mapped by `ai_engine/assessment.py`: No Threat Detected/Low, Threat Detected/Medium, Threat Detected/High, Threat Detected/Critical, and Unable to Determine/Undetermined, each with its corresponding recommended action. Incomplete/unsupported processing cannot map to a no-threat clearance. Numeric confidence is now unreported until calibrated against labeled data; evidence sufficiency criteria remain distinct and model self-reported confidence is discarded. The follow-up migrates legacy checklist scores to null while preserving findings and verdicts.

Existing backend tests cover chat deletion and report retention after reopen/database initialization, report snapshots surviving source-message/analysis deletion, explicit report deletion, report clear-all, and report-number reset.

## 9. Current issues, confirmed findings, and unresolved questions

### Confirmed

- The previous staged progress component fabricated percentages with randomness and unrelated thresholds.
- The backend already persists authentic job stages and status and calculates percentages from completed stages.
- Before this repair, the working component had only a slim progress strip; the premium per-stage view is now restored in that same chat component.
- Automatic job creation is send-triggered, idempotent, and excludes saved contacts.
- Chat deletion hides a conversation per user; saved reports are independent snapshots and the live DB schema has no report-to-message/analysis foreign key.
- No live database migration is necessary for the selected UI/progress and report-retention requirements.

### Not established by this source/schema inspection

- The exact runtime incident behind any reported stuck `qwen3:4b` job was not reproduced. Source has bounded model/worker waits, persistent failure handling, and startup recovery, but a live job trace was not collected.
- Browser reload/navigation behavior and visual responsiveness have not been established by source inspection alone; browser end-to-end tests were not run in this recovery.
- The local Ollama model may be configured and installed, but no real inference was executed for this task.
- The live database’s schema integrity was checked; no destructive migration or production deployment procedure was tested.
- The source documents security settings in the frontend as local preferences; whether product intent is for those preferences to gate backend analysis remains a product question. Backend sender/contact policy is authoritative regardless.

## 10. Existing tests and exact commands

The repository has a Node-based frontend test suite in `frontend/tests/analysis-progress.test.mjs` and Python `unittest`/FastAPI TestClient suites in `backend/tests/`. Tests cover job lifecycle/progress, chat visibility and unread state, file parsing and inspection limits, analysis policies, confidence assessments, deletion, reports, retention, and schema migrations.

From the repository root on Windows, use the existing backend environment and documented setup:

```powershell
.\backend\venv\Scripts\python.exe -m unittest discover -s backend\tests
```

From `frontend`:

```powershell
npm test
npm run typecheck
npm run lint
npm run build
```

FastAPI initializes its configured database on application startup. The API tests configure temporary database paths before starting the app. The full suite was additionally run with a temporary default path set before test discovery. Do not point tests at or reset the user database. See `docs/setup.md` for dependency setup and local services.

## 11. Minimal repair plan

1. Keep the persistent backend job lifecycle, real stage progress calculation, Ollama pipeline, and report persistence unchanged unless a focused regression test shows a defect.
2. Rebuild the existing `AnalysisProgress` chat component as a compact premium card populated solely from the matching backend job; retain the actual percentage and stage counter, show actual per-stage states, and use honest indeterminate display only when stage data is unavailable.
3. Restrict active animation/rendering to the matching queued/running job. Keep terminal states out of the live card and leave saved result/error details in the existing security-result presentation.
4. Respect reduced-motion behavior, keep stage labels readable and responsive, and avoid creating a second result/progress rendering path.
5. Add/update targeted frontend regression assertions for real percentage, stage statuses, no timer/random progress, terminal removal, and chat/message scoping; preserve and run existing report-retention tests.
6. Run frontend tests, typecheck, lint, build, and the backend suite; record failures and distinguish mocked pipeline/model tests from a real Ollama inference.

## 12. Implementation and validation outcome

The plan was implemented in the existing chat progress component. The card now uses the backend job ID and ordered stage records, calculates its displayed percentage from actual completed stages, renders backend-reported statuses, and only appears for queued/running jobs tied to their message. The fill width remains the calculated percentage; no timer or random value is used. Queued work does not animate, running work gets a restrained shimmer, and the existing reduced-motion CSS rule limits animations. The saved security result remains rendered independently.

No backend, report schema, or SQLite changes were needed. Chat deletion already preserves recipient-owned report snapshots, and existing retention tests cover persistence after database reinitialization. No database migration was performed.

### Commands executed

From the `frontend` directory:

```powershell
npm test
npm run typecheck
npm run build
npm run lint
npx eslint src/components/chat/AnalysisProgress.tsx src/pages/Chats.tsx tests/analysis-progress.test.mjs
```

Results:

- `npm test`: this earlier snapshot passed 19 tests. The latest full-project follow-up passed 24 tests; see `SECURECHAT_AI_FULL_PROJECT_AUDIT_REPORT.md`.
- `npm run typecheck`: passed.
- `npm run build`: passed. Vite reported that its local `caniuse-lite` data is outdated; this did not fail the build.
- Targeted ESLint command: passed.
- Full `npm run lint`: failed on two existing unused-variable errors in `src/pages/Reports.tsx` (`savedSecurity` at line 368 and `archiveStats` at line 369); it also reported three Fast Refresh warnings in AuthContext, SettingsContext, and ToastContext. These files are unrelated and were not changed.

From the repository root, the backend suite was run with a temporary database path set before test discovery, preventing test startup from targeting the live project database:

```powershell
@'
import os, tempfile, unittest
import backend.database as database
sandbox = tempfile.TemporaryDirectory(prefix='securechat-recovery-db-')
database.DATABASE_NAME = os.path.join(sandbox.name, 'bootstrap.db')
suite = unittest.defaultTestLoader.discover('backend/tests')
result = unittest.TextTestRunner(verbosity=1).run(suite)
sandbox.cleanup()
raise SystemExit(0 if result.wasSuccessful() else 1)
'@ | .\backend\venv\Scripts\python.exe -
```

Result: passed, 128 tests in 94.715 seconds. Expected stack traces from tests that deliberately inject pipeline and database failures were logged; unittest completed with `OK`.

`git diff --check` completed with exit code 0. Git emitted existing line-ending conversion notices for other dirty files in the repository. The live SQLite database was checked again in read-only mode after the test run: `integrity_check` returned `ok`, `foreign_key_check` returned zero violations, and the report count remained 27.

### Not run / remaining limits

- No browser/e2e or visual browser run was performed; the browser page was not shared and no application server was started.
- No real Ollama inference was run. The automated suite exercises model-call paths with test doubles/mocks; it does not establish live model availability, quality, or latency.
- The frontend automated test suite statically renders the progress component and does not mount the full chat route or verify scrolling in a browser.
- Full frontend lint remains blocked by the unrelated `Reports.tsx` errors listed above.

## Application startup instructions

See `docs/setup.md` for requirements and dependency installation. With dependencies installed:

```powershell
$env:SECURE_MESSAGING_SECRET_KEY = & .\backend\venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
.\backend\venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

In a second PowerShell window:

```powershell
Set-Location frontend
npm run dev
```

Ollama must be running locally with `qwen3:4b` available for real model analysis. Uploaded executables/scripts/macros are inspected statically, not executed. Keep `database/secure_messaging.db` and report data; do not reset the database to fix UI behavior.
