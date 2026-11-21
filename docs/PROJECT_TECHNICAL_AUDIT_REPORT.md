# SecureChat AI — Project Technical Audit Report

**Audit date:** 2026-10-20
**Scope:** Read-only source, configuration, test, and SQLite schema inspection; safe automated checks. Application code and database contents were not changed by this audit. The seven documents in this set are the requested output.

## Executive summary

SecureChat is a local-first React and FastAPI messaging application backed by SQLite. A message sent to a chat is stored with an idempotency key. If its sender is not in the receiving user’s directional contact list, the send transaction also creates a receiver-owned analysis job. A background thread-pool worker performs bounded static inspection, deterministic evidence checks, and a local Ollama assessment. Results are stored in SQLite as receiver-scoped analysis and report snapshots. The React chat view reads messages and persistent job snapshots from separate endpoints.

This is a working implementation, not a mocked UI-only prototype: the backend has authenticated database-backed messaging, file upload/download, persistent analysis jobs, report retention and deletion logic, and regression tests. The safe backend suite and frontend typecheck/lint/tests passed in this audit. However, browser behavior and live model inference were not exercised, several formats remain partial, optional parser dependencies are absent from the current Python environment, and the UI’s security preference toggles do not control server-side analysis.

**Current project phase:** core feature implementation and regression hardening are present; the remaining work is integration verification, security-control clarity, schema/environment reconciliation, and measurable model evaluation.

The reported phantom-card, reopen-chat, numbering, and report-retention failures are addressed by the current working-tree design. The endless Ollama symptom cannot be confirmed without incident logs or a live job reproduction. Do not infer that this local audit verifies deployment security, malware detection, complete inspection of every file, or publication-ready model performance.

## Implementation status

| Area | Status in current source | Evidence and limits |
|---|---|---|
| Registration, login, bearer authentication | Implemented | FastAPI handlers and bcrypt/JWT code in backend/main.py and backend/auth.py. |
| Contacts and chats | Implemented | SQLite-backed contact/chat routes; contacts are directional. |
| Text messages and attachments | Implemented | Message rows and files are stored; client message UUIDs support idempotency. |
| Unknown-sender analysis | Implemented | A receiver-scoped job is inserted in the send transaction only when the receiving user has not saved the sender. |
| Saved-contact automatic analysis suppression | Implemented | Enforced by backend contact lookup, independent of client preferences. |
| Persistent background jobs and restart recovery | Implemented | ThreadPoolExecutor plus analysis_jobs rows and startup recovery. This audit did not kill/restart a live worker. |
| Static multimodal inspection | Implemented with explicit partial states | Bounded parsers for text, images/OCR, PDF, Office/OpenDocument, archives, scripts, and binaries. Coverage limits are documented in supported_file_formats.md. |
| Local LLM | Implemented, environment dependent | Ollama client defaults to qwen3:4b at 127.0.0.1:11434. ollama list confirmed the model is installed; inference was not run in this audit. |
| Reports | Implemented | Recipient-owned SQLite report snapshots, 30-day expiry, report deletion, browser-generated printable HTML. |
| Confidence | No numeric score until calibrated | Deterministic support and corroboration criteria remain available; no labeled validation set is present. |
| Chat/report behavior in browser | Unverified in this audit | No browser automation package or browser binary was available. |
| Security preference controls | Partial / misleading as controls | Settings persist local browser preferences; the backend does not receive them and still queues unknown-sender jobs. |
| RAR/7z, legacy formats, some binaries | Partial | RAR/7z member contents are metadata-only; unsupported, encrypted, corrupt, truncated, or over-limit content remains incomplete. |
| QR decoding, antivirus scanning, dynamic execution analysis | Not implemented | No QR decoder or antivirus engine was found. Uploads are inspected statically and are not executed. |
| Production deployment hardening | Not established | The documented setup uses local development origins and local HTTP services; no production deployment configuration was found. |

## Technology and environment

Versions below are from the inspected current environment on 2026-10-20, not a guarantee for another installation.

| Component | Current environment / declared configuration |
|---|---|
| Python | 3.11.9 |
| Backend | FastAPI 0.142.2, Uvicorn 0.54.0 |
| Auth | Passlib 1.7.4, bcrypt 4.0.1, python-jose 3.5.0 |
| Database | SQLite using Python’s sqlite3; no ORM |
| AI client/model | Ollama Python client 0.6.3; OLLAMA_MODEL defaults to qwen3:4b; host defaults to http://127.0.0.1:11434 |
| Local model status | ollama list showed qwen3:4b installed; no inference request was made |
| OCR/PDF | pytesseract 0.3.13, Pillow 12.3.0, PyMuPDF 1.28.2; Tesseract executable is on PATH |
| Documents | python-docx 1.2.0, openpyxl 3.1.5, python-pptx 1.0.2 |
| Static binary parsers | pefile 2024.8.26, olefile 0.47, rarfile 4.5 |
| Missing optional packages | py7zr, pyelftools, and xlrd are listed in backend/requirements.txt but were not installed in this environment. Corresponding source paths may therefore be unavailable here. |
| Frontend | React 18.3.1, React Router 7.18.4, Vite 5.4.8, TypeScript 5.6.3, Tailwind CSS 3.4.17, ESLint 9.12.0 |
| Frontend API | VITE_API_BASE_URL or default http://127.0.0.1:8000 |
| Dependency pinning | Frontend lockfile resolves versions; backend requirements are mostly unpinned except bcrypt==4.0.1. |

Declared runtime defaults in ai_engine/llm_processor.py include an 8,192-token context, 512 output tokens (768 on structured-output retry), 120-second request timeout, 3-second model health timeout, one concurrent model request, a 12,000-character attachment budget, and six selected attachment sections. Shared analysis deadlines default to 300 seconds for non-priority and 600 seconds for priority content. Settings are environment configurable within source-defined caps.

## Repository map

- ai_engine/: analysis pipeline, static file parsing, OCR/PDF extraction, URL heuristics, normalized source-linked evidence, cross-verification, threat outcome mapping, confidence sufficiency criteria, and time budgets.
- backend/main.py: FastAPI app, routes, upload/download handling, persistent worker lifecycle, report persistence, and retention.
- backend/auth.py: bcrypt password handling and 24-hour JWT bearer authentication.
- backend/database.py: SQLite connection and additive schema initialization/migration.
- backend/deletion_service.py: recipient-scoped report operations and per-user chat/message visibility watermarks.
- backend/tests/: Python unit and API/database integration tests.
- database/secure_messaging.db: current application database. This audit read schema metadata only for the audit deliverable; the separate test run used a temporary database.
- frontend/src/App.tsx: route tree and providers.
- frontend/src/pages/: Login, Register, Chats, Contacts, SecurityCenter, Reports, and Settings.
- frontend/src/components/: chat bubbles, composer, analysis cards/details, layout, and common UI.
- frontend/src/context/: authentication, toast, settings, and unread state.
- frontend/src/services/: typed REST callers and bearer-token handling.
- frontend/tests/analysis-progress.test.mjs: focused rendering tests.
- uploads/: file storage root; message attachments are saved under uploads/files with generated stored names.
- reports/: backend creates this directory, but report records are stored in SQLite; no report-file persistence path was found.
- test_files/: sample Office fixtures and generator.
- docs/setup.md and docs/supported_file_formats.md: existing setup and detailed format/limit matrix.
- retention_test.py: writes a synthetic report directly into database/secure_messaging.db and has no cleanup step. It was deliberately not run.

## Real end-to-end workflow

1. Register and login call unauthenticated POST /register and POST /login. Passwords are bcrypt-hashed; login returns a bearer token.
2. The frontend stores the bearer token and basic user state in localStorage. API requests attach Authorization: Bearer.
3. A user creates or opens a chat. Contact status is directional: the receiver’s own contacts row determines whether the sender is saved for that receiver.
4. Text or multipart attachment send validates the authenticated sender and chat participants, then saves the message. A sender-supplied UUID prevents duplicate message creation on retry.
5. In the same transaction, the server inserts a unique analysis_jobs row for the receiver if the sender is not saved by that receiver. The job is scheduled after commit.
6. A background worker claims the job, verifies recipient/chat/contact eligibility, runs static analysis and local LLM verification, then persists an ai_analysis result and a report snapshot for the receiver.
7. The receiver loads GET /messages/{chat_id} for history, then GET /chats/{chat_id}/analysis-jobs for durable job state. Message IDs associate records; per-chat message numbers are display-only.
8. The sender’s own message view does not expose receiver-side AI results. Report retrieval is recipient scoped. Reports expire after 30 days.

Current GET /messages/{chat_id} is snapshot-only. The frontend adds analyze=false, but that query parameter is not accepted or used by the handler; fetching history does not schedule analysis.

## Analysis and completeness

The pipeline detects URLs in text, inspects attached files with bounded parsers, extracts text/evidence, cross-checks deterministic indicators, asks the configured local model for a structured assessment, validates the result, and creates a final evidence-gated outcome. Deterministic credential, urgency, financial, URL, and file indicators can remain available when Ollama fails. A no-threat outcome is not allowed to imply clearance when inspection is partial or incomplete.

The model’s self-reported confidence is discarded by backend persistence. Numeric confidence now displays “Insufficient evidence” because there is no labeled validation set or calibration evaluation. Direct findings and recorded independent cross-source corroboration remain evidence criteria, but are not converted to arbitrary percentage points. Legacy checklist scores are migrated to null without changing threat classification, risk, completeness, or findings.

File types and limits are detailed in supported_file_formats.md. Key boundaries: images use OCR rather than an image classifier; QR codes are not decoded; PDFs have page/OCR/time caps; Office/OpenDocument content is parsed within ZIP/XML limits; legacy .doc/.ppt and several executable/binary types receive partial static inspection; archives are bounded by entry/depth/member/total budgets; RAR and 7-Zip member content is metadata-only; encrypted, corrupt, unknown, truncated, or unsupported files remain partial/unsupported. No uploaded script, macro, executable, or archive member is run.

## Reported critical bugs

| Reported symptom | Audit conclusion |
|---|---|
| A. Phantom analysis spinner on opening chat | The historical issue was that message-history loading initiated analysis and request-scoped progress could report a waiter with no matching visible job. Current message loading is snapshot-only; progress cards are based on persisted receiver jobs and visible unknown-sender messages. |
| B. Reopening shows stale waiting instead of saved result | Historically, request-scoped in-memory progress could not restore a result after navigation/restart. Current GET /messages joins the receiver’s ai_analysis row and the separate jobs endpoint reads persistent state. Browser restoration remains unverified. |
| C. Display message number differs from status ID | message_id is a global persistent primary key; message_number is a per-chat display sequence, adjusted by a per-user offset after history clear/hide. They are expected to differ. Current API returns both explicitly and the frontend displays message_number. A progress message that embeds the raw ID should still be checked for consistent wording. |
| D. Endless Ollama waiting | No incident log or live stalled job was available. Current code bounds queue/model waits, bounds request and shared analysis time, persists failure, and requeues running jobs at startup. A real inference/restart test is still required. |
| E. Chat deletion removes reports | Current delete/clear routes hide messages for one participant and mark active jobs deleted; they do not physically remove chat rows, ai_analysis rows, or reports. Reports store snapshots without a message/chat/analysis foreign key and are read with a LEFT JOIN. This current code path is designed to preserve reports. Account deletion intentionally removes reports owned by that account. |

See known_bugs_and_fix_plan.md for evidence and regression proposals.

## Additional confirmed issues and risks

1. **Preference switches do not control backend behavior.** SettingsContext stores values in localStorage, and Chats does not pass them to the backend. The backend queues an eligible unknown-sender job after message send. The UI describes scanning/protection preferences, so a user may believe disabling a switch disables scanning when it does not.
2. **The live SQLite FK for analysis_jobs differs from fresh-schema code.** database.py declares ON DELETE CASCADE for message_id, but the inspected live database has NO ACTION. The migration only rebuilds the table when its status CHECK lacks deleted; this live table already has deleted and was not rebuilt. Chat delete is currently soft-hide, so this does not break that route, but the schema must be reconciled before relying on physical message deletion.
3. **Optional parser packages are absent.** py7zr, pyelftools, and xlrd are in the requirements but absent from the inspected virtual environment. Do not claim 7z, ELF, or legacy XLS parser behavior was runtime validated here.
4. **Local development security is not production assurance.** JWT bearer tokens are stored in localStorage, the documented backend uses local HTTP, and CORS is restricted to Vite localhost origins. A stable secret is required for tokens to persist across process restarts. No TLS, rate-limiting, CSP, deployment, or production secret-management configuration was verified.
5. **Research and detection effectiveness are unmeasured.** No labeled corpus, calibration, malware engine, or false-positive/false-negative evaluation exists in the inspected project.
6. **Diagnostics should be privacy reviewed before multi-user deployment.** Exception traces and message IDs are logged; /health returns exception details. Avoid logging message bodies or account identifiers and sanitize outward-facing errors.

## Recommended order

1. **Close the privacy-control and production-security gaps.** Make the scanning preference’s behavior explicit and enforce it server-side if it is intended to be a control; otherwise relabel it as informational. Define the threat model and deployment security boundary before exposing the service beyond a trusted local machine.
2. **Prove the full receiver workflow in a real browser with Ollama.** Use two test accounts and verify send, analysis, navigation/reload, failure, backend restart recovery, contact changes, clear/hide, report retention, and attachment download. Record server and database state without exposing user data.
3. **Reconcile schema and dependency setup.** Compare a copy of the live database with a fresh initialized schema; add an explicit safe migration or document why NO ACTION is intentional. Install and verify optional parsers in the target environment.
4. **Expand measurable coverage.** Add labeled evaluation data and report precision/recall, false-negative rates, per-format coverage, and confidence calibration before research claims.
5. **Treat parser limits as product-visible coverage.** Decide whether to add RAR/7z extraction, QR decoding, and AV integration; until then preserve partial/not-cleared states.

## Deliverables

- [Architecture and data flow](ARCHITECTURE_AND_DATA_FLOW.md)
- [API endpoint inventory](API_ENDPOINT_INVENTORY.md)
- [Database schema and relationships](DATABASE_SCHEMA_AND_RELATIONSHIPS.md)
- [Known bugs and fix plan](KNOWN_BUGS_AND_FIX_PLAN.md)
- [Test and verification report](TEST_AND_VERIFICATION_REPORT.md)
- [Project questions and answers](PROJECT_QUESTIONS_AND_ANSWERS.md)
- Existing [setup guide](setup.md) and [file-format coverage](supported_file_formats.md)
