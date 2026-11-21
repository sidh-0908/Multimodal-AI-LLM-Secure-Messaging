# SecureChat AI Full Project Audit and Fix Report

**Date:** 2026-10-21
**Scope:** Existing attachment-analysis pipeline, persistence, chat/report APIs, UI mapping, confidence handling, and supported-format regressions.

## Result

The supplied account-restriction RTF remains **Phishing / Threat Detected / Medium** and the static-analysis alert now has a supported, evidence-based **Suspicious File / Threat Detected / Medium** assessment. Their skipped RTF picture content remains a separate partial-coverage limitation. The fake document-share DOC is also classified as **Phishing / Threat Detected / Medium**.

The previous `50%` and `100%` values were produced by an uncalibrated two-check list. They are no longer reported as confidence. Direct evidence and corroboration criteria remain visible, while risk, threat outcome, and completeness are unchanged. Existing saved checklist percentages are migrated to null without erasing findings or changing the assessment.

## Root causes

1. **RTF prose did not reach the static security rules.** `file_analyzer.analyze_text_content()` sent extracted prose through source-code-oriented rules. The static-analysis alert describes script activity rather than containing executable command syntax, so the analyzer returned an empty indicator list and `suspicious: false`. `cross_verifier.py` separately recognized the prose, creating contradictory evidence between analyzer and final result.
2. **The alert's multi-signal rule was not shared across the pipeline.** Evidence recognized during cross-verification was not consistently accepted as direct static evidence by final classification validation. Skipped RTF picture data also marked the file partial, but that coverage state did not invalidate readable extracted text.
3. **Structured indicators were dropped by older display adapters.** Some consumers assumed static indicators were strings or used the legacy `indicator` key, so type, excerpt, and explanation fields were not consistently preserved in chat and reports.
4. **Confidence percentages overstated what the method measured.** A direct deterministic finding earned 50 points and one cross-source match could raise that to 100. These checklist weights were not calibrated against labeled results; they measured rule coverage, not probability that the verdict was correct. Duplicate/correlated reports also risked looking like independent evidence.
5. **Saved rows could retain the old score.** New code alone would leave historical chat and report snapshots displaying the misleading checklist result until they were normalized.

RTF extraction itself was not corrupting the readable content. The tokenizer handled control words, ANSI code pages, escaped bytes, and Unicode; the actual alert text reached the detector. The file remains partial because embedded picture/object groups are not inspected.

## Fixes

- Reused the document security evidence helper in the text/static analyzer and cross-verifier. It detects correlated, source-linked observations in bounded sentence windows and requires multiple signals. It does not infer malware execution or compromise from a descriptive report.
- Kept the application’s supported threat categories and evidence-gated outcome mapping. Confirmed findings survive partial extraction or model failure; incomplete inspection is not converted to a safe result.
- Added `ai_engine/evidence_schema.py`. Findings now receive stable content-based IDs and retain source, extraction method, supporting text, and attachment filename/SHA-256 provenance. Repeated reports of the same finding merge provenance instead of becoming separate findings. Local server paths are not exposed.
- Passed normalized evidence through cross-verification, saved analysis/report snapshots, the chat evidence list, report details, and printable HTML export. Structured and legacy string indicators remain readable.
- Removed numeric confidence percentages until a labeled calibration set exists. The API stores `confidence: null` and `Insufficient evidence`, while preserving direct-support/corroboration criteria. The model’s self-reported confidence remains ignored.
- Added a startup SQLite migration for old checklist assessments. It clears only old score fields in `ai_analysis` and historical report snapshots; verdict, category, risk, completeness, explanation, evidence, and unrelated data are retained.
- Added regression cases for confidence normalization, stable IDs, provenance merging, saved-report migration, RTF prose detection, benign registry-path/filename mentions, unsupported model output, partial inspection, and chat/database/report agreement.

## Actual local-model verification

These were real file uploads through authenticated unknown-sender analysis, a persisted receiver job, local Ollama `qwen3:4b`, chat/report endpoints, and a temporary SQLite database. No expected classification labels were supplied to the model. For each file, the chat API, saved SQLite analysis, and saved report agreed on assessment and normalized evidence.

| Actual source file | Local model result | Completeness and evidence |
|---|---|---|
| `02_Account_Restriction_Verification.rtf` | Phishing; Threat Detected; Medium; confidence **Insufficient evidence** | Overall and file analysis partial; model complete/verified; one normalized evidence record; saved API/database/report values matched |
| `06_Static_Analysis_Security_Alert.rtf` | Suspicious File; Threat Detected; Medium; confidence **Insufficient evidence** | Overall and file analysis partial; model complete/verified; four unique normalized findings; saved API/database/report values matched |
| `08_Fake_Document_Share_Update.doc` | Phishing; Threat Detected; Medium; confidence **Insufficient evidence** | File extraction analyzed; pipeline completed with warnings; model complete/verified; one normalized evidence record; saved API/database/report values matched |

The account-restriction and static-analysis RTF results are not marked safe. The static report describes simulated activity and says the payload is absent; the classification reflects reported security indicators, not confirmed execution. The RTF embedded-picture limitation remains in the result.

## Regression and project checks

- Backend full suite: `.\backend\venv\Scripts\python.exe -m unittest discover -s backend\tests` — **167 tests passed**, 0 failed (`Ran 167 tests in 105.046s`). The suite includes mocked model tests for parser errors, invalid/unsupported output, and timeouts; it is not an accuracy evaluation.
- Focused confidence, evidence-schema, migration, refresh, and document integration checks — **16 tests passed**. The formerly stale invalid-output assertion was changed to require a null numeric confidence while preserving direct deterministic support.
- Frontend `npm test -- --run` — **24 tests passed**.
- Frontend `npm run typecheck` — passed.
- Frontend `npm run lint` — zero errors; three existing Fast Refresh warnings in Auth, Settings, and Toast contexts.
- Frontend `npm run build` — passed. The sandboxed attempt first returned `spawn EPERM`; the authorized retry completed successfully. Vite reported outdated Browserslist data.
- The supported-format matrix and parser tests cover representative text, PDF, raster OCR, document, spreadsheet, presentation, archive, source/script, executable, and binary paths, including malformed, truncated, encrypted, and unsupported cases. Partial/unsupported content is not treated as safe.

## Changed files

- **Analysis/evidence:** `ai_engine/document_evidence.py`, `ai_engine/file_analyzer.py`, `ai_engine/cross_verifier.py`, `ai_engine/llm_processor.py`, and new `ai_engine/evidence_schema.py`.
- **Confidence/persistence:** `ai_engine/confidence.py`, `backend/database.py`, and `frontend/src/utils/confidence.ts`.
- **Presentation and types:** `frontend/src/components/analysis/ConfidenceAssessmentSummary.tsx`, `frontend/src/pages/Reports.tsx`, `frontend/src/services/chatService.ts`, and `frontend/src/types/index.ts`.
- **Regressions:** `backend/tests/test_confidence_assessment.py`, new `backend/tests/test_evidence_schema.py`, `backend/tests/test_report_snapshot_migration.py`, `backend/tests/test_analysis_refresh.py`, `backend/tests/test_document_analysis_end_to_end.py`, and `frontend/tests/analysis-progress.test.mjs`.
- **Documentation:** `docs/supported_file_formats.md`, project audit/verification notes, and the focused RTF/static-analysis fix reports.

## Remaining limits

- No browser session was run. The actual model path was verified through FastAPI TestClient and SQLite; frontend tests, typecheck, lint, and build are not proof of visual browser behavior. The browser-generated HTML download was inspected in code but not opened in a browser.
- The actual benign maintenance document was not present among the supplied source files; benign DOCX/RTF coverage uses synthetic fixtures with expected labels held in the test manifest.
- Valid `.xls` parsing is not covered in this environment because `xlrd` is absent. Legacy `.ppt` does not have full slide-text extraction. RAR and 7-Zip member content is metadata-only here (`py7zr` is absent), and ELF structural parsing is unavailable here because `pyelftools` is absent. Those results remain partial/unsupported.
- OCR requires native Tesseract; QR decoding, antivirus scanning, and dynamic execution analysis are not implemented. Some embedded objects, encrypted/corrupt files, binary variants, and over-limit content remain partial or unsupported.
- No labeled precision/recall, false-positive/false-negative rate, or confidence calibration was measured. A numeric confidence score must remain unavailable until such validation is added.

Uploaded scripts, macros, binaries, and archive members were not executed during analysis or testing.

## Follow-up validation: dashboard metrics and persisted progress (2026-10-22)

The dashboard's `Unknown Senders` total now comes from the authenticated chat/contact classification used by the Unknown section, with duplicate legacy chat rows collapsed by participant identity. It no longer treats each unknown-sender report as a sender. Report, threat, and high-risk cards remain separate metrics and use the existing active 30-day report scope; threat totals exclude undetermined/unknown outcomes, and message totals use distinct message identities. The authenticated `/security-center/summary` endpoint scopes results to its user. Health polling reports database and configured local-model availability without running an inference request each time.

A read-only snapshot of the current database, aggregated without account identifiers, showed three owner/sender pairs classified as unknown across four users; 123 active reports and 123 distinct analyses; 49 threat reports across 49 distinct messages; and 17 high-risk reports across 17 distinct messages. The two owners with reports had 121 and 2 reports respectively, while each had one distinct unknown sender. This reproduces the report-inflation problem and confirms the corrected summary counts. The active browser's authentication token was unavailable, so these aggregates cannot be attributed to the currently logged-in account. The project database was queried read-only for this check.

Persisted progress treats a skipped, non-applicable attachment stage as not required for successful completion: a successfully completed no-attachment analysis can show 100% while still accurately displaying 6 of 7 stages completed and the file stage skipped. Failed, warning, pending, or running required stages do not permit 100%. A real local `qwen3:4b` unknown-sender analysis through FastAPI TestClient in a temporary SQLite database completed, saved one report, and returned 100% progress; the project database was not used for that integration check. Live health reported the database connected and Ollama/model available; periodic health polling does not claim inference was checked.

Latest checks after the progress assertion correction:

- Backend: `backend\\venv\\Scripts\\python.exe -m unittest discover -s backend\\tests` — **218 tests passed, 0 failed, 1 skipped** (`Ran 218 tests in 142.718s`).
- Frontend: `npm test` — **36 passed, 0 failed**.
- Frontend: `npm run typecheck` — passed.
- Frontend: `npm run lint` — zero errors and three existing Fast Refresh warnings in Auth, Settings, and Toast contexts.
- Frontend: `npm run build` — passed; Vite reported outdated Browserslist data.
- `git diff --check` — passed; Git printed only LF-to-CRLF working-copy notices.

The dashboard/progress follow-up touched `backend/main.py`, `backend/analysis_progress.py`, `ai_engine/llm_processor.py`, `backend/tests/test_chat_sections_unread.py`, `backend/tests/test_local_model_health.py`, `backend/tests/test_analysis_progress_metrics.py`, `frontend/src/pages/SecurityCenter.tsx`, `frontend/src/pages/Chats.tsx`, `frontend/src/services/reportService.ts`, `frontend/src/types/index.ts`, `frontend/src/utils/chatSections.ts`, `frontend/src/utils/analysisProgress.ts`, and `frontend/tests/analysis-progress.test.mjs`. This worktree already contained substantial staged, unstaged, and untracked project edits; those were preserved.

No browser automation was available, so desktop/tablet/mobile rendering and actual keyboard/touch interaction were not verified in a browser during this follow-up. Responsive source rules and component behavior are covered by frontend checks, but those checks do not substitute for visual browser verification.

## Follow-up validation: Security Center performance and dashboard UI (2026-10-22)

The Security Center previously assembled its summary by loading all of a user's chats and all retained reports, then normalizing and deserializing report payloads to calculate a few metrics. Its activity list also loaded more jobs than it displayed. Threat totals could be inferred from category/risk when a final validated assessment was absent, and activity status could be mistaken for the analysis verdict. The frontend could suppress the follow-up request under React StrictMode, fetched health independently, and did not show a concise result summary for each activity.

The summary now uses compact, user-scoped SQL aggregates and fetches at most six recent unknown-sender jobs. Additive indices support chat membership, retained-report aggregation, recent jobs, and analysis/report lookups. Threat metrics count only recognized final threat assessments; high-risk messages count distinct message identities and require a validated threat outcome plus High/Critical risk. Undetermined and provisional LLM-only suggestions remain excluded. Recent activity keeps lifecycle status separate from its final result summary and links to the actual retained report. The dashboard has responsive metric cards, stable loading/error/empty states, retry, and bounded activity. Frontend request deduplication is in-flight only and scoped by the active token; health checks have a timeout and avoid polling while the page is hidden. Dashboard reads do not trigger local-model inference.

On a temporary copy of the project database, a 25-run comparison of the previous report/chat loading path and the optimized summary handler measured a median of **105.78 ms versus 36.24 ms** (65.7% lower) and p95 of **170.47 ms versus 45.99 ms**. The old path deserialized 121 reports; the new endpoint returned six activity entries and a 2,366-byte summary. Aggregate metrics matched for the sampled data. These timings measure backend data assembly only; they exclude HTTP authentication, network transfer, React rendering, and browser page load. `EXPLAIN QUERY PLAN` confirmed use of the added lookup indices; small final sorting/distinct aggregation steps remain. The project database was not modified for the benchmark.

Files changed for this follow-up: `backend/main.py`, `backend/database.py`, `backend/tests/test_chat_sections_unread.py`, `frontend/src/pages/SecurityCenter.tsx`, `frontend/src/services/reportService.ts`, `frontend/src/services/healthService.ts`, `frontend/src/hooks/useHealthCheck.ts`, `frontend/src/types/index.ts`, and `frontend/tests/analysis-progress.test.mjs`.

Checks run after the implementation:

- Backend full suite: `backend\\venv\\Scripts\\python.exe -m unittest discover -s backend\\tests` — **218 tests, 0 failures, 1 skipped** (`Ran 218 tests in 118.475s`).
- Focused dashboard regression suite — **29 passed**.
- Frontend `npm test` — **37 passed**.
- Frontend `npm run typecheck` — passed.
- Frontend `npm run lint` — zero errors and three existing Fast Refresh warnings in Auth, Settings, and Toast contexts.
- Frontend `npm run build` — passed; Vite reported outdated Browserslist data.
- `git diff --check` — passed; Git emitted only LF-to-CRLF working-copy notices.

No browser automation was available. This follow-up did not verify actual browser rendering, viewport behavior, network request counts, or end-user page-load time. The worktree contained pre-existing staged, unstaged, and untracked edits; they were preserved. The database file was only read for aggregate profiling, while benchmark and tests used temporary databases.
