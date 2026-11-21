# Complete E2E verification: checkpoint and resumed run

Verification date: 31 October 2026, Asia/Kolkata (IST).

Follow-up, 1 November 2026: [original model assessment retention](provisional-model-assessment-verification.md)
adds bounded, explicitly unverified diagnostics before evidence mapping. The
historical live XLS failure and all results below remain unchanged.

This report records the completed automated checkpoint from approximately
02:43 IST and separates it from the subsequently resumed live browser and
HTTP/model checks. Passing a synthetic scenario establishes that scenario's
behavior; it does not establish detection accuracy or exhaustive feature
coverage. The resumed run completed with 63 browser assertions passed and
31 of 32 live-model scenarios passed. Routine XLS remains an explicit failure;
all 32 saved-result integrity checks passed. Test services were stopped and the
application database remained unchanged.

## Completed automated checkpoint

| Check | Recorded result | Evidence under `.validation-complete-e2e/` |
| --- | --- | --- |
| Backend full suite | 413 run: 401 passed, 12 skipped; zero failures/errors; 263.723 seconds | `backend/full-suite-final.log`, `backend/full-suite-final-summary.json` |
| Focused file-analysis suite | 177 run: 167 passed, 10 skipped | `files/focused-final.log` |
| PDF evidence-retention regressions | Four passed | `files/pdf-coverage-final.log` |
| Synthetic parser/OCR matrix | 32 of 32 fixtures passed across 16 extensions | `files/parser-matrix-results.json` |
| Frontend tests | 148 passed; zero failures/skips | `frontend/tests-final.log` |
| TypeScript | Passed | `frontend/typecheck-final.log` |
| ESLint | Zero errors, two existing Fast Refresh warnings | `frontend/lint-final.log` |
| Production frontend build | Passed; 1,658 modules transformed | `frontend/build-final.log` |

The frontend warnings concern mixed component/helper exports in
`AuthContext.tsx` and `ToastContext.tsx`. The build also reports its existing
outdated Browserslist-data notice. The first sandboxed build could not start
esbuild (`spawn EPERM`); the permitted retry and final build succeeded.

Backend tests use FastAPI TestClient, temporary SQLite databases and controlled
model boundaries where appropriate. They are distinct from the real HTTP,
persistent-worker and Ollama runs. Frontend handler/rendering regressions are
distinct from the live browser checks. Focused suites overlap the full suite;
their counts must not be added to produce a total of unique tests.

## Confirmed source fixes in this checkpoint

| Defect | Resulting behavior | Source and regression coverage |
| --- | --- | --- |
| Oversized API identifiers reached SQLite and produced HTTP 500 | Positive identifiers must fit SQLite's signed 64-bit range; 13 oversized path/body/form/read-watermark cases return HTTP 422 before database access | `backend/main.py`: `DatabaseId` and request/route validation; `backend/tests/test_api_security_boundaries.py` |
| Concurrent duplicate registration produced HTTP 500 | The database unique constraint arbitrates insertion; duplicates become HTTP 400, with rollback and connection cleanup. Four simultaneous requests create one account and return one 200 plus three 400 responses | `backend/main.py`: `register_user`; `backend/tests/test_api_security_boundaries.py` |
| Concurrent chat creation produced duplicate conversations | A `BEGIN IMMEDIATE` transaction surrounds participant validation, symmetric lookup and insertion. Eight concurrent requests, including reversed participant order, return one conversation ID | `backend/main.py`: `create_chat`; `backend/tests/test_api_security_boundaries.py` |
| Frontend registration allowed passwords rejected by the backend | Registration requires eight Unicode code points, rejects isolated surrogates and enforces the 72 UTF-8-byte bcrypt boundary while preserving the credential text | `frontend/src/pages/Register.tsx`; `frontend/tests/authentication-forms.test.mjs` |
| Two synchronous auth submissions could enter before React disabled the button | Register and login use synchronous submission locks, released after failure to permit retry | `frontend/src/pages/Register.tsx`, `frontend/src/pages/Login.tsx`; `frontend/tests/authentication-forms.test.mjs` |
| Login rejected whitespace passwords accepted by registration | Login rejects an actually empty password and passes the exact entered credential | `frontend/src/pages/Login.tsx`; `frontend/tests/authentication-forms.test.mjs` |
| PDF extraction silently removed late evidence while reporting complete extraction | Selectable text and OCR text use the shared 250,000-character document limit rather than silent 50,000/10,000-character per-page slices; reaching the shared limit is disclosed as partial coverage | `ai_engine/pdf_processor.py`; `backend/tests/test_pdf_evidence_coverage.py` |

The saved PDF reproduction originally returned 50,031 characters, omitted a
late credential request and reported complete extraction. After the fix it
retained 71,758 characters including the request. Four regressions cover late
selectable text, embedded-image OCR, scanned-page OCR and explicit shared-limit
disclosure. The OCR retention regressions control the recognition result to
isolate text retention; the separate parser matrix invokes real Tesseract.

The backend boundary suite also verifies missing/invalid bearer-token rejection
for all 31 private routes in the recorded 35-route inventory (62 checks), outsider
chat access rejection, cross-account contact restrictions, SQL-injection login
failure, attachment path-traversal rejection and SQLite integrity/foreign-key
checks. This is bounded regression coverage, not a comprehensive penetration
test. See `.validation-complete-e2e/backend/backend-verification.json` for the before/after reproductions.
Its phrase `production_changes: None` refers to production data used by the
tests; the application source fixes above did occur.

## Why twelve backend tests were skipped

Eleven regressions depend on optional original user files that were not configured
for this run. One additional original-log test requires explicit live-model opt-in.

| Optional coverage | Skipped tests | Requirement |
| --- | --- | --- |
| Exact original uploaded ZIP | One | `SECURECHAT_EXACT_ZIP_FIXTURE` |
| Original RAR and 7z metadata | Two | `SECURECHAT_ARCHIVE_FIXTURE_DIR` |
| Original training ODT inline-image OCR and multi-format lure-rule interface | Two | Original training-document fixtures |
| Original normal meeting ODT | One | Original normal-document fixture |
| Original Maple DOCX, Silver Pine ODT and Willow DOC assessments | Three | `SECURECHAT_DOCUMENT_FIXTURE_DIR` |
| Original VPN-log full-scan/timeout and successful-interpretation regressions | Two | `SECURECHAT_VPN_LOG_FIXTURE` |
| Original VPN-log upload/persistence with actual local model | One | `SECURECHAT_VPN_LOG_FIXTURE` plus `SECURECHAT_RUN_LIVE_LOG_MODEL=1` |

These skips do not imply a missing parser dependency. Synthetic parser and
failure-path regressions ran separately; the original-file scenarios themselves
were not rerun by this checkpoint.

## Format coverage and limits

The parser matrix contains one routine and one suspicious synthetic example for
each of these 16 extensions: PDF, TXT, DOC, DOCX, ODT, RTF, XLS, XLSX, CSV, PPT,
PPTX, PNG, JPG, JPEG, LOG and ZIP.

All 32 fixtures reported analyzed status and complete extraction, had no fixture
validation errors, retained their source SHA-256 values and reported no content
execution. All sixteen routine fixtures produced zero canonical findings.
Fifteen suspicious fixtures produced one canonical finding each; the suspicious
LOG produced eight. The LOG scenario contains recorded security events rather
than a sender's request. ZIP fixtures contain one text member. Raster text is
recognized by the installed Tesseract executable. Genuine legacy XLS fixtures
use the test-only `xlwt` dependency; DOC/PPT fixtures use genuine OLE structures.

The parser matrix makes zero model calls and does not exercise the HTTP API or
browser. Its bounded examples do not establish unrestricted encrypted,
malformed, oversized, nested-archive, macro, executable or embedded-content
coverage. Existing regression suites exercise explicit limitation/failure
paths. RAR/7z member-content inspection remains outside supported coverage.
PDF processing retains its page, image, pixel, time and shared-text limits;
the extraction fix does not remove those bounds.

## Earlier live checkpoint, before resumption

The interrupted expanded live matrix had recorded four passing actual-model
results (routine TXT, DOC, DOCX and ODT). Its PDF download hash assertion failed,
and the run stopped after uploading the routine RTF without saving a terminal
result. The harness was subsequently changed to reuse an earlier same-name
attachment only when its downloaded hash matches the current fixture. The
completed resumed matrix below establishes the final result; the interrupted
output is not a complete-format success claim.

The interrupted expanded browser run passed 44 assertions before its report
filename-search assertion failed. The captured page body showed the matching
PDF report. The resumed run below resolved the query/loading timing issue and
completed the remaining assertions. The earlier 30 October browser run documented
in [live-browser-verification.md](live-browser-verification.md) is a separate,
completed run with 63 assertions; it must not be counted as the final result of
this expanded run.

The earlier bounded latency sample completed 160 real GET requests across
message snapshots, report summaries, Security Center and account preferences.
Sequential p95 was 99.39 ms and concurrent p95 was 196.05 ms, with a persisted
local-model stage observed running. Evidence: `live/performance-results.json`.
This sample used a small synthetic dataset and does not establish production
capacity, sustained-load behavior, model accuracy, CPU cost or absence of leaks.

## Resumed browser verification

The resumed browser run passed **63 assertions**, exit code 0. It exercised real
registration/login, duplicate submission protection, navigation, contacts,
message sending/polling, attachment upload/download and reload persistence,
settings persistence, unknown-sender results, report search/filtering/details,
printable HTML download, Chrome PDF rendering, logout and protected routes.
Security Center and report dialogs fit 320, 390, 768 and 1280 pixel viewports.
There were zero uncaught exceptions, console errors, failing HTTP responses,
uncancelled network failures or browser error-log entries. The browser made no
requests to the production backend port. Evidence: `live/browser-results.json`,
`live/browser-final.log`, `live/browser-final-exit-code.txt`, screenshots,
downloaded report HTML and `live/browser-printed-report.pdf`.

The harness now waits for the requested search/filter response and matching
rendered report IDs, rather than accepting stale rows during the search debounce.
It clears reused-profile authentication before mounting the application and
waits for the final report-filter reset before logout. A preceding rerun passed
58 assertions but failed its strict HTTP-error check; the original ledger did
not preserve those response details, so its exact failing request is unconfirmed.
The final run retained the strict check and passed. Failure artifacts now include
redacted network diagnostics without bearer tokens or request bodies. These are
test-harness changes; the resumed run made no application source changes.

## Completed live matrix and saved-result revalidation

The accumulated real HTTP/worker/Ollama matrix completed all **32 scenarios**
across 16 extensions: **31 passed, one failed**. Four matching-hash passes from
the earlier checkpoint were reused; the resumed harness processed the remaining
28 scenarios. A separate read-only HTTP revalidation then checked all 32 results
against the current isolated database, including the four imported passes and
the failed XLS case. No model response or API result was stubbed in these live
checks.

| Scenario group | Observed result |
| --- | --- |
| Sixteen suspicious fixtures | All retained supported findings and `Threat Detected`; actual model verification succeeded |
| Fourteen routine document/image/archive fixtures | `No Threat Detected`, zero canonical findings, verified model output |
| Routine LOG | Verified model interpretation, zero findings, final `Unable to Determine` within `reported_log_activity` scope, as required by log policy |
| Routine XLS | Unsupported classification rejected; incomplete model verification and `Unable to Determine`; strict fixture expectation failed |

The final revalidation passed **persistence integrity for all 32**: current
source and authenticated-download SHA-256 match the immutable manifest;
receiver jobs remain terminal; each checked message has exactly one
recipient-owned report; report/message assessments, model statuses and canonical
evidence agree; an unrelated account receives HTTP 404 for every checked report.
The incomplete XLS is explicitly checked for absence of a safety clearance.

The matrix and revalidator both exit **1** because the XLS model expectation
remains unsatisfied. The revalidation proof records
`persistence_integrity_passed: true` and `model_expectations_passed: false`;
these results must not be reported as a completely passing model matrix.

Evidence under `.validation-complete-e2e/live/`: `live-matrix-results.json`,
`live-matrix-resumed.log`, `live-matrix-resumed-exit-code.txt`,
`matrix-revalidation-results.json`, `matrix-revalidation.log`,
`matrix-revalidation-exit-code.txt`, and the individual `matrix-*.json` snapshots.

### Observed routine XLS limitation

The routine `safe.xls` did not meet the matrix's model-verification expectation.
The real parser extracted all 510 characters with complete coverage and zero
canonical findings. The saved model classification was `Phishing` without
supporting evidence. The evidence gate rejected it and persisted a terminal
failed job, partial analysis, incomplete model verification and the final
`Unable to Determine / Undetermined / Cannot Determine Safely` assessment.
This is an observed unresolved model-classification limitation; it is not a
passing benign-classification case. The run does not retry this result to obtain
a passing classification. Evidence: `live/matrix-safe-xls.json` and the matrix
result ledger.

The successful raw model response was not retained. `model_risk_level: Unknown`
is set after the safety gate has already overwritten the intermediate risk, so
it cannot establish the model's original risk or explanation. A useful follow-up
is to retain validated original model fields as explicitly provisional data
before safety mapping. The XLS text includes raw OLE stream strings; their
contribution to the unsupported classification is unproven.

## Isolation, cleanup and changed harness checks

The application database SHA-256 remained
`BD5AC051AD1CCAA938C27F382948E84CC2CB41FA5E06EB1BC942679C9AC81871`, matching
the original pre-run checkpoint and the final post-cleanup check. The isolated
SQLite database passes `PRAGMA integrity_check` and has no foreign-key
violations. Its extra historical PDF result is retained separately from the
32 exact-hash matrix scenarios.

The first cleanup attempt refused a nested process-manifest record before
stopping any process. The captured manifest was normalized and the PowerShell
launcher now preserves a flat JSON array during serialization and restart
loading. A PowerShell round-trip check and actual cleanup passed, retaining
process-start-time/executable checks. All four captured API/Vite/Chrome/Ollama
processes were stopped; ports 8013, 5183, 9233 and 11434 were confirmed closed.
Evidence: `live/storage-integrity-results.json`, `live/cleanup-results.json`.

The resumed edits affect the browser/revalidation/service harnesses, this report
and the artifact ignore rule. Both changed Node harnesses pass `node --check`;
the browser and revalidator were exercised against real services, and the
PowerShell manifest handling was checked with the actual captured records.
The application-source test counts above belong to the completed automated
checkpoint. `.validation-complete-e2e/` is ignored so local synthetic sessions,
databases, browser profiles and logs are not added to source control.
The consolidated machine-readable result is
`.validation-complete-e2e/verification-summary.json`.

This run does not prove every interactive control, detector
accuracy, false-positive/negative rates, confidence calibration, production-scale
capacity or memory-leak absence. Original fixture-dependent skips remain explicit
unless those fixtures are supplied and the corresponding tests are actually run.

## Reproduction commands

Run from the repository root using the existing Python/Node environments. The
backend wrapper sets a temporary database before test discovery imports the
application, preventing its initialization from targeting the project database:

```powershell
@'
from pathlib import Path
import tempfile
import unittest
from backend import database

with tempfile.TemporaryDirectory(prefix="securechat-e2e-tests-") as folder:
    database.DATABASE_NAME = str(Path(folder) / "bootstrap.db")
    suite = unittest.defaultTestLoader.discover("backend/tests")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)
'@ | backend/venv/Scripts/python.exe -
```

Frontend checks, from `frontend/`:

```powershell
npm test
npm run typecheck
npm run lint
npm run build
```

Generate a separate parser matrix in a new or empty output directory; the
generator refuses to overwrite a populated directory:

```powershell
backend/venv/Scripts/python.exe -m pip install -r backend/requirements-test.txt
backend/venv/Scripts/python.exe tools/e2e/generate_multimodal_fixtures.py --output .validation-format-rerun --verify
```

See [the fixture guide](../tools/e2e/FORMAT_FIXTURES.md) for prerequisites and
scope. The existing live harnesses use the immutable manifest under
`.validation-complete-e2e/files/`, isolated storage under
`.validation-complete-e2e/live/`, API port 8013, frontend port 5183 and Chrome CDP
port 9233. They require installed Chrome, Tesseract, Ollama and local `qwen3:4b`.
They create synthetic accounts and invoke real local inference:

For a fresh checkout only, first generate the manifest at the location these
live harnesses expect. The destination must be new or empty. Preserve the
existing manifest and fixtures when resuming this run:

```powershell
backend/venv/Scripts/python.exe tools/e2e/generate_multimodal_fixtures.py --output .validation-complete-e2e/files --verify
```

Start the services, then wait for each readiness check to succeed before
running the Node harnesses. A successful process launch alone does not establish
that Vite, Chrome or the API is ready:

```powershell
tools/e2e/services.ps1 -Action start
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8013/health -TimeoutSec 15 | Select-Object StatusCode
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:5183 -TimeoutSec 15 | Select-Object StatusCode
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:9233/json/list -TimeoutSec 15 | Select-Object StatusCode
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:11434/api/tags -TimeoutSec 15 | Select-Object StatusCode
node tools/e2e/live_matrix.mjs
node tools/e2e/revalidate_matrix.mjs
node tools/e2e/browser.mjs
node tools/e2e/performance.mjs
tools/e2e/services.ps1 -Action stop
```

The matrix command resumes the saved synthetic session and skips already passing
matching-hash fixtures. Run the browser after the matrix has saved results.
Service stop uses captured process identities and verified descendants; it does
not stop unrelated services. The latency script observes existing jobs and does
not submit analysis, so running it while idle does not reproduce the earlier
active-model observation. Results and logs in ignored validation directories are
local artifacts rather than committed evidence bundles.
