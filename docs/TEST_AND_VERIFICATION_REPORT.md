# Test and Verification Report

**Date:** 2026-10-20
**Purpose:** Safe audit of the current checkout. No application source, report rows, or project-database contents were changed.

## Commands executed

### Backend suite

The ordinary test command imports backend.main, which calls initialize_database() at import. To avoid touching the workspace DB, the audit redirected backend.database.DATABASE_NAME to a TemporaryDirectory before test discovery. The command was:

    $auditDbBefore = (Get-Item database\secure_messaging.db).LastWriteTimeUtc
    @'
    import os, tempfile, unittest
    import backend.database as database
    sandbox = tempfile.TemporaryDirectory(prefix='securechat-audit-db-')
    database.DATABASE_NAME = os.path.join(sandbox.name, 'bootstrap.db')
    suite = unittest.defaultTestLoader.discover('backend/tests')
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    sandbox.cleanup()
    raise SystemExit(0 if result.wasSuccessful() else 1)
    '@ | .\backend\venv\Scripts\python.exe -
    $auditTestsExit = $LASTEXITCODE
    $auditDbAfter = (Get-Item database\secure_messaging.db).LastWriteTimeUtc
    Write-Output "workspace_database_timestamp_unchanged=$($auditDbBefore -eq $auditDbAfter)"
    exit $auditTestsExit

**Result:** Passed. Ran 115 tests in 85.235 seconds; unittest reported OK. The project DB timestamp check printed workspace_database_timestamp_unchanged=True. Test cases emit expected tracebacks for intentionally simulated write and analysis failures; those cases passed.

The API/database tests use temporary databases and patch pipeline/model chat behavior for controlled cases. Tests that patch the model chat can still perform the local Ollama availability preflight unless that function is also patched; this is a read-only local check, not an inference request. No prompt was submitted during this audit. The OCR phishing regression creates a synthetic Pillow image and calls the local Tesseract executable; it does not use a user attachment.

### Frontend typecheck

    Set-Location frontend
    npm run typecheck

**Result:** Passed, exit code 0.

### Frontend lint

    Set-Location frontend
    npm run lint

**Result:** Passed with zero errors and three Fast Refresh warnings in AuthContext, SettingsContext, and ToastContext.

### Frontend tests

    Set-Location frontend
    npm test

**Result:** Passed, 6 of 6 tests. The Node test suite checks idle and terminal card behavior, no fabricated waiting percentage, real stage progress and display message number, queued state, failed terminal state, and deleted terminal state.

### Local model and OCR installation checks

    ollama list
    Get-Command ollama,tesseract

**Result:** qwen3:4b was listed locally and the Tesseract executable was found on PATH. The backend OCR regression also exercised Tesseract against a synthetic image. Neither check validates end-to-end browser uploads; no Ollama inference was run.

### SQLite schema and integrity checks

The database was opened with SQLite URI mode=ro. Read-only PRAGMA table_info, foreign_key_list, index metadata, integrity_check, and foreign_key_check were run. No user rows or private values were selected for output.

**Result:** integrity_check returned ok; foreign_key_check returned zero violations. The live analysis_jobs.message_id foreign-key action is NO ACTION and differs from fresh-schema code. This was documented as schema drift.

## Checks not run

| Check | Status | Why |
|---|---|---|
| npm run build | Not run | This audit was documentation-only; build output would write generated frontend files. Typecheck, lint, and frontend tests were run. |
| Browser/e2e or visual flow | Not run | No browser automation dependency or browser binary was available. |
| Live qwen3:4b inference | Not run | Installed-model presence was checked, but no prompt was submitted. |
| Real two-account API/browser lifecycle | Not run | No application server was started; tests used isolated test clients/databases. |
| Backend full suite against ordinary default command | Not run | Import-time database initialization would target the user’s project DB. The suite was run through the safe temporary-DB wrapper above. |
| git diff --check | Passed, exit code 0 | No whitespace errors; Git emitted only existing LF-to-CRLF working-copy notices. A separate scan checked the new documentation files for trailing whitespace and final newlines. |
| retention_test.py | Not run | It inserts a synthetic report into database/secure_messaging.db and does not remove it. |
| Report-inspection utilities | Not run | They may print report data; no user report rows were inspected. |
| Valid recursive RAR/7z extraction | Not run | The source explicitly treats member content as metadata-only/partial; this environment also lacks py7zr. |

## Coverage and limitations

The backend tests cover file parser limits, OCR helpers, deterministic evidence and cross-verification, model failure paths, API ownership, message/job persistence and progress, chat visibility/read watermarks, report snapshots/deletion/retention, and deletion-service logic. Python tests use unit and FastAPI TestClient integration paths; they are not full browser tests.

The frontend suite has one Node test file focused on AnalysisProgress rendering. It does not mount the full chat page, navigate routes, make API calls, verify actual scrolling, or inspect CSS in a browser.

No live model quality, latency, false-positive rate, false-negative rate, or confidence calibration was measured. The local model list check does not prove that a real analysis completes.

## Follow-up verification — 2026-10-21

The later full-project fix added a current verification pass. This historical
2026-10-20 audit above remains an accurate record of that earlier, read-only
session; the following results supersede its “not run” entries for model and
analysis checks:

- Backend: `python -m unittest discover -s backend\tests` — 167 tests passed.
- Frontend: `npm test -- --run` — 24 tests passed; `npm run typecheck` passed.
- Frontend lint: zero errors and the same three Fast Refresh warnings.
- Frontend production build passed. The first sandboxed attempt returned
  `spawn EPERM`; retrying with process permission succeeded.
- Actual `qwen3:4b` inference completed through the authenticated unknown-sender
  upload, persisted worker, chat API, SQLite, and report API for the three
  available original files: the account-restriction RTF, static-analysis-alert
  RTF, and fake-document-share DOC. Their chat/database/report assessments and
  normalized evidence matched.
- The account-restriction RTF remained Phishing / Threat Detected / Medium with
  partial file inspection. The static-analysis RTF remained Suspicious File /
  Threat Detected / Medium with four source-linked findings and partial
  inspection. The DOC remained Phishing / Threat Detected / Medium.
- These live runs do not measure model accuracy. No browser session, downloaded
  HTML report open, labeled evaluation, valid RAR/7z content scan, or real
  benign maintenance document was exercised. The available benign coverage is
  synthetic.
