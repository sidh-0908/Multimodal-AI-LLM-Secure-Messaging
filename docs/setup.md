# SecureChat AI local setup

These instructions start the existing FastAPI, SQLite, React, and local Ollama application on Windows. Attachment inspection is static; submitted files and embedded active content are not executed.

## Requirements

- Python 3.11.9
- Node.js and npm
- Ollama, with the configured model available locally
- Tesseract OCR installed and available on `PATH` for image and scanned-PDF text extraction

See [supported file formats](supported_file_formats.md) for parser coverage, limits, optional libraries, and unsupported cases. RAR and 7-Zip members now use bounded extraction followed by the existing static file analyzers. Uninspected members keep the result partial; extraction alone does not establish safety.

## Install dependencies

Run from the repository root in PowerShell:

```powershell
py -3.11 -m venv backend\venv
.\backend\venv\Scripts\python.exe -m pip install --upgrade pip
.\backend\venv\Scripts\python.exe -m pip install -r backend\requirements.txt
npm ci --prefix frontend
```

If the `backend\venv` environment already exists, skip the `venv` creation command.

Install the native Tesseract OCR application separately and confirm `tesseract.exe` is on `PATH`. The Python `pytesseract` package is only its wrapper.

Archive inspection requires the declared `py7zr>=1.1.4,<1.2` and `rarfile>=4.5,<5` dependencies in the backend environment. The 7-Zip path uses a bounded writer in a disposable decoder process. Stored RAR members can be read directly by `rarfile`; compressed non-solid RAR members additionally need a local UnRAR or 7-Zip extraction utility. The backend checks `PATH` and conventional Windows installation locations. To select an executable explicitly, set `SECURECHAT_RAR_BACKEND` in the backend shell, for example:

```powershell
$env:SECURECHAT_RAR_BACKEND = 'C:\Program Files\7-Zip\7z.exe'
```

Solid RAR content is skipped and remains partial because the external decoder does not expose discarded expansion needed to enforce the shared byte budget. Password-protected content or headers, unsafe or duplicate paths, links, corrupt files, missing dependencies and extraction limits also remain explicit limitations. See [archive content extraction verification](archive-content-extraction-verification.md) for the current behavior and genuine synthetic archive checks.

The original compressed-RAR and twelve-scenario upload/model/report/browser
acceptance results are documented in [RAR end-to-end verification](rar-archive-end-to-end-verification.md).
Successful OCR with no recognized text is recorded separately from failed or
skipped OCR; completed reports retain the configured inspection scope.

The backend installs `xlrd>=2.0.1,<3` for legacy binary `.xls` workbooks. Install the requirements into the same virtual environment used to start FastAPI. Legacy `.ppt` is parsed directly from its OLE `PowerPoint Document` stream and needs no PowerPoint installation. For `.xls`, formula tokens are decompiled to text without calculation, and legacy hyperlink targets and worksheet notes are extracted within configured limits. Shared/array or unsupported formula tokens, and macro or embedded OLE content, remain partial and are never executed.

## Start Ollama

If Ollama is not already running as a background service, start it in a separate PowerShell window:

```powershell
ollama serve
```

Pull and verify the default model once:

```powershell
ollama pull qwen3:4b
ollama list
```

The backend defaults to `OLLAMA_MODEL=qwen3:4b`. To select another installed model, set `OLLAMA_MODEL` in the same PowerShell window used to start the backend. Model availability and its context limit are checked by the backend. Ollama failure leaves deterministic findings available and the AI assessment explicitly incomplete.

## Start the backend and frontend

From the repository root, start FastAPI:

```powershell
.\backend\venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

Local startup creates `backend/.secrets/jwt.key` once and reuses it across restarts, so restarting the backend no longer invalidates an otherwise valid login. This directory is excluded from Git. An explicitly configured `SECURE_MESSAGING_SECRET_KEY` still overrides the local key; keep that value stable across restarts. `SECURECHAT_SECRET_KEY_FILE` can select another local key location.

The runtime requirements include `wsproto` for Uvicorn's WebSocket transport. Install the updated requirements into the environment that runs the backend and restart it after upgrading. The shared authenticated `/ws/messages` connection delivers committed message and analysis changes; disconnected clients retry and recover from persisted HTTP snapshots. Run one backend process with the current SQLite/in-memory notification architecture. Multiple workers require a shared notification broker.

In another PowerShell window, start Vite:

```powershell
Set-Location frontend
npm run dev
```

Open the local URL printed by Vite (normally `http://localhost:5173`). FastAPI listens on `http://127.0.0.1:8000` by default. The existing SQLite database remains at `database\secure_messaging.db`; startup does not reset it.

Database initialization also applies the mandatory numerical-confidence migration. Original historical snapshots are preserved before confidence is recomputed from retained evidence, and historical estimates remain labeled as retrospective. New analyses and reports require a score and matching metadata. See the [confidence methodology](confidence-scoring-methodology.md) and [verification results](confidence-scoring-verification.md) for the provisional method and its limits.

## Run the checks

From the repository root:

```powershell
.\backend\venv\Scripts\python.exe -m unittest discover -s backend\tests
git diff --check
```

From `frontend`:

```powershell
npm run typecheck
npm test
npm run lint
npm run build
```

The automated suite covers bounded parsers, OCR, deterministic evidence, model failure paths, API ownership, progress, persistence, and retention. Passing those checks does not verify browser scrolling or visual rendering; check those interactions in a browser separately.

The genuine legacy `.xls` regression fixtures are created with `xlwt`. Install `backend\requirements-test.txt` in the backend environment before running the suite; this file includes the runtime requirements and the fixture-only writer dependency.
