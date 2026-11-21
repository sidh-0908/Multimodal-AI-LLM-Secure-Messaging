# RAR archive and nested-file acceptance

Resumed 3 November 2026, Asia/Calcutta. This report follows the user's detailed
RAR request and supersedes the original RAR result in the
[earlier extraction report](archive-content-extraction-verification.md).

## Root cause and implementation

The old RAR/7z dispatch called `analyze_metadata_only_archive`: it listed members
but never supplied their bytes to the existing file analyzers. The current
`analyze_content_archive` path uses `ai_engine/archive_reader.py` to obtain
bounded bytes in disposable decoder workers. Signature-based dispatch feeds
each member to the existing PDF, document, image, text or archive analyzer.
Extracted files are never executed and contained URLs are not followed.

After extraction was implemented, the original PDF still appeared incomplete
because successful OCR with no recognized text was treated as failed coverage.
`pdf_processor.extract_pdf_text` now records successful empty OCR separately
from failed, unavailable, skipped and limited OCR. The latter still prevent
completed inspection. Scope notes explain that OCR inspects text rather than
all visual meaning or QR codes.

The final completion guard also rejects unknown, negative, boolean and
non-integer member measurements, extraction/inspection mismatches, unknown
limitation counts, metadata-only results and explicit incomplete parser states.
Known empty archives can complete with measured zero counts. A clean model
opinion cannot supply missing coverage or invent source-backed findings.
The frontend applies the same measured-count requirements when recognizing
completed scoped archive reports.

RAR4 and RAR5 fixtures, real password encryption, nested ZIP and nested RAR
exercise the same existing pipeline. Deterministic findings retain the member
path and source evidence. Cross-verification, Qwen assessment, receiver jobs,
report persistence and ownership checks remain active. Report details and HTML
exports expose the saved recursive member tree, inspection measurements,
extracted text, coverage notes and findings. Report-summary policy version 5
recognizes completed scoped inspection without rewriting saved snapshots.

## Original archive

The original `1561440539.rar` is a compressed RAR, decoded by the installed
7-Zip backend. The saved receiver result contains:

| Measurement | Actual result |
| --- | --- |
| Archive entries / files discovered | 1 / 1 |
| Files extracted / inspected | 1 / 1 |
| Expanded and inspected member bytes | 128,998 |
| Member | `Writing Tasks 1 and 2 (Academic).pdf` |
| Detected member type | PDF document |
| PDF pages inspected | 4 |
| Embedded images with completed OCR | 3; two successful empty results |
| Saved PDF text | 4,302 source characters; 4,350 with extraction labels |
| Source-backed threat findings | 0 |
| Local Qwen verification | Verified |
| Final status | Completed with warnings |
| Scoped assessment | No Threat Detected / Low / Review Inspected Scope |

The assessment explicitly uses `inspected_archive_content`,
`attachment_safety=not_assessed` and `compromise_confirmed=false`. This is the
result of configured inspection, not an unconditional attachment-safety claim.
The browser checks expand the nested PDF, compare its text with the saved
response and physically download the HTML export.

Original archive SHA-256:
`3c29c8fa6b8824625b6a86f787844be2b03ec70c15e7461f3c3535b58f4d6dc6`.
Nested PDF SHA-256:
`524227849f44e32f9f07a62be46958143ac4689370b997771b12e4f20b5f4481`.

## Executed verification

- Full backend discovery: **474 tests: 462 passed, 12 optional skips, zero
  failures/errors**, in 376.784 seconds. Skips concern optional original
  document/log fixtures and explicit live-model opt-in; the original RAR is
  separately exercised by the actual HTTP/model acceptance below.
- Focused completed-scope and report-list suite: **36 passed**, including
  failed/skipped OCR, malformed archive measurements and preservation of
  independent report snapshots during summary rebuilds.
- Full frontend: **158 passed**, zero failures/skips; TypeScript and production
  build passed. ESLint has zero errors and two existing Fast Refresh warnings.
  The production build required an approved retry after sandbox `spawn EPERM`.
- Real HTTP uploads, persistent receiver workers, actual local Qwen3:4b,
  SQLite, chat and full report APIs: **13/13 successful acceptance cases**.
  The matrix consolidates successful cases from 2–3 November; resumption
  reran the nine previously failed model cases, and the original archive is
  additionally uploaded afresh against the final code. No model stubs are used
  in these live checks. Controlled-model regression suites separately verify
  that clean or failed model opinions cannot erase deterministic findings.
- Final real Chrome pass: **13/13 updated saved reports and 316 assertions**,
  zero uncaught exceptions or failing HTTP responses. Physical disclosure
  clicks reveal every nested result and exact saved member text; the tests
  compare canonical findings and actual inspection statistics, check 1280 px
  desktop and 390 px mobile layouts, and physically download and verify HTML
  reports into a fresh directory. Opening reports submits no new analysis.
  Twenty-six screenshots retain the final desktop/mobile rendering.

| Live case | Entries | Extracted | Inspected | Final assessment | Status |
| --- | ---: | ---: | ---: | --- | --- |
| Original compressed RAR/PDF | 1 | 1 | 1 | No Threat Detected / Low | Completed with warnings |
| Normal PDF | 1 | 1 | 1 | No Threat Detected / Low | Completed |
| Suspicious PDF | 1 | 1 | 1 | Threat Detected / High | Completed with warnings |
| Normal DOCX | 1 | 1 | 1 | No Threat Detected / Low | Completed |
| PDF, DOCX, TXT and image | 4 | 4 | 4 | No Threat Detected / Low | Completed |
| Nested ZIP | 1 | 1 | 1 | No Threat Detected / Low | Completed |
| Nested RAR5 inside RAR4 | 1 | 1 | 1 | No Threat Detected / Low | Completed |
| Password protected | 1 | 0 | 0 | Unable to Determine | Partial |
| Corrupt | 0 retained | 0 | 0 | Unable to Determine | Partial; total count unknown |
| Empty | 0 | 0 | 0 | No Threat Detected / Low | Completed |
| Unsupported member | 2 | 2 | 1 | Unable to Determine | Partial |
| Unsafe paths | 4 | 1 | 1 | Threat Detected / Medium | Partial; 3 path findings |
| Deep-member limit | 51 | 50 | 50 | Unable to Determine | Partial |

Every live case checks discovered/extracted/inspected measurements, retained
source text where available, canonical findings, model verification, final
assessment, saved chat/full report agreement, recipient ownership, attachment
download hash and source-file integrity. Unsupported content may be extracted
without being inspected. Supported threats remain visible even when other
inspection is partial. The corrupt archive's zero retained entries does not
establish a complete enumeration.

The application database was unchanged throughout verification:
`076bd9f89e3835232f6fbe2359109d25a0630195dcb3289248fd78a6939b5d90`.
All acceptance uploads and report writes use isolated E2E storage. These suites
overlap and their counts should not be added as unique tests.

Artifacts are under `.validation-archive-files/`:

- `resume-backend-full.log`, `resume-backend-summary.json` (including each skip).
- `resume-frontend-final-*.log`, `resume-frontend-final-summary.json`.
- `acceptance-live/matrix-results.json`, `acceptance-live/case-*.json`.
- `resume-live/matrix-final.log`, `resume-live/original-final.log`.
- `resume-browser/frontend-results-final.json`, desktop/mobile screenshots and
  fresh physically downloaded HTML reports.
- `resume-final-summary.json`, the combined results and integrity checkpoint.

## Dependencies and Windows setup

No additional dependency installation was necessary on resumption. Verified
versions in the backend virtual environment: `rarfile 4.5`, `py7zr 1.1.4`,
`PyMuPDF 1.28.2`, `pytesseract 0.3.13`, `ollama 0.6.3` and `xlrd 2.0.2`.
The existing requirements declare `rarfile>=4.5,<5` and `py7zr>=1.1.4,<1.2`.
Native 7-Zip and Tesseract are installed. The actual locally installed
`qwen3:4b` model was used for live acceptance.

See [Windows setup](setup.md) for environment creation, requirements and
startup. Compressed non-solid RAR needs a compatible native UnRAR/7-Zip
utility; `SECURECHAT_RAR_BACKEND` can select its executable. Stored RAR
members use the direct reader. No cloud model or additional service is needed.

## Files involved

- Extraction: `ai_engine/archive_reader.py`, `ai_engine/file_analyzer.py`,
  `ai_engine/archive_evidence.py`, `backend/requirements.txt`.
- Scoped completion and OCR: `ai_engine/pdf_processor.py`,
  `ai_engine/assessment.py`, `backend/report_summary.py` and the existing
  saved-response normalization in `backend/main.py`.
- Saved member rendering and export:
  `frontend/src/components/reports/ReportDetails.tsx`,
  `frontend/src/utils/reportExport.ts`, `frontend/src/utils/analysisResult.ts`
  and shared analysis presentation helpers; frontend scope guards are covered
  in `frontend/tests/analysis-result.test.mjs`.
- Regression fixtures and tests:
  `backend/tests/archive_acceptance_fixtures.py`,
  `backend/tests/test_archive_content_pipeline.py`,
  `backend/tests/test_archive_completed_scope.py` and the existing extraction,
  accounting, document, evidence and reporting suites.
- Repeatable live checks: `tools/e2e/rar_acceptance.mjs`,
  `tools/e2e/rar_browser.mjs`, `tools/e2e/cdp.mjs`, `tools/e2e/serve.py`.

## Remaining limitations

Solid RAR stays uninspected because the external decoder does not expose
discarded expansion needed to enforce the shared byte budget. Password-protected
content, unsupported members, corrupt archives, unsafe paths, links/special
files, missing parsers and exceeded limits remain explicit and cannot receive
clean clearance. Defaults remain depth 3, 1,000 metadata entries, 50 deep
member scans, 8 MiB per member, 32 MiB shared expansion and a 1,000:1 ratio.
Successful parser/OCR/model execution does not measure detector accuracy.
