# Document phishing evidence and saved-report verification

Date: 27 October 2026.

Update, 28 October 2026: the [normal-document correction](normal-document-root-cause-and-verification.md) separates successful configured text/OCR inspection from unsupported visual/QR interpretation. The partial-coverage statements below describe the previous saved snapshots and verification run. Successful OCR alone no longer makes a newly analyzed document partial; actual failed or omitted inspection still does. This continuation does not rewrite the three historical phishing reports.

The three reported documents previously had no canonical deterministic findings. Although the local model proposed phishing, the evidence gate correctly refused to turn an unsupported model opinion into a final threat assessment. Their saved outcome was `Unable to Determine`. The correction supplies source-linked document rules, preserves their evidence through normalization and persistence, and keeps inspection limitations separate from the supported threat outcome.

## Cause and correction

`Maple_482.docx` contains a delivery/payment lure, `Silver_Pine.odt` a sensitive-information request with application pressure, and `Willow_35.doc` an urgent account-restriction lure. The existing credential-oriented checks did not cover these combinations, so the original records had zero direct or threat-supporting findings. Document extraction was producing readable text; accepting the model's classification without evidence would not fix the missing deterministic support.

The format-independent document rule interface now recognizes these combinations, alongside the existing document-share installation rule. It evaluates bounded source spans, excludes classification annotations and URL paths from request signals, and requires correlated request/context/pressure signals. Generic urgency, ordinary document sharing, benign registry paths, training severity labels, and reserved example domains cannot establish a threat by themselves. Negation checks and paragraph boundaries constrain matching. A long streamed line retains local signal offsets, and cell/slide markers remain attached to findings.

Each document finding preserves its exact supporting excerpt, rule ID, severity, source location, source modality, file hash and provenance. Normalization merges repeated observations and additional locations without increasing the unique-finding count or treating parsers of the same attachment as independent sources. Canonical IDs retain the existing content/hash identity contract.

The supported assessment is scoped to `observed_document_content`, with `compromise_confirmed: false` and `attachment_safety: not_assessed`. Supported phishing evidence survives partial extraction or model failure; a partial inspection does not become safe. Numeric confidence remains unavailable (`null`); finding counts and severity are descriptive evidence, not calibrated probability.

Two extraction details also changed:

- DOCX keeps its ZIP container signature while a validated Word package receives the effective DOCX MIME type. An arbitrary ZIP or extension alone cannot supply that type.
- Inline OpenDocument PNG/JPEG references receive bounded local OCR with source location and per-image status. A successful OCR call returning no text is recorded as inspected with `no_text`; unavailable, timed-out, corrupt, unsupported, missing or over-limit content remains disclosed. Repeated references reuse OCR results while retaining their locations. QR codes and non-text visual content remain uninspected, so embedded images can still make document coverage partial.

See [supported formats and resource limits](supported_file_formats.md) for the complete extraction contract.

## Verification scope

Regression tests use temporary databases and uploads. Controlled local-model responses make rule, persistence and failure-policy assertions reproducible; the normal-database refresh is a separate real-model check. The three original uploaded files are copied into an ignored local validation directory, not committed as fixtures. Tests cover the original formats, synthetic benign and threatening content, malformed model output, model timeout, evidence beyond the model excerpt limit, source locations, stable evidence IDs, and repeated refresh preserving report identity and expiry.

Validation artifacts are retained under `.validation-document-threat/`. The earlier `backend-full.log` had two real regressions involving streamed evidence and XLS source locations; both pass on the current source. The earlier `backend-full-final.log` has no terminal summary and is not evidence of a passing full suite. The continuation's first full attempt incorrectly pointed the optional original-document fixtures at the hashed upload directory; its fixture failures are retained in `continuation-backend-full.log`. The corrected run uses `original-fixtures`, preserving original filenames.

Final source verification:

| Check | Result | Artifact |
| --- | --- | --- |
| Full backend suite, original document fixtures enabled | 377 tests in 187.354 seconds; 373 passed, 4 optional checks skipped; no failures or errors | `continuation-backend-final.log` |
| Original-file upload/pipeline/report cases and controlled-model failure cases | 11 tests passed | `continuation-original-documents.log` |
| Frontend tests | 136 passed, no skips or failures | `continuation-frontend-tests.log` |
| TypeScript | Passed | `continuation-frontend-typecheck.log` |
| ESLint | No errors; 2 existing Fast Refresh warnings | `continuation-frontend-lint.log` |
| Production build | Passed; outdated Browserslist data warning | `continuation-frontend-build.log` |
| Working-tree whitespace check | Passed | `continuation-diff-check.log` |

The frontend production build needed an approved retry because the sandbox initially blocked esbuild with `spawn EPERM`. The successful build used the same source and dependencies. The full backend suite emits intentional exceptions from failure-path tests; its terminal `OK (skipped=4)` establishes the result.

## Actual model and saved results

The existing local API was paused after confirming no analysis jobs were queued or running. The refresh script first retained `.validation-document-threat/before-document-refresh.db`, then refreshed only reports 270, 271 and 272 through the receiver refresh handler with actual local Ollama `qwen3:4b`. All three model interpretations were verified. Each final saved result is **Phishing / Threat Detected / Medium**, with one canonical source-linked finding, one threat-supporting finding, Medium supported/observed severity, one independent source and null numeric confidence.

| Original file | Visible report number / internal ID | Evidence rule | Persisted analysis and job | Actual refresh time |
| --- | --- | --- | --- | --- |
| `Maple_482.docx` | 128 / 270 | `document.delivery_payment_lure` | `completed_with_warnings`; job completed, 100% | 65.656 seconds |
| `Silver_Pine.odt` | 129 / 271 | `document.sensitive_information_lure` | partial; terminal partial job, 86% | 45.360 seconds |
| `Willow_35.doc` | 130 / 272 | `document.urgent_account_restriction` | `completed_with_warnings`; job completed, 100% | 38.313 seconds |

The ODT's one embedded image was actually submitted to OCR and inspected, yielding 318 characters. Its remaining limitation explicitly concerns non-text visual content and QR codes. Partial coverage does not erase the supported phishing finding, and it is not reported as a successful full inspection or an active job waiting to finish. The DOCX's effective MIME is `application/vnd.openxmlformats-officedocument.wordprocessingml.document`; the original ZIP container signature is retained. The legacy DOC is `application/msword`.

All original report IDs, display numbers, analysis IDs, message associations, creation values and expiry values were preserved. Message, analysis and report row counts did not change. The saved report and analysis snapshots matched, as did the normal report and chat handler responses. The post-restart comparison also confirmed that every unrelated report snapshot was byte-for-byte unchanged from the backup. Detailed sanitized results are in `persisted-document-results.json` and `continuation-report-refresh.log`.

The persisted results passed the unchanged production chat service adapter, analysis summary, chat card and report-details components. All three displayed Phishing and Medium, retained one unique finding and Medium observed/rule severity, and showed neither safe clearance nor a numeric confidence percentage. The initial standalone render check had passed a raw nested backend result directly to the chat component, bypassing its normal adapter; the validation harness was corrected to use `chatService.getMessages` with the saved response. No product behavior or assertion expectation was weakened to address that harness mistake. Results are in `persisted-view-results.json` and `continuation-saved-views.log`.

The API was restarted from the current source with its configured signing key, while the existing frontend remained available. The running API's authenticated report and chat endpoints were checked again using recipient-scoped credentials held only in memory. All three still matched the persisted assessments and evidence, with unchanged report numbers and expiry values. The health endpoint returned healthy, and the frontend root plus transformed Chats, Reports and analysis-summary modules returned HTTP 200. These checks are recorded in `continuation-smoke-results.json` and `continuation-service-smoke.log`. The local application is available at `http://127.0.0.1:5173` with its API at `http://127.0.0.1:8000`.

## Files involved

The document correction spans `ai_engine/document_evidence.py`, `file_analyzer.py`, `ocr_processor.py`, `evidence_schema.py`, `cross_verifier.py`, `confidence.py`, `assessment.py` and `ai_pipeline.py`, plus `frontend/src/utils/analysisSummary.ts`. Its regressions are `backend/tests/test_document_lures.py`, `test_document_embedded_ocr.py`, `test_document_evidence_schema.py`, `test_document_mime.py`, `test_document_threat_pipeline.py` and the document cases in `frontend/tests/analysis-summary.test.mjs`.

This continuation completed the pending verification, backed-up saved-report refresh, production-adapter component checks, service restart and documentation. It preserved the existing staged, unstaged and untracked implementation work.

## Limits

These checks establish the behavior of the supplied cases and regression suite, not detection accuracy or confidence calibration. A phishing lure does not prove the sender's identity, successful compromise or a malicious executable payload. OCR does not inspect visual semantics or QR destinations. Server-rendered component checks do not establish interactive browser behavior or visual layout.
