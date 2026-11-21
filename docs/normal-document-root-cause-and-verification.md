# Normal-document inspection correction and saved-report verification

Date: 28 October 2026.

Verification completed: 29 October 2026. The previously unfinished backend suite now has a passing terminal result, including the original meeting ODT and all three original phishing documents.

The routine meeting document `07_Student_Project_Meeting.odt` previously displayed `Unable to Determine / Undetermined` even though its paragraph text and embedded-image OCR had been inspected and the local model returned `No Threat Detected / Low`. The correction distinguishes completed configured inspection from unsupported visual capabilities, preserves genuine failures as incomplete, and carries the scoped result consistently through saved responses, report summaries and frontend presentation.

## Root cause

The previous saved snapshot contained 1,880 extracted characters, successful OCR of one image yielding 72 characters, `character_truncated: false`, and no canonical threat findings. Nevertheless, OpenDocument extraction treated the general statement that visual semantics and QR codes are unsupported as a partial-extraction limitation. Downstream file handling then described that partial state as reaching a safety limit, even though no characters had been truncated. The evidence gate consequently prevented the model's Low result from becoming the final assessment. The model result itself was not the missing step.

There was also a presentation-policy issue: saved-response and report-list normalization conservatively treated every `completed_with_warnings` result as incomplete. A document needs a narrowly defined completed scope so that a disclosed capability boundary does not become a failed inspection, while unrelated warnings and actual omitted work continue to prevent Low clearance.

## Correction

OpenDocument extraction records text extraction, embedded-image OCR and configured inspection separately. Successfully inspected PNG/JPEG members, including successful OCR with no recognized text, count as completed OCR. `coverage_notes` disclose that non-text visual content and QR codes are outside the configured text/OCR scope. Those notes alone do not mark extraction partial. `inspection_scope`, `configured_inspection_complete`, `text_extraction_status`, `ocr_status` and the actual `character_truncated` flag describe the work performed.

Actual missing or skipped image inspection, OCR failure or timeout, unsupported images, unreferenced embedded images, embedded objects or scripts, encrypted members, unreadable text, XML extraction limits and real character truncation still produce an incomplete inspection. File handling reports the real limitation instead of inferring a character limit from an unrelated partial status. No classification is inferred from a filename or an `Expected classification: NORMAL` annotation.

For a fully analyzed document whose completed, verified model assessment is Low and whose inspected content supplies no configured threat indicators, the final assessment is `No Threat Detected / Low`, scoped to `inspected_document_content`. Its action is `Review Inspected Scope`, with `attachment_safety: not_assessed` and `compromise_confirmed: false`. Source-linked threat evidence still takes precedence over a clean model response or a normal annotation. An unavailable, malformed or incomplete model response cannot produce this completed result.

The shared backend predicate `is_completed_document_inspection` recognizes only the declared document scope with completed extraction and model verification, no actual truncation or inspection limitation, no processing error, and no consistency failure. Processing warnings must be declared coverage notes. Saved-response normalization and report-list projections use that predicate; `complete` and `partial` filters follow the same policy. Summary projections preserve the scope fields without copying the full evidence payload.

The frontend retains these fields through the production chat adapter. Chat cards, report presentation, document inspection details and HTML exports can display the scoped Low result while retaining the coverage disclosure. Numeric confidence remains `null`; zero findings is an observation, not a calibrated probability or proof of attachment safety.

## Saved result using the actual local model

Validation artifacts are retained in the ignored `.validation-normal-document/` directory. Before the refresh, the existing database was backed up to `before-normal-document-refresh.db`. Only the receiver analysis associated with the original meeting document was refreshed through the existing handler using actual local Ollama `qwen3:4b`.

| Field | Persisted result |
| --- | --- |
| Original file | `07_Student_Project_Meeting.odt` |
| Visible report number / internal report ID | 141 / 283 |
| Analysis ID / message ID | 283 / 274 |
| Actual refresh duration | 59.203 seconds |
| Assessment | No Threat Detected / Low |
| Action | Review Inspected Scope |
| Overall analysis status | `completed_with_warnings` |
| Deterministic analysis / model verification | `completed` / `verified` |
| Extraction / OCR | `extracted` / `completed` |
| Inspection scope | `document_text_and_embedded_image_ocr` |
| Retained extracted characters | 1,880 |
| Embedded images attempted / inspected | 1 / 1 |
| Recognized embedded-image characters | 72 |
| Actual character truncation | false |
| Configured inspection complete | true |
| Canonical unique findings | 0 |
| Receiver job | completed, 100% |
| Numeric confidence | null |

The refresh verified matching report and analysis snapshots and matching receiver refresh, chat, report-detail and report-summary responses. The complete filter includes the report; the partial filter excludes it. All checked evidence collections and saved/API unique-finding counts are zero. The original report number, internal IDs, associations, creation time and expiry were preserved, as were message, analysis and report counts. Every unrelated report and analysis row, and all message rows, matched the backup. These assertions and sanitized results are recorded in `report-refresh.log` and `persisted-result-summary.json`.

The completed warning is the visible coverage note that the configured text/OCR inspection does not interpret non-text visuals or decode QR codes. The refreshed result contains no actual extraction limitations or processing errors. This refresh did not rewrite the three historical phishing reports described in [document phishing verification](document-phishing-root-cause-and-verification.md).

## Verification

Backend regressions use temporary databases and uploads, controlled model responses and generated benign/threatening documents. Cases cover normal DOCX/ODT/legacy DOC content; successful embedded OCR; unavailable and timed-out OCR; real truncation; unavailable and malformed model results; normal annotations failing to override threat evidence; persistence and saved API views; and guard checks preventing coverage notes from hiding actual failures. The original meeting ODT is an optional local fixture selected through `SECURECHAT_NORMAL_DOCUMENT_FIXTURE_DIR`; its contents are not copied into the repository.

| Check | Result | Artifact |
| --- | --- | --- |
| Frontend tests | 138 passed; no failures or skips | `frontend-tests.log` |
| TypeScript | Passed | `frontend-typecheck.log` |
| ESLint | No errors; 2 existing Fast Refresh warnings | `frontend-lint.log` |
| Production build | Passed; outdated Browserslist data warning | `frontend-build.log` |
| Actual-model refresh, persistence and handler responses | Passed as described above | `report-refresh.log`, `persisted-result-summary.json` |
| Final backend suite, original normal and phishing document fixtures enabled | 391 tests in 190.173 seconds; 387 passed, 4 optional checks skipped; no failures or errors; exit code 0 | `resume-backend-final.log`, `resume-backend-exit-code.txt` |
| Saved production-adapter/components/export check | Passed: chat adapter, chat card, ReportDetails and HTML export | `continuation-saved-views.log`, `persisted-view-results.json` |
| Service restart and authenticated smoke check | Passed: healthy API, matching saved responses and four served frontend modules | `continuation-service-smoke-final.log`, `service-smoke-results.json` |
| Local service availability, 29 October | Frontend HTTP 200; API HTTP 200 and healthy | `resume-service-health.json` |
| Working-tree and staged whitespace checks | Passed; line-ending warnings only | `resume-diff-check.log`, `resume-staged-diff-check.log` |

The earlier `baseline-focused.log` records two OCR expectation failures from before the correction's test updates; it is baseline evidence, not a successful final check. The unfinished `backend-full.log` and `continuation-backend-full.log` have no terminal summary and do not establish a passing run. The completed `resume-backend-final.log` ends with `Ran 391 tests in 190.173s` and `OK (skipped=4)`. Its intentional synthetic exceptions exercise failure paths, and its scheduled 120-second traceback is a diagnostic snapshot during a progressing test, not a failed test. The four skips concern the optional original ZIP fixture, two optional original VPN-log cases and the explicitly enabled live-model log integration. The original meeting ODT and all three original phishing-document cases ran and passed. No implementation fixes were needed during this final verification.

The saved response passed the production chat adapter, chat card, ReportDetails component and HTML export. All retained No Threat Detected / Low, Review Inspected Scope, zero findings, null numeric confidence and the QR/visual coverage disclosure, without presenting partial analysis or an unrestricted opening recommendation. These component checks establish adapter and rendered-content behavior; they do not establish interactive browser layout.

Local development services were restarted from the current source. Vite's initial startup was blocked by the sandbox with `spawn EPERM`; an approved escalation retry succeeded using the same source and dependencies. The final smoke check confirmed a healthy API, authenticated chat/report-detail/report-list responses matching the saved assessment, and HTTP 200 responses for four frontend modules. IDs, retention values, row counts and unrelated saved rows remained unchanged after startup. The application is available at `http://127.0.0.1:5173`, with its API at `http://127.0.0.1:8000`.

## Files involved and limits

The correction spans `ai_engine/file_analyzer.py`, `llm_processor.py`, `ai_pipeline.py` and `assessment.py`; `backend/main.py` and `report_summary.py`; the frontend chat adapter and assessment types; `analysisResult.ts`, `reportPresentation.ts`, `reportExport.ts`; and document inspection details. Regression coverage includes `backend/tests/test_document_normal_pipeline.py`, `test_document_embedded_ocr.py`, `test_legacy_office_analysis.py`, `test_report_listing.py`, and document cases in the frontend analysis/progress tests. See [supported formats and resource limits](supported_file_formats.md) for the wider contract.

These checks establish behavior for the supplied case and regression scenarios. They do not measure detector accuracy or confidence calibration. Completed text/OCR inspection does not decode QR destinations, interpret every visual or embedded feature, establish sender identity, prove successful compromise, or guarantee that an attachment or external destination is safe. Actual failed or omitted inspection remains partial, and an unsupported threat hypothesis remains insufficient to establish a threat.
