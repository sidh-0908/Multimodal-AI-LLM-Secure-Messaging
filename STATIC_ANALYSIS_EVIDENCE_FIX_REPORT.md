# Static Analysis Evidence Fix Report

Date: 2026-10-21

## Root cause

The RTF path in `ai_engine/file_analyzer.py` extracted text and passed it to `analyze_text_content()`. That function called `analyze_script_text()`, whose patterns are aimed at executable source syntax. The alert is a prose report: it describes an encoded command/interpreter, a script in a writable location, a temporary-path child process, and a persistence-related registry reference, but intentionally contains no runnable command. The source-code patterns therefore returned `suspicious_indicators: []` and `suspicious: false`.

Classification had a separate path: `cross_verifier.py` re-ran document evidence rules on extracted prose. That allowed the final result to be suspicious while the attached file analyzer still said it had no suspicious indicators. The disagreement was an evidence-propagation defect, not a result that could be validated from the card alone.

RTF extraction had inspected all 2,163,033 source bytes and produced the 1,758 readable characters containing these indicators. It marked coverage partial only because the RTF's embedded picture group (`pict`) was skipped. That skipped picture is not the cause of the missing text findings.

## Changes

- `ai_engine/document_evidence.py`: correlates observed encoded-command/interpreter, writable-script, temporary-path/process, and persistence-reference evidence in local sentence windows. It emits deduplicated structured findings with `indicator_type`, matched source excerpt, source, and a bounded explanation. Registry mentions alone do not satisfy the composite rule; the explanation does not claim persistence execution or compromise.
- `ai_engine/file_analyzer.py`: `analyze_text_content()` now uses the same document evidence result as the classification pipeline. It exposes structured findings and a consistent non-empty `suspicious_indicators` list, with `suspicious` derived from that list. For prose documents, a registry Run-path mention is not treated as a modification unless an explicit registry write command is present.
- `ai_engine/cross_verifier.py`: reuses the analyzer's source-linked findings rather than independently creating a duplicate. Correlated indicator labels do not add extra direct-confidence findings.
- `ai_engine/llm_processor.py`: passes the bounded structured findings into local model evidence.
- `frontend/src/utils/analysisDisplay.ts`, `frontend/src/services/chatService.ts`, `frontend/src/components/chat/AnalysisDetailsModal.tsx`, and `frontend/src/pages/Reports.tsx`: preserve and format structured fields in chat evidence, analysis details, report findings, and the recursive file tree while continuing to accept older string findings.
- `backend/tests/test_document_analysis_end_to_end.py`: adds direct analyzer tests for the static alert, a benign RTF mentioning an HKCU Run path and `.ps1` filename, label removal, partial extraction, saved report consistency, and one-finding confidence accounting.
- `frontend/tests/analysis-progress.test.mjs`: verifies that indicator type, source, matched evidence, and explanation survive formatting for display.

The existing supported classification remains `Suspicious File`. No filename or expected label is used to detect or classify the document. The model input strips the expected classification, training severity, rationale, and corpus-note lines.

## Before and after

| Field | Before | After, using the available `06_Static_Analysis_Security_Alert.rtf` |
|---|---|---|
| Static analyzer | `static_source_and_script_analysis`; `suspicious_indicators: []`; `suspicious: false` | `static_source_and_script_analysis`; four source-linked structured indicators; `suspicious: true` |
| Classification | UI result alone was not enough to confirm file-analyzer evidence | `Suspicious File` / `Threat Detected` |
| Risk | Medium | Medium |
| Confidence | 50% | Insufficient evidence; one composite deterministic source finding, with the evidence criterion retained and no uncalibrated percentage |
| Inspection | Partial | Partial; RTF picture content remains uninspected |
| Model | Not established by the analyzer output | Real local `qwen3:4b` completed and was verified |

The four structured indicator types are `encoded_command_with_interpreter`, `script_in_user_writable_location`, `temporary_path_child_process_relationship`, and `persistence_related_registry_reference`. The source describes simulated activity and explicitly says no executable payload is included. This supports a Medium-risk suspicious classification, not a claim of executed malware or confirmed compromise.

The account-restriction document remains independently classified as `Phishing`. No risk or confidence value was increased to satisfy a label.

## Verification

**Real model and API (current follow-up):** Uploaded the three available source originals through the authenticated unknown-sender flow using temporary SQLite storage, ran their persisted jobs with local `qwen3:4b`, then read chat and saved report endpoints. `02_Account_Restriction_Verification.rtf` remained Phishing / Threat Detected / Medium, partial overall, one normalized evidence record. `06_Static_Analysis_Security_Alert.rtf` remained Suspicious File / Threat Detected / Medium, partial overall, four static findings and four normalized evidence records. `08_Fake_Document_Share_Update.doc` returned Phishing / Threat Detected / Medium, completed with warnings, and one normalized evidence record. Each model result completed and verified, all confidence displays were “Insufficient evidence,” IDs were unique, and chat/API/SQLite/report assessment and evidence values matched.

**Automated tests:**

- Focused RTF analyzer and saved chat/report checks: **3 tests passed**.
- Full backend suite: `python -m unittest discover -s backend/tests` — **167 tests passed** (`Ran 167 tests ... OK`). This suite includes mocked model responses and timeout/invalid-output regressions; it is not a 167-case real-Ollama evaluation.
- Frontend `npm test -- --run`: **24 tests passed**.
- Frontend `npm run typecheck`: passed.
- Frontend `npm run lint`: passed with 0 errors and 3 existing Fast Refresh warnings.
- Frontend `npm run build`: passed.
- `git diff --check` and `git diff --cached --check`: passed; Git printed only LF-to-CRLF working-copy notices.

## Remaining limitations

The RTF's embedded picture/object content remains uninspected, so the final result correctly remains partial and must not be presented as fully cleared or safe. No OCR was run on that embedded content. The descriptive report is not a real executable sample, and static indicators cannot establish whether a real endpoint experienced the reported activity. Browser rendering was not exercised; API chat/report persistence equality and frontend structured-evidence formatting, typecheck, and build were verified.
