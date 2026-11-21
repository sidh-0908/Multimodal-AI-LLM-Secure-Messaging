# RTF Classification Fix Report

Date: 2026-10-21

## Summary

Fixed the document evidence path so RTF documents with defensible, source-linked suspicious indicators can produce the application's existing `Suspicious File` classification. The account restriction document continues to classify as `Phishing`. Inspection completeness, model completion, verdict, risk, and confidence remain separate fields. Both documents still report partial inspection because their RTF files contain embedded picture data that this pipeline does not inspect.

The requested files ending in `(2).rtf` were not present in the supplied `document` directory. I tested the available originals, `06_Static_Analysis_Security_Alert.rtf` and `02_Account_Restriction_Verification.rtf`, at their actual paths. No filename, manifest label, or expected classification is used as classifier input.

## Root causes

1. **Extracted document security evidence was not a first-class classification input.** The extractor recognized supported document indicators, but the cross-evidence and post-model safety path did not consistently carry static-analysis activity evidence to the classification decision. The model's `Suspicious File` output for the alert was therefore rejected as unsupported and rewritten as `No Threat Detected`; because the attachment was partially inspected, the final result became `Unable to Determine`.
2. **The supported category already existed, but its support check was too narrow.** `Suspicious File` is in the existing schema. The problem was evidence propagation/validation, not a missing UI category. The classifier now maps multiple independently observed suspicious-activity signals to that supported category while describing the reported behavior without asserting that malware execution was confirmed.
3. **RTF file identification lacked a signature mapping.** RTF files were not consistently recognized by their `\\rtf` header as `Rich Text Format document` / `application/rtf`. Signature and MIME detection now agree with the `.rtf` extension.
4. **A partial attachment was incorrectly conflated with model failure.** Skipped embedded RTF picture content made overall inspection partial, but did not mean that Ollama had failed. Status handling now preserves a completed/verified model result alongside the separate overall `partial` result. The persisted analysis job remains non-successful for partial file coverage.
5. **The confidence evidence count included a status/risk note.** That inflated the apparent number of direct findings. Confidence now counts structured, source-linked findings and excludes risk caps and pipeline notes.

RTF text extraction was checked against the actual files. The parser decodes RTF Unicode escapes and control sequences; the readable text was passed to evidence extraction and contains no Unicode replacement characters. These samples do not expose an RTF text-decoding corruption defect. Embedded picture groups are skipped and are the reason coverage remains partial.

## Changes

- `ai_engine/document_evidence.py`: strips classification/training annotations from document text before security analysis; detects suspicious script-activity reports only when multiple behavior, interpreter/encoding, writable-path, and persistence/child-process signals are present.
- `ai_engine/evidence_extractor.py`: applies that sanitization to supported extracted document text before generating security evidence and URLs.
- `ai_engine/cross_verifier.py`: carries document security evidence separately from phishing indicators and provides a structured list of direct, source-linked findings.
- `ai_engine/ai_pipeline.py`: maps supported evidence to the existing `Suspicious File` category, retains it through model normalization, and keeps overall partial inspection distinct from model status.
- `ai_engine/llm_processor.py`: gives the model concise guidance to distinguish reported suspicious activity from confirmed malware and includes the bounded document evidence without expanding the prompt beyond its limit. Unsupported categories remain validation errors.
- `ai_engine/confidence.py` and the frontend confidence normalizer: retain evidence sufficiency details but do not turn uncalibrated checklist points into a percentage.
- `ai_engine/evidence_schema.py`: assigns stable finding IDs and preserves source, extraction method, uploaded filename, and content hash provenance without exposing local paths.
- `backend/database.py`: migrates legacy 50/100 checklist scores to `null` while preserving saved outcomes, risks, completeness, and findings.
- `ai_engine/file_analyzer.py`: recognizes the RTF signature and maps it to `application/rtf`.
- `backend/main.py`: preserves successful model status while retaining partial/failed overall job state.
- Regression tests in `backend/tests/test_document_analysis_end_to_end.py`, `test_confidence_assessment.py`, `test_ai_pipeline_progress.py`, and `test_chat_sections_unread.py` cover extraction, evidence propagation, confidence, partial status, failure handling, persistence, and report consistency.
- `docs/supported_file_formats.md`: documents the RTF detection behavior.

No threat-category schema change was needed. An additive migration corrects saved uncalibrated checklist values, and the existing chat/report UI now displays the same uncalibrated confidence state. The saved-report HTML export includes source-linked evidence provenance. Browser rendering and an actual downloaded export were not exercised; see the current full-project report for the latest verification results.

## Before and after

| Document | Before | After using real local `qwen3:4b` through authenticated upload/API and persisted job |
|---|---|---|
| Static analysis security alert | `Unable to Determine`; model's supported `Suspicious File` category was replaced with `No Threat Detected` because evidence was not accepted by the deterministic support check. | `Suspicious File` / Threat Detected / Medium / Confidence: Insufficient evidence. Overall `partial`; LLM `complete`; model verification `verified`. Saved chat result equals the saved report. |
| Account restriction verification | `Phishing` / Threat Detected / Medium / 50%, overall partial. | Remains `Phishing` / Threat Detected / Medium / Confidence: Insufficient evidence. Overall `partial`; LLM `complete`; model verification `verified`. Saved chat result equals the saved report. |

Both real API runs used the actual source files, the `qwen3:4b` local model, authenticated unknown-sender receiver analysis, temporary SQLite storage, and the persisted analysis/report endpoints. The static alert's saved attachment metadata after the signature change reported `Rich Text Format document` and `application/rtf`. The persisted output retained the source-linked evidence and partial-coverage limitation.

The previous 50% value came from a two-check checklist, not a calibrated probability or the model's self-reported confidence. That checklist did not justify a numeric confidence value, so current and migrated saved reports now show “Insufficient evidence” while retaining direct-finding and corroboration criteria. Risk remains Medium because the observed report supports suspicious activity but does not confirm an executed payload.

## Regression coverage and results

The regression manifest keeps expected labels separate from the classifier input and includes benign RTF, urgent credential-request RTF, the account-restriction document, and a multi-signal suspicious-activity report. Tests also cover Unicode/control-sequence extraction, malformed RTF with readable partial text, embedded content coverage, unsupported categories, invalid model output/timeouts, deterministic evidence surviving a failed stage, confidence finding counts, and saved chat/report equality. Classification annotations are removed before model evidence preparation.

Executed results:

- Backend: `python -m unittest discover -s backend/tests` — historical run: **161 tests passed**. The latest full-project run is recorded in `SECURECHAT_AI_FULL_PROJECT_AUDIT_REPORT.md`.
- Focused RTF and lifecycle regression run — **14 tests passed**.
- Frontend: `npm test -- --run` — **22 tests passed**.
- Frontend: `npm run typecheck` — passed.
- Frontend: `npm run lint` — passed with **0 errors and 3 existing Fast Refresh warnings** in the Auth, Settings, and Toast contexts.
- Frontend: `npm run build` — passed.
- `git diff --check` and `git diff --cached --check` — no whitespace errors; Git emitted only existing LF-to-CRLF working-copy notices.

## Remaining limitation

The supplied RTFs contain embedded picture data that the current RTF analyzer skips; no OCR or image inspection was performed. Therefore both results correctly remain `analysis_status: partial` and must not be presented as fully cleared/safe. The available files had the unsuffixed names; exact `(2)` variants were absent, so those copies could not be independently tested. Browser display and an actual exported-file open were not verified, although backend chat/report persistence equality and the frontend's shared saved-result mapping were checked.
