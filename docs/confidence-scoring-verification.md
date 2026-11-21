# Mandatory numerical confidence: implementation and verification

Date: 5 November 2026. This completes the confidence feature started on 4 November. The method is `evidence_weighted_classification_v3`, labeled `provisional_methodology_based`. See the [scoring methodology](confidence-scoring-methodology.md) for weights, coverage calculations, ceilings, and calibration limits.

## Result and implementation

Final pipeline results, persisted analyses, and saved reports carry a numerical classification-confidence score from 0 through 100, together with the method, explanation, calibration status, scoring components, evidence count, evidence quality, and completion status. An unresolved or failed inspection still receives a numerical score and a caution explanation. Threat classification and recommended action remain evidence gated; the scorer does not change them to obtain a higher score.

The circular indicators in message analysis, report cards, report details, and technical details use the saved assessment. The chat card's keyboard-accessible “Why this score?” panel opens a scoring-details dialog with the full explanation, evidence count and quality, and completion status. It preserves the shared card dimensions and keeps variable-length explanation text out of the card's fixed grid. Printable HTML retains the same percentage and explanation. Missing or invalid frontend data receives an explicit zero-support fallback, rather than an empty field or an invented positive estimate.

The implementation is concentrated in:

- `ai_engine/confidence.py`: deterministic scoring, evidence deduplication, underlying source identities, inspection coverage, model agreement, conservative ceilings, and validation.
- `ai_engine/ai_pipeline.py`: scoring after extraction, consistency checks, and the final classification are available, including early terminal returns.
- `backend/database.py`: required confidence columns, historical snapshots, idempotent migration, and SQLite validation triggers.
- `backend/main.py` and `backend/report_summary.py`: scoring and validation at persistence, matching analysis/report columns and snapshots, and consistent message, summary, detail, and refresh responses.
- `frontend/src/utils/confidence.ts`, `frontend/src/components/analysis/ConfidenceAssessmentSummary.tsx`, and the existing chat/report/detail/export adapters: shared numerical presentation, accessible circles, and uncertainty explanations.
- `backend/tests/test_confidence_assessment.py`, `test_confidence_required_scenarios.py`, `test_confidence_persistence.py`, and related report/migration/frontend tests: policy, API, persistence, history, and display regression coverage.

## Scoring safeguards

Repeated observations merge by normalized evidence identity before counting. OCR, static checks, and a URL derived from one attachment share that submitted attachment's identity. Different analyzers of one input do not earn independent corroboration points. Model interpretations and pipeline correction notes do not become deterministic evidence.

Recorded character/byte limits and archive member counts bound inspection coverage. Unsupported, encrypted, unavailable, partially inspected, or failed content receives conservative ceilings. A clean classification cannot exceed 70 with this uncalibrated method. An unavailable or encrypted attachment cannot exceed 15. Empty findings alone do not establish safety.

Model agreement requires verified completed interpretation, a recorded successful consistency check, and agreement with the final classification. A raw prediction from a different threat category receives no category-agreement credit, even if both predictions describe threats. The model's own confidence value is never a scoring input.

## Required scenario coverage

`test_confidence_required_scenarios.py` exercises 17 scenarios: phishing message, suspicious URL, harmless message, clean PDF, suspicious PDF, DOC, DOCX, ODT, TXT, image OCR, ZIP, RAR, encrypted content, unsupported format, partial inspection, insufficient evidence, and unavailable model.

These tests use real parsers and authenticated message/upload routes, persisted receiver jobs, SQLite analyses and reports, message snapshots, report summaries, and report details. Model inference and the OCR recognition boundary are controlled to reproduce specific outcomes and failures. Each scenario checks numerical range, required metadata, matching saved columns and JSON, and matching API values. This is integration coverage, not a labeled accuracy or calibration dataset.

## Migration and historical preservation

The migration was rerun on a SQLite backup on 5 November using `tools/confidence/verify_migration.py`:

- 160 analysis rows and 157 report rows retained, with all 317 original historical snapshots preserved.
- Account/message counts, identifiers, verdicts, evidence, ownership, creation times, numbering, and expiry fields preserved.
- Current policy changed eight analysis estimates and eight report estimates on the copy. Historical estimates retain their retrospective origin and explicit explanation; they are not presented as original historical numerical scores.
- Repeated initialization produced identical saved rows; SQLite integrity check returned `ok`.
- The application database was unchanged by verification.

Original serialized results and original row data are retained in `confidence_history` before migration rewrites confidence fields. Backend validation and SQL triggers reject omitted, out-of-range, malformed, or inconsistent confidence metadata for both inserts and updates. Refresh preserves the existing report identity and retention dates.

Private migration artifacts are in the ignored `.validation-confidence/` directory. The current verification checks database bytes before and after, while all test mutations use copies or disposable databases.

## Actual local-model and browser checks

Fresh 5 November checks used actual local Ollama `qwen3:4b`, authenticated HTTP message/upload APIs, persistent receiver jobs, and a new isolated database. Model calls and API responses were not mocked for these three cases:

| Input | Final outcome | Saved confidence | Evidence |
| --- | --- | ---: | --- |
| Harmless meeting message | No Threat Detected | 70% | No deterministic threat findings; full measured message coverage |
| Explicit password and one-time-code request | Threat Detected | 75% | Two normalized findings from one underlying input |
| DOCX containing the credential request | Threat Detected | 75% | Two normalized findings from one attachment; no independent corroboration credit |

All three completed with verified model interpretation and matching message, report-summary, and report-detail assessments. Their send-to-completion times were approximately 41, 30, and 39 seconds. These are observed examples, not fixed scores or detection-rate estimates. The threat cases retain a raw `Phishing` model prediction and a final `Credential Theft` category. They receive zero category-agreement points under the corrected exact-category comparison, while their threat outcome remains unchanged.

All **31 Chrome checks passed**. They cover login; all three chat and report-list circles matching saved percentages; measured circle offsets; chat/list/detail layout at 1360px and 390px; persistence through reload; report explanations; downloaded HTML matching the saved percentage, evidence, and provisional method; and no captured runtime exceptions.

Visual inspection identified an overflowing confidence-explanation row in the chat card. The final layout uses the existing confidence panel and a dedicated dialog instead of adding a grid row. All three cards measured 624×526px on desktop and 326×756px on mobile, with 10px and 8px gaps respectively between the confidence and metric panels. Geometry checks found no section overlap or confidence text outside its panel. Enter opens the complete scoring explanation; Escape closes the dialog and restores focus at both widths. Current evidence is retained in `.validation-confidence/live-final/results.json`, `browser-layout.log`, geometry JSON, screenshots, and the downloaded report.

## Final project checks

Frontend checks rerun on 5 November:

- `npm test`: 180 passed, no failures or skipped tests.
- `npm run typecheck`: passed.
- `npm run lint`: no errors; two existing Fast Refresh warnings in Auth and Toast contexts.
- `npm run build`: passed; 1,665 modules transformed. The sandboxed attempt returned esbuild `spawn EPERM`; the authorized retry succeeded. Existing Browserslist-data warning remains.

Backend checks on the final scorer:

- Isolated full suite: **528 tests run, 516 passed, 12 skipped, no failures or errors** (`Ran 528 tests in 292.168s`). Optional original-file fixtures and an explicitly enabled original-log/live-model case account for the skips; the three fresh live cases above run separately.
- Focused scoring regressions: **32 passed**, including raw-versus-final threat category mismatch, deterministic rewrites of the model category, missing original categories, matching clean/threat/log predictions, and successful observed consistency checks.
- Application database hash was identical before and after both runs.
- `git diff --check`: passed; Git printed only existing LF-to-CRLF conversion notices.

The full suite used `.\backend\venv\Scripts\python.exe .validation-confidence/run_backend.py 'test*.py' current-verified`, which points application initialization at a disposable database and disables live model access for offline regressions. Final summaries and logs are retained in the ignored `.validation-confidence/` directory alongside the migration-copy and live-browser artifacts.

## Remaining limits

No representative labeled calibration dataset is available. Brier score, expected calibration error, reliability curves, and per-format/category detection performance have not been measured. These percentages remain provisional estimates of support for the displayed classification, not calibrated probabilities, proof of safety, or proof of maliciousness. Synthetic regression cases and three live examples cannot establish those metrics.

Parser, OCR, encrypted-content, and archive inspection limits remain visible in the result. Static inspection does not execute submitted files or establish that all possible malicious behavior has been excluded. The migration runs through normal database initialization; verification here used an application-database copy and disposable test databases.
