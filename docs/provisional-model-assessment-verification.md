# Original model assessment retention

Verified 1 November 2026, Asia/Calcutta.

The [31 October E2E checkpoint](complete-e2e-verification.md) left one live-model
scenario unresolved: `safe.xls` had complete extraction and no canonical findings,
but the local model claimed `Phishing`. The evidence gate rejected that claim and
saved `Unable to Determine`. Its original explanation and risk were overwritten
before persistence, so the saved result could not explain the model's decision.

## Change

`ai_engine/llm_processor.py` now retains
`llm_analysis.provisional_model_assessment` immediately after successful model
field validation, before adapter and pipeline evidence mapping. It contains the
original category, risk, evidence strings, explanation and recommendation, with
`claims_status: unverified_model_interpretation` and
`source: local_model_before_evidence_mapping`.

The copy uses existing normalization bounds: five evidence strings of up to 300
characters each, 1,800 explanation characters and 800 recommendation characters.
It contains no model confidence score. Evidence strings have their own list, so
later field replacement or list mutation does not rewrite the retained claims.
Invalid responses receive no snapshot. Model-supplied diagnostic objects and
verdict aliases are ignored when constructing it.

This field is diagnostic data only. Existing evidence gates, outcome mapping,
confidence calculation, report projections and `model_*` fields retain their
existing behavior. In particular, persistence already uses the existing
`model_*` aliases as assessment inputs; putting a rejected original claim in
those aliases would risk changing the final verdict. The new object is kept
separate from those inputs.

The frontend retains the object through its existing message mapping and shows
it under the result card's Technical details as **Original model assessment
(unverified)**. The existing diagnostic redaction and escaped React rendering
apply. Report details also retain it in the existing raw saved technical data.
It does not become a headline, risk, recommendation or canonical evidence item.
Report summary payloads omit it; full report reads follow recipient ownership.

## Verification

| Check | Result |
| --- | --- |
| New normalization and genuine XLS upload/persistence regressions | Five passed |
| Existing assessment, false-positive, normal-document, threat-document and legacy Office suites | 60 run: 56 passed, four optional original-file cases skipped; no failures or errors |
| Frontend tests | 150 passed, including two new diagnostic isolation/mapping regressions |
| TypeScript | Passed |
| ESLint | Zero errors; two existing Fast Refresh warnings |
| Frontend production build | Passed; 1,658 modules transformed |
| Working and staged whitespace checks | Passed; existing LF/CRLF conversion advisories only |

The XLS regressions create genuine BIFF workbooks and use the real upload,
parser, adapter, pipeline, receiver worker and persistence paths in temporary
storage. Only local-model preflight and transport are controlled. They establish
both directions: an unsupported `Phishing` claim remains incomplete and
undetermined with zero canonical findings; a clean model claim cannot clear a
source-linked credential request. The original bounded claims survive chat,
report-detail, full-report-list and SQLite reads, while an unrelated recipient
cannot read the report. Additional checks cover bounds, independent copying,
invalid fields and injected diagnostic data.

Evidence logs are under the ignored `.validation-complete-e2e/` directory:
`provisional-focused.log` and `provisional-model-tests.log`. The focused suite
uses a temporary bootstrap database before importing application test modules.
Frontend checks used the existing `npm test`, `npm run typecheck`,
`npm run lint` and `npm run build` commands.

## Remaining observed limitation

The historical live-model matrix remains **31 of 32 passed**. This change does
not recover the already discarded original XLS response, rewrite the historical
ledger or establish that the model now classifies that file correctly. No new
live inference or interactive browser run was performed for this change.

The saved XLS text includes raw OLE formatting strings and duplicated worksheet
text. That input noise is confirmed in the earlier snapshot, but its role in
the unsupported classification remains unproven. OLE extraction and model
prompts were left unchanged. New valid model responses will retain enough
bounded original output to investigate subsequent disagreements.

The application database SHA-256 remained
`BD5AC051AD1CCAA938C27F382948E84CC2CB41FA5E06EB1BC942679C9AC81871`.
Original checkpoint artifacts and the failed live XLS result were preserved.
