# Reports implementation and verification

The later menu, numbering, API and loading-performance request is completed in [Reports performance and consistency continuation](reports-performance-and-consistency.md), including its additive schema/API changes and new measurements. The results below describe the earlier implementation stage.

Completed 24 October 2026 (Asia/Calcutta) in the existing React/FastAPI application. This continuation recovered the interrupted Reports work: `Reports.tsx` imported a missing `reports.css`, and the isolated API checks found a legacy saved confidence percentage still exposed by report reads.

## Result

- The Reports screen has responsive cards, search, persisted-assessment and processing-status filters, refresh, exact report routes, and confirmed single/all report deletion. Existing reports remain visible after a refresh failure; an unavailable first load does not claim a zero report count.
- Cards, details and printable HTML share the report presentation helpers. Partial inspection cannot establish clearance; confirmed threats retain their saved outcome and risk. Missing metadata and extracted content fall back to saved snapshot fields. Warning text is trimmed and deduplicated without discarding distinct limitations.
- Report details expose canonical evidence findings, provenance, extracted content, copy, file/sender metadata, inspection coverage, timestamps, recursive file relationships and saved technical data. Repeated canonical evidence IDs count once. Both historical text matches and structured cross-source matches remain readable.
- Printable HTML preserves the stable report ID and the available saved content, escapes untrusted values, displays IST timestamps and uses the same outcome, confidence and recommendations as the screen. Export does not rerun analysis.
- The shared backend response normalizer applies the existing confidence policy to historic root and metadata-only scores. Numeric confidence remains unavailable without calibration; stored snapshots, report identity and timestamps remain unchanged.
- Report reads are aborted before deletion, refreshes are suppressed during deletion, and a successful mutation reloads authoritative numbering and concurrent arrivals. Superseded reads cannot restore deleted cards.
- The shared dialog focus trap includes native disclosure summaries and excludes content inside closed disclosures. Keyboard focus stays within the dialog and returns to the opening card. Dark/light themes and reduced motion are supported.

## Files

| Area | Files |
| --- | --- |
| Reports screen and styling | `frontend/src/pages/Reports.tsx`, `frontend/src/reports.css` |
| Details | `frontend/src/components/reports/ReportDetails.tsx`, `report-details.css` |
| Shared presentation, search/filter and export | `frontend/src/utils/reportPresentation.ts`, `reportFilters.ts`, `reportExport.ts` |
| Dialog accessibility | `frontend/src/components/ui/Modal.tsx` |
| Legacy response normalization | `backend/main.py`, `backend/tests/test_analysis_refresh.py` |
| Frontend regressions | `frontend/tests/reports.test.mjs`, `analysis-progress.test.mjs`, `security-services.test.mjs`, `frontend/package.json` |

## Validation

The browser harness uses synthetic accounts and `.validation-reports/validation.db`. Fixtures cover complete safe, high threat, partial medium threat, undetermined, failed, unsupported and legacy confidence states. Deletion checks affect only this isolated fixture database. They do not use the normal application database or invoke Ollama.

| Check | Result |
| --- | --- |
| `npm test` | 98 passed, zero failures |
| `npm run typecheck` | Passed |
| `npm run lint` | Zero errors; existing Fast Refresh warnings in AuthContext and ToastContext |
| `npm run build` | Passed; existing Browserslist data-age advisory |
| `backend/venv/Scripts/python.exe -m unittest discover -s backend/tests -q` | 231 run, 230 passed, one skipped optional original ZIP fixture |
| Isolated Reports API | 25/25 passed: saved outcomes/status, suppressed legacy scores, 30-day expiry and account authorization |
| Chrome report interactions and layout | 41/41 passed: search/filter, exact routes, state rendering, canonical evidence expansion, untrusted text, copy, export, refresh/retry, deletion, reduced motion, list reflow at 1587/1280/768/390/320px and details at 1587/768/390/320px |
| Chrome continuation regressions | 8/8 passed: new persisted arrivals, light-theme contrast, real reverse/forward Tab wrapping, stale-read deletion protection, first-load unavailable/retry and 200% equivalent reflow |
| Whitespace | Tracked diffs and explicit checks of new report source/test files passed |

Machine-readable evidence is in `.validation-reports/api-results.json`, `browser-results.json` and `regression-results.json`. Screenshots include `reports-desktop-final.png`, `report-details-desktop-final.png`, `report-details-390.png`, `reports-mobile-320.png`, `report-details-light.png`, `reports-light-final.png`, `reports-first-load-unavailable.png` and `reports-zoom-200-reflow.png`. These artifacts are locally ignored by Git.

All 49 Chrome checks passed. The extra regression run uses newly persisted synthetic reports after the original deletion checks. Light-theme body text measured a contrast ratio of 8.37:1 against the dialog surface. The production build required permission for Vite to launch the local esbuild executable in this sandbox; it completed successfully. Temporary validation backend, Vite and headless Chrome process trees were stopped after verification, with ports 8001, 5174 and 9222 confirmed closed.

The checks establish report rendering, saved-data consistency and existing API behavior. They do not measure classification accuracy or claim that partial/unsupported files were fully inspected. No dependency installation, database schema change or new backend endpoint is required. Restart the normal backend to apply the response normalization change, using the existing [setup instructions](setup.md).
