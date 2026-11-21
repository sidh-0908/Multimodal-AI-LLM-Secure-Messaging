# Reports performance and consistency continuation

The later [report-numbering continuation](report-numbering-implementation-and-verification.md) supersedes this document's description of card labels. Cards now show collection display numbers; permanent IDs still identify routes and saved records.

24 October 2026, Asia/Calcutta. This completes the later Reports debugging request and supersedes the earlier report's statements that no new API or schema change was needed.

## Root causes and resulting behavior

The count and card numbers represented different things: the count is the authenticated recipient's retained reports; each card shows a permanent database `report_id`. Deleted/expired records and other accounts naturally leave gaps in these IDs. IDs remain unchanged. The header now explains this distinction. Lists order by immutable `reports.created_at` descending, then `report_id` descending. The previous query sorted by the separate display number; analysis timestamps can also change on an analysis refresh, so neither is a reliable creation-order key. Cards display creation time in IST, correctly interpreting SQLite's creation timestamps as UTC; full details preserve the saved analysis timestamps.

The inline actions menu lacked its own reliably reserved layout area. The completed menu participates in the header grid, aligns with its trigger and reserves a row above the search/filter controls. It has bounded height, internal scrolling, outside-pointer/Escape dismissal, keyboard navigation, focus restoration, open/close animation, and reduced-motion support.

The list endpoint loaded and normalized every complete saved analysis, including evidence and extracted content, even though only 40 cards were initially rendered. Filtering searched this entire dataset in the browser. The global notification subscription separately fetched the same full reports. Additionally, report retrieval called global expiry cleanup, acquiring a write transaction even for reads.

The page now requests 40 small summaries. Search and outcome/status filters run in SQLite, with independent authoritative filtered and total counts. A keyset cursor follows immutable creation time and ID, preserving pagination across newer arrivals and deletions. Full saved evidence is requested only when opening the exact report route, including reports outside the loaded page or current filter. Notification polling fetches retained IDs only. Matching concurrent reads share one request; cancellation remains scoped to each consumer. Query/account changes, reads superseded by deletion, failed mutations, and retries retain explicit loading/error behavior. Expanded lists pause background replacement until explicit refresh so pagination does not collapse while reading.

## API and database changes

- Existing `GET /reports` remains compatible and returns complete reports, now in creation order.
- `GET /reports?view=summary&limit=40&offset=0&filter=all&search=...` returns `{ reports, count, total_count, next_offset, next_cursor }`. Subsequent pages pass `cursor` and `offset`. Search covers full saved content and metadata, including content omitted from cards. Parameters are validated; SQL uses bound values.
- `GET /reports/{report_id}` returns the retained recipient-owned full snapshot, or 404.
- `GET /reports/ids` returns retained recipient-owned IDs without loading analysis JSON.
- Existing authenticated single/bulk deletion endpoints remain in use. Successful mutations reload authoritative data; failures remain visible. Page reads do not create reports or start AI analysis.
- An additive, versioned `report_list_index` stores a small derived presentation and searchable text. Historical summaries are backfilled; saved reports, IDs and evidence remain intact. Saving analysis updates its projection in the same transaction. Source updates invalidate only derived rows, and report deletion cascades to the derived row.
- Recipient/creation-time ordering and expiry indexes support the queries. Reads exclude expired reports without running global cleanup. Existing startup/periodic expiry cleanup and the 30-day retention policy remain active.

Restart the normal backend to load the new routes and apply the idempotent additive migration. No dependency installation or database reset is required. Verification uses isolated synthetic databases, never the normal account's report deletion endpoints.

## Files changed in this continuation

| File | Reason |
| --- | --- |
| `backend/main.py` | Reuse full snapshot normalization for exact detail reads; add summary and ID-feed reads; sort compatibility reads by creation; maintain summary projections when saving. |
| `backend/database.py` | Initialize derived summary storage and justified query indexes without replacing report history. |
| `backend/report_summary.py` | Build/version/invalidate derived summaries; perform SQL search, filters, totals and keyset pagination. |
| `backend/tests/test_report_listing.py` | Exercise real isolated API/database behavior, ownership, retention, ordering, projections, pagination, reads and validation. |
| `frontend/src/pages/Reports.tsx` | Use server pages, debounced queries, authoritative counts, lazy exact details, menu component and protected mutation/request state. |
| `frontend/src/components/reports/ReportsActionsMenu.tsx` | Integrate and finish accessible, dismissible actions with animation and focus behavior. |
| `frontend/src/reports.css` | Reserve menu space, prevent search/filter collision and support short/narrow viewports. |
| `frontend/src/services/reportService.ts` | Add validated page/detail/ID APIs, share concurrent reads by account/query and invalidate pending-read reuse after mutations. |
| `frontend/src/components/SecurityReportNotifications.tsx` | Fetch IDs instead of complete evidence while preserving all retained-ID cursor semantics. |
| `frontend/src/types/index.ts` | Type server page totals and pagination. |
| `frontend/src/utils/reportPresentation.ts` | Correct UTC creation-time conversion to IST. |
| `frontend/tests/security-services.test.mjs` | Test page/detail/ID validation, query encoding, shared reads, cancellation, retries, account isolation and mutation invalidation. |
| `frontend/tests/security-notifications.test.mjs` | Preserve notification subscription regressions with the smaller ID feed. |
| `frontend/tests/analysis-progress.test.mjs` | Remove the obsolete assertion requiring details to be found only in the already loaded report array. Exact IDs have behavioral service/browser coverage. |
| `frontend/tests/reports.test.mjs` | Verify UTC creation timestamps and explicit offsets display consistently in IST. |
| `docs/reports-performance-and-consistency.md` | Record causes, implementation, measurements and verification for this request. |
| `docs/reports-implementation-and-verification.md` | Point earlier verification claims to this continuation. |

## Measured performance

These are actual local HTTP measurements against the same isolated 160-report fixture, five requests per list endpoint. They measure the intentionally smaller initial page, with full details still available on demand.

| Metric | Before: full list | After: first 40 summaries |
| --- | ---: | ---: |
| Response bytes | 7,733,430 | 90,836 |
| Median HTTP duration | 533.81 ms | 19.34 ms |

The initial list body is about 98.8% smaller; the measured median request duration is about 27.6 times lower on this fixture. The separate ID-only feed measured 569 bytes and 8.87 ms. Three Chrome reloads each made one summary GET, one ID-feed GET and zero full-list/detail GETs before opening a report.

Development-browser rendering was also observed, but initial Vite compilation and cache state differed, so those observations are not presented as a controlled browser speedup. This fixture does not establish production latency or classification accuracy. Machine-readable measurements are locally ignored under `.validation-reports/performance-before-http160.json` and `performance-after-http160.json`.

## Final verification

The interrupted verification was completed on 24 October 2026. The final browser run used a separate SQLite copy, `.validation-reports/resume-validation.db`, containing only the earlier synthetic fixtures. It began with 167 reader-owned reports and an independently owned outsider report. No normal application database was reset, and no normal account's reports were deleted.

| Check | Final result |
| --- | --- |
| `backend/venv/Scripts/python.exe -m unittest discover -s backend/tests -q` | 245 run in 160.666 seconds: 244 passed, one optional exact-original ZIP fixture skipped because `SECURECHAT_EXACT_ZIP_FIXTURE` was not supplied. No failures. |
| `backend/venv/Scripts/python.exe -m unittest backend.tests.test_report_listing -q` | 14 passed. Covers ordering, ties, stable IDs/counts, cursor pagination with arrivals/deletion, search/filter completeness, ownership, retention, projection invalidation/versioning, malformed historical snapshots and parameter validation. |
| Frontend `npm test` | 110 passed across eight suites; zero failures. |
| Frontend `npm run typecheck` | Passed. |
| Frontend `npm run lint` | Zero errors; two existing Fast Refresh warnings in AuthContext and ToastContext. |
| Frontend `npm run build` | Passed; Vite processed 1,645 modules. The sandbox's esbuild process restriction required an approved execution outside the sandbox. The existing Browserslist data-age advisory remains. |
| `node .validation-reports/menu_verify.mjs` | 18/18 real Chrome checks passed. The menu remains visible, clickable and separate from search/filter at 1587×1000, 1280×720, 768×500, 390×844, 320×568, 640×400 and 320×250. Arrow/Home/End navigation, focus restoration, Escape, outside pointer, Tab and open/close animations passed. |
| `node .validation-reports/final_flow_verify.mjs` | 40/40 real Chrome/API checks passed. Includes authoritative totals, 40-row pages, duplicate-free incremental loading, stable expanded lists, SQL search/filters, lazy exact links, saved evidence, safe copy/export, detail reflow, ownership, 30-day expiry, refresh/deletion failures, shared reads, stale-read suppression, initial/detail retry, unavailable links and actual confirmed bulk deletion. |
| Whitespace checks | `git diff --check`, `git diff --cached --check` and explicit checks of the new backend summary/test, menu and continuation-document files passed. Git emitted only existing LF-to-CRLF conversion notices. |
| Validation cleanup | Stopped the verified temporary backend, Vite and headless Chrome process trees; ports 8001, 5174 and 9222 were confirmed closed. |

All 58 final browser checks passed with no uncaught browser runtime errors. The bulk-delete check confirmed the reader's backend total became zero while the outsider's report remained available to its owner. The normal application database and original synthetic validation database were left intact.

The two failures saved by the interrupted browser harness were corrected in that harness: the printable report heading is `Security analysis report #<id>`, and the assertion now parses the exported HTML to verify its exact identity and escaped source text. Confirmation clicks are scoped to the dialog and enabled buttons, so they cannot select the identically named disabled menu item during its closing animation. Both behaviors then passed through the real UI and API; no application changes were needed for these two checks.

Machine-readable evidence remains locally ignored in `.validation-reports/menu-results.json`, `flow-results.json` and `cleanup-status.json`. Fresh command logs are `resume-backend-tests.log`, `resume-report-tests.log`, `resume-frontend-tests.log`, `resume-frontend-build.log` and `resume-browser-flow.log`. The earlier measured before/after performance artifacts remain unchanged. These are local functional and performance checks with synthetic reports; they do not evaluate threat-classification accuracy or establish production latency.

To use the completed implementation in the normal application, restart its backend so the new routes and additive summary/index migration load, then restart or reload the frontend using [the existing setup instructions](setup.md). No dependency installation, data reset or renumbering of permanent report IDs is required.
