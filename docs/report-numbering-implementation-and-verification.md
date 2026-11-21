# Report numbering continuation

25 October 2026, Asia/Calcutta.

This continuation completes the report-numbering work started after the UI redesign. It supersedes the earlier Reports documentation's description of permanent IDs as card labels.

## Resulting behavior

Report cards use the saved `report_number` for the authenticated recipient's complete retained collection. The oldest available report is #1; the newest of 123 reports is #123. The newest reports appear first. Search results, outcome filters and later pages keep those collection numbers rather than starting again at #1.

Permanent `report_id` values continue to identify routes, deletion targets and saved evidence. For example, a card labeled Report #123 can open `/reports/263`. Technical details and printable exports retain the permanent ID; the export also records the display number. A deletion or expiry compacts display numbers without replacing permanent IDs, saved analysis snapshots or another recipient's history.

Summary responses include an opaque `numbering_revision` for the retained collection. If that revision changes while another page loads, the UI fetches a fresh first page instead of combining numbers from different collection states. Open report titles reconcile with loaded rows; a selected report outside the loaded page or filter is fetched again when the collection revision changes. Successful deletions update loaded numbers while authoritative data refreshes.

Expired reports are removed for the authenticated recipient before list and detail reads so both paths see the same compacted numbering. An unchanged collection passes the indexed expiry check without acquiring the retention write transaction. Scheduled cleanup captures one timestamp for both recipient selection and deletion, preventing a report expiring between those operations from leaving its recipient's numbering uncompacted.

## Work completed in this continuation

- Added the missing `ReportPage.numbering_revision` type, which fixes the interrupted implementation's TypeScript build failure.
- Validated revision field types at the service boundary and preserved the server's revision through page reads.
- Added regression coverage for display numbers that differ from database IDs, invalid numbers, deletion from a filtered or partially loaded collection, immutable saved evidence and malformed revision responses.
- Fixed the scheduled-cleanup clock race and added a two-recipient advancing-clock regression.
- Completed frontend and backend verification using isolated fixtures. Validation artifacts are ignored under `.validation-report-numbering`.

The existing backend numbering changes are in `backend/report_summary.py`, `backend/deletion_service.py`, `backend/main.py` and `backend/tests/test_report_listing.py`. Frontend collection reconciliation is in `frontend/src/pages/Reports.tsx` and `frontend/src/utils/reportNumber.ts`; the completed API contract is in `frontend/src/types/index.ts` and `frontend/src/services/reportService.ts`.

## Verification

- All 126 frontend tests passed across nine scripts.
- TypeScript passed. ESLint passed with zero errors and the two existing Fast Refresh warnings in the auth and toast contexts.
- The production build passed. The Windows sandbox blocked esbuild process creation; the scoped build outside the sandbox succeeded. The existing Browserslist age advisory remains.
- The report listing, deletion, deletion-service, snapshot migration and database initialization checks passed: 48 tests before the final cleanup-race fix. The listing and report-deletion suites then passed all 29 tests, including the new clock-race regression, against the final backend code.
- All 19 focused Chrome/API checks passed with zero uncaught runtime exceptions. The isolated fixture started with 123 recipient-owned reports and gapped permanent IDs. Checks covered page continuity, search and filters, direct links outside the current filter, open-detail reconciliation after an external deletion, ownership, confirmed UI deletion and compaction, page resets after deletion or arrival, reload persistence and a 320-pixel viewport. The mobile screenshot was also inspected visually.
- Browser results and the screenshot are retained at `.validation-report-numbering/browser-results.json` and `.validation-report-numbering/numbered-list-320.png`. The API, frontend and browser used isolated local ports and a synthetic database; the temporary processes were stopped after verification.

## Running the changes

Restart the backend to load the updated report routes and cleanup code; reload or rebuild the frontend. No application database reset is required. The continuation's tests do not run live model inference or measure detection accuracy.
