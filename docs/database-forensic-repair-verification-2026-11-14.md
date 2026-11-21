# SecureChat AI database forensic repair and verification

Audit and application repairs: 14 November 2026. Final verification and delivery: 15 November 2026, Asia/Calcutta.

The displayed report mismatch came from using the mutable `report_number` collection position as the report label. SQLite, API lookups, chat report links and deletion already used the permanent `report_id`. The frontend now labels reports with that same permanent ID. A separate confirmed defect in the legacy report-table migration has also been corrected: it preserves the AUTOINCREMENT high-water mark when rebuilding the table, including when every historical report has been deleted.

The audit found no historical report key or relationship requiring repair. **Historical records deliberately repaired: zero.** All 178 original reports and their saved evidence remain unchanged. The before/after comparison also records one changed read-status row; that exception is detailed below rather than treating the entire database as unchanged.

## Audit, inventory and backup

The [audit saved before repairs](database-forensic-audit-2026-11-14.md) contains the database/runtime identification, complete inventory, lifecycle trace, all 17 requested root-cause investigations, confirmed findings and historical limits. Supporting deliverables are the [schema and column audit](database-forensic-schema-2026-11-14.md), [original schema SQL](database-forensic-schema-2026-11-14.sql), and [chronological history of every retained report](database-forensic-report-history-2026-11-14.csv).

| Measure | Inspected |
| --- | ---: |
| Tables, including SQLite's internal sequence table | 14 |
| Application tables | 13 |
| Total rows, including six sequence rows | 1,344 |
| Application rows | 1,338 |
| Historical reports | 178 |
| Receiver analyses | 181 |
| Messages | 308 |
| Attachment references, all distinct and present | 289 |

The application database is `C:\Users\Sidhu\Multimodal-AI-LLM-Secure-Messaging\database\secure_messaging.db`. Its path is derived from the location of `backend/database.py`; the checked implementation does not select another production database through an environment setting. Before repairs, the running backend checkout and all 178 reports' live API identities were compared with the consistent SQLite backup. The original audit records those runtime observations; they are observations from 14 November, not a claim that the application was running during the resumed checks.

The backup was created through SQLite's backup API before the audit or repairs:

`C:\Users\Sidhu\Multimodal-AI-LLM-Secure-Messaging\.validation-database-audit\20261114T180132+0530\secure_messaging.backup.db`

Original source and backup sizes were both **96,808,960 bytes**. The recorded original modification time is `2026-11-14T12:27:19.240248+00:00`. The backup opens successfully, passes `PRAGMA integrity_check`, and still matches the original row fingerprints during final verification. Other databases under validation directories are isolated fixtures or older copies; none was merged into the live database.

## Confirmed issues and corrections

| Issue | Severity and affected scope | Correction |
| --- | --- | --- |
| Collection position displayed as report identity | Medium; all 178 retained reports had `report_number != report_id` | `formatReportLabel` uses the validated permanent `report_id` and does not substitute a collection number, message ID, analysis ID or array index. Cards, accessible labels, modal headings and delete confirmations agree with routes and SQLite. |
| Legacy migration could lower the report ID high-water mark | High for databases taking that migration; no proven reused retained ID in this database | Capture the prior `sqlite_sequence` value before the rebuild and preserve the greater of that value and the rebuilt table's sequence inside the migration savepoint. Restore the sequence row if an empty table has no resulting row. Roll back on migration failure. |

An actual audited example was permanent report **137** displayed as **Report #1**; report **317** displayed as **Report #175**. They now display **Report #137** and **Report #317**. Database keys, URLs and historical data require no renumbering.

The separate collection position remains available as `report_number` for existing collection behavior. Exported HTML explicitly calls it **Collection position (may change)** and separately identifies the permanent Report ID. Sorting, pagination, filtering and optimistic collection compaction preserve the permanent key. An invalid or absent permanent ID produces an unavailable label, not an inferred identity.

The legacy migration defect was reproduced before repair with synthetic data: deleting report 42 and rebuilding the legacy table lowered its sequence from 42 to 41. Post-fix regression tests retain a deleted high-water mark of 500 through initialization twice, both with retained reports and with an empty report table; subsequent insertion must allocate a value greater than 500.

Report creation continues to use SQLite `INTEGER PRIMARY KEY AUTOINCREMENT`, with no frontend or `COUNT`/`MAX`-based generation of report keys. The existing `BEGIN IMMEDIATE` transaction keeps analysis and report persistence atomic and serializes concurrent saves and retries. Concurrent and rollback tests verified those paths, so no additional live uniqueness constraint or new write path was introduced.

## Files changed for this repair

These are the files belonging to this repair; the checkout contains other preexisting uncommitted project work.

| File | Change |
| --- | --- |
| [backend/database.py](../backend/database.py) | Preserve report sequence high-water during the justified legacy snapshot migration. |
| [frontend/src/utils/reportNumber.ts](../frontend/src/utils/reportNumber.ts) | Use the permanent ID for report labels while retaining separate collection helpers. |
| [frontend/src/pages/Reports.tsx](../frontend/src/pages/Reports.tsx) | Clarify that report IDs remain unchanged after deletion or expiration. |
| [frontend/src/utils/reportExport.ts](../frontend/src/utils/reportExport.ts) | Identify the mutable collection position separately from Report ID. |
| [backend/tests/test_report_identity.py](../backend/tests/test_report_identity.py) | Eight synthetic identity, retry, concurrency, restart, rollback, ownership and retention regressions. |
| [backend/tests/test_report_snapshot_migration.py](../backend/tests/test_report_snapshot_migration.py) | Two regressions for deleted-ID high-water preservation with retained and empty report tables. |
| [frontend/tests/reports.test.mjs](../frontend/tests/reports.test.mjs) | Permanent-label, invalid-ID, collection-compaction and export coverage. |
| Four linked audit/schema/history deliverables and this document | Record the pre-fix findings and final evidence. |

The resumed work completed verification and documentation. No further application source edits were required. Local validation scripts and logs are stored under `.validation-database-audit/`.

**Live schema changes: none.** Final comparison confirms the live tables, indexes and triggers match the backup. The code change only protects an existing migration when a qualifying legacy database actually needs its report/analysis foreign key removed. No live table was rebuilt for this repair, no AUTOINCREMENT value was lowered or reset, and the live reports sequence remains **317**.

## Executed checks

Final runs on 15 November:

| Check | Result |
| --- | --- |
| Nine related backend test modules | **89 tests passed** in 57.914 seconds |
| `npm test` | **194 tests passed**, zero failures across 14 test files |
| `npm run typecheck` | Passed |
| `npm run build` | Passed |
| `npm run lint` | Passed, zero errors; two existing Fast Refresh warnings |
| Read-only backup/live preservation verification | All ten checks passed, with the explicitly recorded read-state difference |

The backend command was:

```powershell
& .\backend\venv\Scripts\python.exe -m unittest backend.tests.test_report_identity backend.tests.test_report_listing backend.tests.test_report_deletion backend.tests.test_report_snapshot_migration backend.tests.test_database_initialization backend.tests.test_deletion_service backend.tests.test_analysis_jobs_schema_migration backend.tests.test_analysis_refresh backend.tests.test_receiver_loading_lifecycle -v
```

All destructive, concurrency, expiration, migration and startup tests used synthetic temporary databases. Identity tests forbid model inference. No live report was generated, deleted, expired or refreshed as test data.

The saved browser run from **14 November** passed **12 checks** against a separate synthetic backend and database. It verified canonical card labels, deep links and dialog headings, API/detail identity, recipient isolation, delete confirmation, deletion by displayed ID, label stability after collection compaction, browser reload, a 320px viewport, preservation of the other recipient's report, no requests to the live backend/model, and no uncaught browser exception. Those results were inspected during resumption; this is not presented as a new browser run.

The first resumed build attempt was blocked by the sandbox's esbuild child-process `EPERM`; the same build passed with approved process execution. Build output notes outdated `caniuse-lite`. Lint's two warnings are the existing mixed component exports in `AuthContext.tsx:183` and `ToastContext.tsx:123`. Backend output includes a Starlette/httpx deprecation warning and expected exception logs from deliberate write-failure tests; the final result is `OK`, exit code 0.

### Coverage of the requested lifecycle checks

| Requested verification | Executed evidence |
| --- | --- |
| Generate one report and compare with SQLite | `test_generated_primary_key_is_identical_in_save_chat_list_summary_ids_and_detail` |
| Compare API and database IDs | Same test covers save result, full list, summary list, ID feed and detail. |
| Compare chat result and Reports identity | Same test checks chat payload; frontend label tests and the synthetic browser check use the permanent returned key. |
| Open using the displayed ID | Browser deep link, dialog label and detail agree. |
| Delete using the displayed ID | Browser confirmation/deletion plus `test_deleting_canonical_ids_preserves_messages_files_and_never_reuses_deleted_high_ids`. |
| Sequential creation | Three new reports receive 501, 502 and 503 in the sequential/startup test. |
| Concurrent creation | Six independent connections allocate unique keys and retain correct message/recipient relationships. |
| Retry analysis | Eight concurrent retries produce one analysis/report; explicit refresh retains its identity and deadline. |
| Frontend reload | Synthetic browser reload preserves the canonical label. |
| Backend restart | Real FastAPI startup/lifespan handlers run against the temporary database without changing retained report identity/evidence. |
| Historical retrieval | Synthetic historical report 500 survives restart; pre-fix live API comparison covered every original report; final hashes preserve all 178 originals. |
| Different users | API tests and browser checks reject another recipient's reads/deletes and preserve that recipient's report. |
| Message/report relationships | Deliberately different message, analysis and report IDs remain associated in save/chat/list/detail and concurrent tests. |
| Thirty-day expiration | No deletion one second before the deadline; deletion at the original deadline; refresh does not extend it. Other reports, source analyses, messages and files survive. |
| Deleted IDs are not reassigned | Ordinary deletion test and both legacy sequence-preservation tests. |
| No valid historical reports lost | Every original report's full-row hash matches the backup; no rows added or removed in any table. |
| Foreign-key integrity | Synthetic teardown checks and final backup/live `PRAGMA foreign_key_check` return no violations. |
| Database integrity | Synthetic teardown checks and final backup/live `PRAGMA integrity_check` return `ok`. |

## Final database preservation comparison

The standalone verifier opens both databases with SQLite URI `mode=ro`, applies `PRAGMA query_only=ON`, starts consistent read transactions, and never imports application initialization code. It compares every row with the original fingerprints, all schema objects, declared foreign-key integrity and SQLite integrity. The final comparison completed at **05:55:23 IST on 15 November 2026**.

- No rows were added or removed in any of the 14 tables.
- All 178 reports, 181 analyses, 308 messages, 159 jobs, 317 confidence-history records, user/contact/chat records, security settings, list projections and sequence rows match the backup.
- Both databases return `integrity_check = ok` and an empty `foreign_key_check` result.
- All 289 attachment files still exist within the managed upload directory at their original recorded sizes. The original attachment audit did not retain file-content hashes, so this verifies presence/path/size rather than claiming a byte-for-byte comparison with historical file contents.
- The live schema is unchanged and every sequence row matches its original value.

One original row differs: `user_chat_state` for `user_id=2`, `chat_id=1`. `last_read_message_id` advanced **307 → 308** and `updated_at` changed from `2026-11-14 12:26:04` to `2026-11-14 12:38:21`. The change was already recorded before interruption and the resumed comparison found no additional differences. It is read-state metadata, not a report identity repair. Its originating action was not established; it has been preserved rather than overwritten. Consequently, the evidence correctly records **`all_original_rows_unchanged: false`** while separately proving the report/history preservation claims above.

Final logs and structured evidence are in:

`.validation-database-audit/20261114T180132+0530/`

- `resume-backend-regressions.log`
- `resume-frontend-tests.log`, `resume-frontend-typecheck.log`, `resume-frontend-build.log`, `resume-frontend-lint.log`
- `resume-preservation-verification.json` and `resume-row-fingerprints.json`
- Original `identity-browser-results.json` and `canonical-report-list-320.png`
- Original inventory, constraint checks, all-report live API comparison, fingerprints and backup metadata

The verifier can be repeated without application startup:

```powershell
& .\backend\venv\Scripts\python.exe .validation-database-audit/verify_preservation.py.txt
```

## Remaining limits

The database has no complete migration/deletion ledger. Historical gaps **1–136**, **149**, **255** and **260** were already absent in older available copies; their precise deletion events and any historical ID reuse cannot be reconstructed conclusively. No retained-key contradiction or current primary-key corruption was found. These gaps were not filled, renumbered or treated as corrupt records.

No historical data mapping or destructive repair was justified. Original created/expiry timestamps and the 30-day policy remain intact. The database still uses UTC creation timestamps and naive IST analysis/expiry fields; the audit reconciled that existing convention rather than rewriting timestamps. Identity and persistence tests use controlled results; they do not evaluate the model's threat-detection accuracy. These repairs are local source changes and do not represent a production deployment.
