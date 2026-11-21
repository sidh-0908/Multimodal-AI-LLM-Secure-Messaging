# Archive analysis correction and verification

Date: 29 October 2026.

The supplied `1561440539.rar`, `balanced_urls.7z` and `phishing_urls .zip` were tested as read-only inputs. Testing found a missing 7z dependency, a structured CSV-finding merge failure, unmatched rules being reported as suspicious, and dropped findings from the ZIP's embedded security log. The corrected controlled-model pipeline completes without parser errors and preserves the same result through saved chat, report-detail and report-list responses. All three archives remain partial because their contents are not fully inspected.

Verification completed: actual local-model verification, final controlled-model persistence, rendered saved-view checks for both modes, the encrypted-7z metadata correction and the final backend full suite passed. The final backend run completed 404 tests: 400 passed and 4 optional checks were skipped, with no failures or errors.

## Root causes and corrections

The original ZIP contains a 16,507,942-byte CSV and a 126,156-byte VPN log. The CSV exceeds the configured 8 MiB member-prefix limit. Its static analysis returned structured finding dictionaries, but a merge used hash-based deduplication and raised `unhashable type: 'dict'`. Equality-based deduplication now retains those dictionaries and their locations without requiring them to be hashable. A related streaming-rule issue created rule records with zero occurrences; those records are now omitted so unmatched rules cannot make benign content suspicious. A genuine prefix limit remains partial rather than becoming a parser failure or a complete inspection.

The ZIP's log parser independently produced 36 source-linked findings, but the archive-to-pipeline handoff dropped them. `ai_engine/archive_evidence.py` now collects structured child-log findings from inspected members, including nested archives, without reinterpreting historical log text as a request from the sender. Finding IDs, rule IDs, matched observations and child-file hashes remain intact. Archive-member locations and the root container hash are added to provenance. Repeated copies retain their distinct member locations without duplicating the underlying finding identity or counting the same log twice.

Backend confidence evidence and the frontend summary use the root container hash to count independent uploaded sources. Multiple parsers or members from one uploaded archive do not create independent corroboration. Model input receives the bounded structured archive-log observations, and final result mapping can retain supported recorded activity when model verification fails. Recorded severity and supported risk remain separate; a recorded alert does not prove successful compromise or establish attachment safety. Numeric confidence remains null.

Rendered saved-view verification also found a presentation defect in HTML export: an incomplete archive with a final undetermined assessment could display the preliminary model category `No Threat Detected`. Export now omits that clean preliminary label. The final assessment, explicit incomplete coverage and raw technical evidence remain available. A report-export regression covers this case.

`py7zr` was declared in `backend/requirements.txt` but missing from the backend environment. Installing the declared dependency enabled metadata enumeration of the original two-member 7z archive. The current RAR and 7z paths still inspect metadata only: no member contents are extracted, and zero inspected content bytes must never become a clean safety verdict. Further verification reproduced a separate encrypted-7z metadata issue: archive-level password requirements are exposed by `SevenZipFile.needs_password()`, whereas individual `FileInfo` objects need not expose them. The correction records `container_password_required` and discloses the password limitation. When per-member encryption cannot be determined, `member_encryption_status_known` is false and encrypted-member counts remain null. Encrypted headers keep member count unknown rather than guessing zero or classifying the input as corrupt. These fields survive report-summary projection. Genuine temporary encrypted-content and encrypted-header archives verify the distinction without member extraction.

## Original files and controlled-model results

The original inputs are in the user's local `Different  -Extensions. AI-LLM/archives` directory. The verification harness records SHA-256 hashes before and after each run and uses temporary database rows and uploaded copies. It does not execute members or contact contained URLs.

| Original archive | Inspection | Inspected / declared expanded bytes | Saved assessment | Findings |
| --- | --- | --- | --- | --- |
| `1561440539.rar` | Metadata for one PDF member; content uninspected | 0 / 128,998 | Unable to Determine / Undetermined; partial | 0 |
| `balanced_urls.7z` | Metadata for two members; content uninspected | 0 / 30,777,639 | Unable to Determine / Undetermined; partial | 0 |
| `phishing_urls .zip` | One complete log member and one partial CSV prefix | 8,514,764 / 16,634,098 | Threat Detected / Medium; partial | 45 unique findings, including all 36 child-log findings |

These are the terminal results of `verify_archive_pipeline.py` in `controlled-model` mode, not actual-model detection measurements. Only the local-model boundary is replaced with a completed Low result. Deterministic findings and actual coverage still govern the saved final result: the RAR and 7z remain undetermined, and the ZIP retains its supported findings. No archive is cleared as safe. The RAR/7z action is `Cannot Determine Safely`; the ZIP action is `Do Not Open Until Verified`. Each persisted job is terminal `partial`, with its recorded progress at 86%, rather than a running spinner or false 100% completion.

For all three inputs, upload, receiver-job execution, analysis/report persistence, chat responses, full and summary report-list responses and report-detail responses agree on the final assessment. The harness compares canonical findings between persisted and returned results, verifies that an unrelated recipient receives HTTP 404, confirms unchanged original hashes, and removes its temporary database and uploaded copies. The final controlled rerun took 0.343 seconds for RAR, 0.594 seconds for 7z and 38.922 seconds for ZIP; these supersede the earlier controlled-run timings.

The actual local Ollama `qwen3:4b` run also passed for all three originals, with model verification recorded as `verified` and the same final partial outcomes, actions, coverage and finding counts as the controlled run. It took 48.907 seconds for RAR, 35.109 seconds for 7z and 100.250 seconds for ZIP. Its upload/job/persistence/API checks, recipient-ownership rejection, original-hash checks and temporary cleanup passed; `resume-pipeline-live-model-exit-code.txt` records exit code 0. This run used the production model adapter. It completed before the final encrypted-7z correction was imported; these supplied originals are unencrypted, and the subsequent controlled pipeline rerun against final code retained identical outcomes.

## Verification evidence

Artifacts are retained under ignored `.validation-archive-files/`. Generated fixtures and regression databases are temporary; the originals are not copied into the repository.

| Check | Terminal result | Artifact |
| --- | --- | --- |
| CSV structured findings, benign streamed rules and partial-prefix regressions | 11 tests passed | `csv-regression-tests.log` |
| Original RAR/7z and generated/missing-parser metadata checks, before encrypted-7z correction | 4 tests passed | `metadata-tests.log` |
| Archive/log focused regressions | 63 tests run; 60 passed, 3 optional checks skipped | `archive-log-focused-tests.log` |
| Backend full suite, before final encrypted-7z correction | 402 tests in 190.380 seconds; 398 passed, 4 optional checks skipped; exit code 0 | `backend-full.log`, `backend-exit-code.txt` |
| Final controlled original-archive upload/job/persistence/API checks | All three passed; exit code 0 | `resume-pipeline-controlled-model.log`, `pipeline-controlled-model-results.json` |
| Final frontend full tests, including the HTML-export correction | 140 passed, zero failures or skips | `resume-frontend-tests.log` |
| Final TypeScript | Passed | `resume-frontend-typecheck.log` |
| Final ESLint | Zero errors; 2 existing Fast Refresh warnings | `resume-frontend-lint.log` |
| Final production build | Passed in 15.04 seconds on approved retry after sandbox process-spawn restriction; existing Browserslist-data warning | `resume-frontend-build-approved.log` |
| Actual local-model original-archive verification | All three passed with verified local `qwen3:4b`; exit code 0 | `resume-pipeline-live-model.log`, `pipeline-live-model-results.json`, `resume-pipeline-live-model-exit-code.txt` |
| Production chat adapter, chat/report components and HTML export, final controlled model | All three original-file saved responses passed; final assessments, unique-finding counts and partial coverage preserved | `saved-view-controlled-model.log`, `saved-view-controlled-model-results.json` |
| Production chat adapter, chat/report components and HTML export, actual local model | All three original-file saved responses passed with matching outcomes and limitations | `saved-view-live-model.log`, `saved-view-live-model-results.json` |
| Encrypted-7z metadata, original metadata, archive-log and summary-projection regressions | 13 tests passed in 3.246 seconds | `continuation-metadata-encryption-tests.log` |
| Final backend full suite after encrypted-7z correction | 404 tests in 203.064 seconds; 400 passed, 4 optional checks skipped; no failures or errors; exit code 0 | `resume-backend-final.log`, `resume-backend-final-exit-code.txt` |
| Working-tree and staged whitespace checks | Passed; exit code 0 | `resume-diff-check.log`, `resume-staged-diff-check.log` |

The earlier `archive-baseline.json` preserves the failed CSV member and the unavailable 7z parser. `archive-after-csv-fix.json` establishes that the ZIP member error was removed while prefix coverage stayed partial. Neither a baseline failure log nor an unfinished run is evidence of a passing final check. The earlier `frontend-tests.log` contains ten TAP suite summaries totaling 139 passed; the final continuation adds the export regression for 140 passed. The initial build logs record the sandbox spawn restriction, while the approved build logs contain the successful terminal results.

The final backend run enabled the original RAR/7z metadata cases, the original normal meeting ODT and all three original phishing-document cases. The four optional skips concern the separate original `2022-12-20-aio3` ZIP fixture, two original VPN-log cases and the explicitly enabled live-model log integration. The separate actual-model archive verification above ran all three supplied originals successfully.

The rendered saved-view checks exercise the production chat adapter, chat card, report details and generated HTML. They establish preserved outcomes and limitations in rendered content, rather than interactive browser layout. The ZIP summary preserves 45 unique findings and one uploaded source, with `Critical` retained as the highest recorded severity while final risk remains `Medium`.

Regression coverage includes `backend/tests/test_archive_csv_regression.py`, `test_archive_metadata.py` and `test_archive_log_evidence.py`, plus archive provenance in `frontend/tests/analysis-summary.test.mjs` and incomplete-export presentation in `frontend/tests/reports.test.mjs`. Archive-log cases cover partial content and model failure, repeated nested logs, historical requests staying log observations, and an explicit sender caption retaining its own direct evidence.

## Limits

The existing resource limits remain unchanged: metadata enumeration up to 1,000 entries, 50 recursive deep scans, 8 MiB per member, 32 MiB expanded bytes across recursion, depth 3 and a 1,000:1 compression-ratio ceiling. Partial coverage remains visible. The ZIP's uninspected CSV suffix and the complete contents of the RAR/7z are outside these results. RAR/7z member-content scanning is not implemented by this correction.

These checks establish parser, evidence propagation, persistence and presentation behavior for the supplied files and regression scenarios. They do not measure detector accuracy, calibrate confidence, prove compromise, or guarantee an attachment or contained destination is safe. See [supported formats and limits](supported_file_formats.md) for the wider contract.
