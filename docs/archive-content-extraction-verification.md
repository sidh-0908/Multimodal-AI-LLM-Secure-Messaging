# Archive member content extraction

Resumed and verified 2 November 2026, Asia/Calcutta.

**Follow-up, 3 November 2026:** The detailed RAR acceptance work corrected
successful empty OCR classification. The original RAR now has a saved scoped
result with its PDF actually extracted and inspected, 1/1, and all three image
OCR attempts completed. The original-RAR partial result below is historical;
see [RAR end-to-end acceptance](rar-archive-end-to-end-verification.md) for
the current result, live Qwen checks, browser checks and regression results.

RAR and 7z uploads now pass bounded member bytes to the existing static file
analyzers instead of stopping at metadata. PDF, DOCX, text and nested ZIP
members retain their own detected types, hashes, extracted content, findings
and member paths. Document rules run separately on each leaf; text from
unrelated members cannot combine into a credential or payment request.
Repeated copies merge finding identities while retaining both locations.
Historical security logs continue through their dedicated observation rules.

## Corrections completed on resumption

- Defined the missing compression-ratio limit that prevented RAR/7z analysis.
- Preserved partial results when the shared deadline expires before extraction.
- Rejected unsafe TAR paths before reading their content, matching the archive
  path policy already used for ZIP and the new RAR/7z readers.
- Accounted for discarded solid-7z predecessor data, including decoder failures,
  rather than counting only the bytes retained by member writers. A timed-out
  decoder leaves expansion unknown and prevents further recursive expansion.
- Skipped solid RAR content: the external decoder does not expose discarded
  expansion needed to enforce the shared byte budget. Special files and RAR
  redirects are also skipped rather than treated as regular members.
- Preserved supported, extracted, fully inspected, incomplete and expanded-byte
  measurements in report summaries, details and HTML export. Extraction and
  inspection remain distinct. Explicit parser failure/partial/encrypted states
  override stale complete counts in presentation.
- Advanced the derived report-summary policy to version 4. Regression coverage
  verifies that rebuilding this index leaves original report snapshots intact.

Decoder workers use generated temporary filenames rather than archive paths,
have bounded run times, and do not execute member content or follow contained
URLs. Tested dependency ranges are `py7zr>=1.1.4,<1.2` and `rarfile>=4.5,<5`.
Compressed non-solid RAR additionally requires a compatible local extraction
utility; stored RAR fixtures use the direct reader. See [setup](setup.md).

## Original-file checks

Both original archives were inspected read-only, with identical SHA-256 values
before and after. These checks invoked actual parsers and the installed RAR
utility, with no model, network or database calls.

| Original | Actual extraction | Remaining coverage limitation |
| --- | --- | --- |
| `1561440539.rar` | Installed 7-Zip decoded its compressed PDF: 128,998 bytes, with 4,463 PDF text characters retained | PDF inspection reported an embedded image with no recognized OCR text; archive remains partial |
| `balanced_urls.7z` | Both file members discovered; 30,777,639 decoded bytes accounted for, including discarded solid-block data; 8,388,670 bytes retained for inspection | CSV inspection retains an 8 MiB prefix (92,604 rows); the 62-byte text member is fully inspected; archive remains partial |

These results supersede the metadata-only behavior for current code. The
[29 October archive report](archive-analysis-root-cause-and-verification.md)
remains a historical record and its model results were not rerun here.

## Automated verification

The broad backend checkpoint ran **444 tests: 432 passed, 12 optional cases
skipped, zero failures or errors**, in 226.508 seconds. Final timeout/special-file
policy guards were separately checked in the focused suite below. The skips
require optional original-document/log fixtures or explicit live-model opt-in;
they do not represent missing RAR/7z parser dependencies.

The final extraction-policy suite passed **23 tests** with no skips. It covers
genuine stored RAR4, genuine 7z, PDF/DOCX dispatch, nested ZIPs, signature-based
dispatch, unsupported content, encryption, corruption, empty archives,
traversal, symlinks/special files, solid RAR exclusion, shared byte/member/depth
limits, deadlines, timeout uncertainty and discarded solid-7z accounting.

A combined archive, metadata, evidence, persistence and report-list rerun after
the final policy guards ran **64 tests: 62 passed, two optional original-metadata
cases skipped, zero failures or errors**.

The backend integration/reporting suite passed **33 tests**, with no skips.
Real upload, receiver job, extraction, deterministic rules, SQLite persistence,
chat/report APIs and recipient ownership run against temporary data. Only the
model boundary is controlled. Cases include a nested document threat despite a
clean model opinion, failed model assessment, duplicate-member provenance and
unsupported members preventing clearance. The separate metadata suite passed
three tests and skipped two optional original-metadata cases.

Frontend verification passed **155 tests**, TypeScript checking and production
build. ESLint returned zero errors and the two existing Fast Refresh warnings.
The build succeeded on the approved retry after the sandbox prevented esbuild
from spawning. No browser layout or live-model accuracy claim follows from
these checks.

Artifacts are in `.validation-archive-files/`:

- `continuation-extraction-policy-final.log` and
  `continuation-extraction-final.log`.
- `continuation-integration-final.log`.
- `continuation-all-archive-final.log` and its JSON summary.
- `continuation-frontend-*-final.log`.
- `continuation-original-extraction-results.json` and the associated log.
- `continuation-backend-full.log` and `continuation-backend-summary.json`.

The application database SHA-256 was identical before and after verification:
`51C0EDBF23736F4EF78128F1ACC7F0898D10FC0996AE43545DADEA4394366218`.
The broad backend result and integrity record are stored in the final summary.
These suites overlap; their counts must not be added as
unique tests. No uploaded or embedded content was executed. Solid RAR,
password-protected content, unsupported members and content beyond configured
limits remain uninspected and explicit. Parser success does not establish
attachment safety or detector accuracy.
