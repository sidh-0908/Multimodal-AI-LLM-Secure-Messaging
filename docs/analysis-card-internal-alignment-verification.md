# Analysis Result card internal alignment

Completed 1 November 2026, Asia/Calcutta.

The Unknown Sender Analysis Result card retains its existing outer dimensions,
placement rules, colors, icons and responsive breakpoints. This task changes the
card component, its styles and a focused frontend regression test. Backend source,
API contracts and database schemas were not changed.

## Issues and fixes

Document results rendered a document-scope summary as an extra child in a card
whose grid had no row for it. This displaced the coverage notice, evidence and
footer. Detailed document scope now appears once in the existing Processing,
Inspection coverage or Technical details dialog. The card's coverage button stays
visible. Log cards retain their existing inline summary and intrinsic sizing.

The confidence column could become narrower than its labels near the two-column
breakpoint. Wrapping and a small internal gap/padding adjustment make those labels
fit without changing the ring size or card bounds. Long outcome explanations,
metric values and coverage text wrap within their existing slots and scroll when
necessary. Their complete text also remains available in the detail dialogs.
Evidence rows wrap in the existing scrolling list, and disclosure uses a short
opacity animation that respects reduced-motion preferences.

Metric labels and values now share consistent alignment and bounded space.
Footer labels wrap inside explicit spans, icons do not shrink, and the existing
footer slot uses proportional columns on smaller cards. Retry, report and
technical controls remain reachable without covering one another. No new API
requests or state providers were added; the existing memoized component and
targeted retry refresh remain in use.

## Files modified for this task

- `frontend/src/components/chat/SecurityResultCard.tsx`
- `frontend/src/components/chat/security-result-card.css`
- `frontend/tests/analysis-summary.test.mjs`
- This report.

The regression checks rendered child structure to keep non-log document scope
out of the fixed grid, while retaining log scope and its recorded severity and
compromise limitations. Existing document tests still check scoped Low risk,
coverage limitations, explicit zero findings and the absence of attachment
safety clearance.

## Executed verification

| Check | Result |
| --- | --- |
| Focused backend checkpoint from the initial part of this task | 99 run: 92 passed, seven optional fixture/live-model cases skipped; no failures or errors |
| Full frontend test command on resumption | 151 passed, zero failures or skips |
| TypeScript | Passed |
| ESLint | Zero errors; two existing Fast Refresh warnings in the auth/toast contexts |
| Production build after the final CSS edit | Passed; 1,658 modules transformed |
| Chrome geometry comparison | 297 card measurements: 33 saved results across nine viewport widths; every width, height and horizontal origin matches the baseline |
| Internal panel geometry | Zero overlaps, clipped panels, horizontal overflow, metric overflow or confidence-label overflow |
| Browser controls and persisted-data checks | 34 checks passed |
| Browser JavaScript exceptions | Zero |
| API terminal traceback checks | Zero |

The backend checkpoint covers normal/threatening documents, PDF and raster
extraction, log persistence, failed analysis and explicit refresh, report ownership,
listing, progress state, display IDs, and prevention of duplicate analysis on chat
reads. It used a temporary bootstrap database. These unchanged backend suites
were not repeated during the UI-only resumption.

Viewport widths were 1280, 1024, 900, 820, 768, 600, 540, 390 and 320 px. At full
width the card remains 624 × 526 px. Its existing compact heights remain 636 px
and 756 px; log cards retain their original measured heights. The geometry
comparison excludes the decorative art and treats `display: contents` wrappers
as their actual rendered children. This avoids counting a zero-size wrapper as
clipped content.

Real persisted normal and suspicious PDF, DOCX, DOC, ODT, TXT, LOG and PNG results
were checked against the card's evidence count and analysis/message/report IDs.
The dataset also contains zero-finding, multiple-finding and partial results.
Report GETs and the actual View Full Report navigation returned the correct saved
report. Risk, Processing, Action, coverage, Technical details and individual
evidence dialogs opened using physical browser clicks. Evidence toggling and the
technical button worked at 1280, 540, 390 and 320 px without resizing the card.
Message search moved between matching attachments, Latest messages reached the
end of the timeline, and the downloaded DOCX hash matched its original fixture.

A deliberately blocked browser refresh request produced the visible connection
error and kept the saved association intact. After removing that block, a real
retry used the actual backend and local Ollama model. Rapid repeated clicking
submitted one POST. Message 2 retained analysis 2/report 2 and completed with
model status `verified` and outcome `No Threat Detected`. No model response or
success result was substituted. The existing partial XLS result remained
undetermined and did not grant safety clearance.

## Isolation, evidence and limits

Browser checks used API port 8015, Vite port 5185, headless Chrome port 9233 and
an isolated copy of the earlier E2E database and uploaded files. Copied message
attachment references initially pointed at the original E2E storage, so the API
correctly omitted those out-of-root paths. Only the copied database's references
were rebased to its copied uploads before download/search verification. This was
a validation-fixture repair, not an application change.

Artifacts are in the locally ignored `.validation-analysis-card/` directory:

- `internal-alignment-backend-summary.json` and the associated backend log.
- `frontend-tests-resumed.log`, typecheck/lint logs and `frontend-build-final.log`.
- `internal-alignment/before-geometry.json`, `final-geometry.json` and
  `geometry-verification.json`, plus desktop/mobile screenshots.
- `internal-alignment/controls-results.json` and
  `resume-verification-summary.json`.

The application database SHA-256 was identical before and after the resumed work:
`5AF32DA33396A588C8E3060D9AF58C062BAC719717279298A268D7ACFC1E9407`.
The prior backend checkpoint likewise recorded an unchanged database within its
own run. All captured validation services were stopped with process-identity
checks, and ports 8015, 5185, 9233 and 11434 were confirmed closed afterward.

The previous live-model XLS disagreement remains unresolved. This UI correction
does not rerun the entire historical live-model matrix or establish detector
accuracy. Seven optional backend cases remain explicitly skipped. Browser layout
verification was performed in installed Chrome at the listed widths; other
browser engines were not run.
