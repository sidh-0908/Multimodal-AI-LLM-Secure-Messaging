# SecureChat AI analysis result card

Implemented October 23, 2026, in the existing React/FastAPI application. The supplied reference determines the card's layout; production data continues to come from authenticated backend responses and persisted SQLite reports. No engine configuration, database schema, privacy policy, or report retention policy was changed.

## Files changed for this task

Paths are relative to the repository root. Pre-existing unrelated workspace changes were preserved.

| Area | Files |
| --- | --- |
| Shared result card | `frontend/src/components/chat/SecurityResultCard.tsx`, `frontend/src/components/chat/security-result-card.css`, new `frontend/src/utils/analysisResult.ts` |
| Chat placement and live data | `frontend/src/components/chat/MessageBubble.tsx`, `frontend/src/pages/Chats.tsx`, `frontend/src/services/chatService.ts`, new `frontend/src/services/analysisRefresh.ts` |
| Shared warnings and diagnostics | new `frontend/src/components/ui/WarningIcon.tsx`, new `frontend/src/utils/diagnostics.ts`, `frontend/src/components/chat/AnalysisWarningDetails.tsx`, `frontend/src/components/chat/AnalysisProgress.tsx`, `frontend/src/components/chat/AnalysisJobStatusNotice.tsx`, `frontend/src/components/chat/AnalysisDetailsModal.tsx`, `frontend/src/components/analysis/AnalysisOutcomeCard.tsx` |
| Other warning surfaces | `frontend/src/components/ui/ToastContainer.tsx`, `frontend/src/components/ui/SearchInput.tsx`, `frontend/src/components/ui/ErrorBoundary.tsx`, `frontend/src/pages/Reports.tsx`, `frontend/src/pages/SecurityCenter.tsx`, `frontend/src/pages/Settings.tsx` |
| Accessible overlays | `frontend/src/components/ui/Modal.tsx` |
| Checks | `frontend/package.json`, `frontend/tests/analysis-progress.test.mjs`, new `frontend/tests/analysis-refresh.test.mjs`, new `frontend/tests/analysis-result.test.mjs` |
| Documentation | `docs/analysis-result-card-implementation.md` |

Local validation scripts, screenshots and SQLite fixtures are in the ignored `.validation-analysis-card/` directory. Synthetic states are confined to that isolated test database; the shipped application contains no demonstration data or simulated analysis timers.

## Sizing and placement

Every state renders `SecurityResultCard` with identical grid rows and controlled overflow. The card uses `box-sizing: border-box`, `width: 100%`, `max-width: 624px`, 14px padding and a 13px corner radius on desktop. Its desktop height and minimum height are both 526px. Rows are `60px 106px 63px 49px minmax(0, 1fr) 46px`, with 10px gaps. The evidence list scrolls inside its allocated region; expanding evidence or opening details never changes the card bounds or footer position.

The message wrapper is a named inline-size container. At available conversation widths of 540px or less, all outcomes use a stacked main panel and 636px height, 12px padding, 8px gaps and a 15px radius. At 390px or less, all outcomes use a two-row header and 668px height. These are container breakpoints, so a narrow chat pane on a desktop responds correctly too. Long text wraps or clamps inside fixed regions; complete text is available through working details controls.

`MessageBubble` renders the result as a sibling immediately after its existing message/attachment bubble in the normal scroll flow. The wrapper is `w-full max-w-[624px] self-start`; it has no centering margin or window-relative coordinates. Its top margin produces an 8px gap below the attachment. Only incoming unknown-sender messages receive the card. The chat pane and scroll ancestors use `min-w-0` to prevent intrinsic content widths from enlarging the conversation beyond the viewport. Desktop sidebar, conversation list, header and composer retain their existing layout. Redundant badges collapse on small screens.

## Outcome themes and animations

| Actual state | Theme and motion |
| --- | --- |
| Completed, validated no-threat assessment | Emerald with cyan shield, gentle shield glow and entrance |
| Confirmed suspicious category below High/Critical risk | Amber, warning icon, restrained perimeter pulse and light sweep |
| Confirmed phishing or other threat | Crimson, shield-alert icon and slow red perimeter pulse |
| Unable to Determine | Amber outcome with cyan confidence ring and slow scanning segments |
| Partial Analysis | Amber/cyan, rotating segmented status and confidence rings; successful evidence retained |
| Failed, unsupported, cancelled or unavailable | Slate with amber diagnostics and gentle technical glow; no clean verdict inferred |
| Queued/running job or real refresh request | Electric cyan, scan icon, rotating rings and light sweep; actual reported stage only |

All effects use CSS; no animation dependency was added. `prefers-reduced-motion` disables continuing motion. Threat verdict and processing status stay separate: an authoritative confirmed threat survives a failed extraction/model step, while its badge and coverage warning disclose that failure. Conversely, a failed model job cannot overwrite a persisted partial pipeline result.

## Backend contracts and refresh behavior

| Endpoint | Purpose and fields |
| --- | --- |
| `GET /messages/{chat_id}?analyze=false` | Reopen/synchronize persisted messages and associated `ai_analysis`; preserve root `analysis_id`, `report_id`, `analyzed_at`, `threat_assessment`, plus pipeline `analysis_status`, stages, errors, warnings and limitations |
| `GET /chats/{chat_id}/analysis-jobs` | Persisted `job_id`, `message_id`, status, current stage, stages and job errors |
| `POST /messages/{message_id}/analysis/refresh` | Explicit authorized reanalysis and the updated stored message |
| `GET /analysis-progress/{request_id}` | Actual refresh stages linked by `X-Analysis-Request-ID` |
| `GET /reports` | Authenticated retained reports; `/reports/{report_id}` is the existing frontend route selecting the exact returned persisted report, not an invented backend GET endpoint |

The card distinguishes `threat_assessment.outcome/risk_level/recommended_action`, `confidence_assessment`, `processing_status`, processing stages, file extraction status, limitations and errors. Numeric confidence is unavailable in the current uncalibrated engine and remains explicitly **Insufficient evidence**; the legacy model confidence field is not presented as a probability. Missing severity is labeled unavailable rather than inferred.

Evidence prefers `cross_verification.normalized_evidence` and deduplicates its stable IDs, preserving extraction method and provenance. An explicitly empty canonical list stays empty. Legacy evidence falls back to whitespace/case-normalized text deduplication. Counts describe the rows actually available from the backend.

Active-job polls back off from 1 to 8 seconds; transient failures back off from 3 to 30 seconds. Stage changes reset the delay, terminal jobs stop job polling, and terminal transitions fetch the committed message result. Ordinary message synchronization continues so new messages appear. Completed reports are fetched only when opening Reports. Requests abort on conversation changes, refresh polling drains before the final result is applied, snapshot versions reject stale reads, deleted server records clear locally, and messages sent during an in-flight snapshot are retained. Network errors explain that the last confirmed state is displayed while retrying.

## Functional controls and warning audit

The three metric buttons open actual risk/evidence, recorded processing stages/errors, or recommendation/rationale dialogs. The coverage banner opens inspection limitations. Evidence can collapse without resizing; each row opens its source, description, kind, available severity and raw provenance. Full Report links to the associated persisted report. Technical Details exposes actual IDs, timestamps, stage records, confidence semantics, URL/file checks, cross-verification, consistency diagnostics and report metadata. Retry invokes the existing backend refresh operation. Pending reports are visibly disabled until a real report exists.

Dialogs render through a body portal, avoiding clipping by chat scroll/container containment. Existing Escape dismissal, focus trapping, focus restoration, close controls and scroll locking are retained.

The audit removed literal exclamation-mark disclosures and the second symbol inside their popovers, suppressed redundant parent stage icons when a child warning disclosure already represents the same issue, and grouped repeated warning explanations. A shared SVG `WarningIcon` supplies one circle/triangle symbol per warning surface. No logical `!` operators or intentional punctuation were removed. Three malformed ellipsis/bullet strings in attachment messaging were corrected. Diagnostic JSON, processing messages, raw model excerpts and exported diagnostic limitations redact credentials, tokens, authorization headers, secret-bearing metadata and private keys.

## Verification

- `npm run typecheck`: passed.
- `npm run lint`: zero errors; two existing React Fast Refresh warnings in `AuthContext.tsx` and `ToastContext.tsx`.
- `npm test`: 68 tests passed across analysis/progress, security services/dashboard, refresh behavior and result-state/evidence checks.
- `npm run build`: passed; existing Browserslist data-age advisory remains.
- Existing project virtual environment: `python -m unittest discover -s backend/tests -q`: 223 tests, OK, one skipped optional original ZIP fixture. The suite covers unknown-sender privacy, recipient ownership, refresh persistence, extraction failures, canonical evidence, report deletion and 30-day retention.
- `git diff --check -- frontend`: passed; Git reports its existing LF/CRLF conversion advisories.
- Frontend warning-symbol search: warning glyph imports occur only in `WarningIcon`; no duplicate literal/Unicode or CSS pseudo-element exclamation symbols found.

Chrome/CDP used the actual frontend and authenticated FastAPI routes with an isolated SQLite database. Eight persisted/job cases cover the seven requested states plus a distinct unsupported-file case.

| Viewport width | All eight card dimensions | Footer top, relative to card |
| --- | --- | --- |
| 1587px | 624 × 526px | 465px |
| 1280px | 624 × 526px | 465px |
| 1024px | 432 × 636px | 581px |
| 768px | 406 × 636px | 581px |
| 390px | 358 × 668px | 613px |
| 320px | 288 × 668px | 613px |

All 48 geometry cases had equal bounds/footer positions per viewport, no horizontal card overflow, matching attachment/card left edges and an 8px attachment gap. Browser checks covered metric/coverage/evidence/technical dialogs, expand/collapse geometry, exact stored report routing, reopening persisted results, saved-contact exclusion, sender exclusion, outsider denial and account-scoped report access. Reduced-motion checks found no continuing animations, and completed analyses did not continually poll jobs or reports.

Screenshots include `.validation-analysis-card/partial-1587.png`, `partial-390.png`, `partial-320.png`, `persisted-report.png` and `technical-details.png`; machine-readable checks are in `.validation-analysis-card/browser-results.json`.

Browser verification finished with **95 passing checks and zero failures**: 77 static/integration checks (including the 48 geometry cases), nine live-engine/refresh checks and nine stress/scroll checks. The final reference screenshot is `.validation-analysis-card/partial-reference-final.png`.

The live lifecycle invoked the existing configured local model without engine stubs. Its running job transitioned to a persisted partial result: a model-suggested phishing classification lacked supporting extracted evidence, so the existing engine correctly retained an undetermined outcome. An explicit UI retry issued exactly one refresh POST, preserved the analysis/report identities and exposed the actual failed result rather than presenting a clean verdict. These model outcomes remain visible diagnostics; this UI task does not claim to improve the model's classification reliability. Details are in `.validation-analysis-card/browser-live-results.json`.

The stress case used a 34,000-character explanation and 80 canonical findings in the isolated database. Card bounds and footer positions stayed unchanged at desktop, 390px and 320px widths; evidence scrolled internally. At 320px, normal conversation scrolling brought the footer directly above the composer without scrolling the page body. The original fixture was restored afterward. The application's existing database SHA256 remained identical to the baseline throughout verification.

No API field additions were necessary. Severity and calibrated numeric confidence are unavailable from the current engine and are disclosed accordingly. The missing optional backend ZIP fixture, the two pre-existing lint warnings and the Browserslist advisory remain unrelated to the implementation.
