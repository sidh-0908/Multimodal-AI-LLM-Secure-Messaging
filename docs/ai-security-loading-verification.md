# AI security loading implementation and verification

The receiver now sees a separate neon workflow dashboard only while the backend reports a running analysis job for that incoming unknown-sender message. Completion or failure removes the dashboard and renders the existing result card. A queued job uses the existing queue notice; an unconfirmed retry uses a short request status without claiming analysis has started.

## Files

Created:

- `frontend/src/components/chat/AISecurityLoading.tsx`
- `frontend/src/components/chat/ai-security-loading.css`
- `frontend/tests/ai-security-loading-lifecycle.test.mjs`
- `backend/tests/test_receiver_loading_lifecycle.py`
- `.validation-ai-loading/` isolated browser harness, baseline hashes, screenshots, and results
- `.validation-ai-loading-compact/` browser harness using the actual chat page, sidebar, composer, controlled API responses, and WebSocket events
- This verification document

Modified:

- `frontend/src/components/chat/MessageBubble.tsx`: select the independent running, queued, request, and completed/failed states; reject unrelated jobs and outgoing/saved-contact messages.
- `frontend/src/pages/Chats.tsx`: mark running analyses for centered scroll gutters, and apply loading-tail layout only when the latest visible incoming message has a running job.
- `frontend/src/chat-workspace.css`: center the running panel in its own full-width slot, set the message/panel gap, and retain the bottom-anchored composer.
- `frontend/src/components/chat/AnalysisJobStatusNotice.tsx`: add the queued message notice without a running animation.
- `frontend/package.json`: include the loading lifecycle regressions in `npm test`.
- `backend/main.py`: keep the report-persistence stage pending until a save begins, running during the save, and completed only after successful persistence. Failed writes terminate the job with failure.

No dependencies or APIs were added. The existing result card, its stylesheet, report generation, and report storage format remain unchanged.

## Trigger and real progress

The existing send transaction checks the receiver's saved contacts and analysis preferences, then atomically creates a receiver-specific job for an eligible unknown sender. Merely opening a completed conversation does not enqueue another analysis. Existing request idempotency prevents duplicate sends from producing duplicate jobs.

The chat reads `/chats/{chat_id}/analysis-jobs`. Existing receiver-only `analysis.updated` WebSocket invalidations and polling refresh those persisted snapshots. The chat maps jobs by message ID; `MessageBubble` additionally checks the job's message ID and receiver eligibility before displaying it. `AISecurityLoading` accepts only `status: running`.

All seven stage statuses come from actual pipeline callbacks. The dashboard derives its percentage from completed stage states instead of elapsed time, random values, or a model completion estimate. Four completed stages produce 57%. Text/URL messages without an attachment retain the backend's honest **Skipped** file stage, so they show three completed stages and 43% when the model begins. Waiting, warning, failed, skipped, and unavailable stages retain their actual statuses. Missing stage data produces an indeterminate bar without an invented percentage.

The running dashboard is replaced by the existing result-card JSX when the job becomes terminal. The result-card wrapper, dimensions, layout, actions, confidence presentation, and evidence rendering are preserved.

## Compact chat layout, 14 November 2026

The current dashboard is capped at 930px wide and measures 930 × 339px in the 1688 × 930px desktop fixture. It occupies a full-width sibling slot after its message group, so the message bubble's width does not constrain the dashboard. The desktop message-to-panel gap is 55px. At the bottom of the timeline, the panel ends 40px above the textbox (25px above the composer border plus 15px of composer padding).

Only a running job on the latest visible message enables the bottom-aligned timeline and loading-tail spacing. Earlier messages retain chronological order and separate message-specific panels. Completion and failure remove that layout state and restore the existing result wrapper. The composer remains at the bottom of the chat pane.

While any eligible analysis is running, symmetric scrollbar gutters keep panels centered in the chat pane even when loaded image previews or long history require scrolling. This corrects the 5px desktop offset exposed by the loaded-image fixture. Terminal and ordinary conversations retain their existing scrollbar layout.

The panel uses three stage columns at full width, two below an 860px panel width, and one below 580px. It can grow vertically to keep labels readable. Mobile uses a 32px message-to-panel gap and 18px of timeline bottom padding; the message history scrolls to expose the whole panel while the composer stays visible. The earlier standalone 1932px reference rendering is historical evidence, not the current layout size.

## Ten requested scenarios

| Scenario | Result | Verification scope |
| --- | --- | --- |
| 1. Unknown text message | Pass | Actual send API, persisted receiver job, running pipeline snapshot, completed saved report; frontend selects the dashboard. |
| 2. Unknown URL message | Pass | Actual send API and URL pipeline path; frontend selects the message-specific dashboard. |
| 3. Unknown image | Pass | PNG upload/send API, real file parser and pipeline progress; controlled OCR text and model inference. |
| 4. Unknown supported document | Pass | DOCX upload/send API, actual document extraction and progress; controlled model inference. |
| 5. Analysis completes | Pass | Job remains running through report persistence, becomes terminal after save, dashboard disappears, existing result markup/report link appears. Also verified in Chrome. |
| 6. Saved contact | Pass | Saved-contact send creates no analysis job; frontend and Chrome show no dashboard. |
| 7. Normal conversation | Pass | Saved-contact send/reply creates no jobs or model calls; frontend rejects normal/outgoing messages. |
| 8. Analysis fails | Pass | Controlled pipeline exception and failed report write stop running stages; frontend and Chrome remove the dashboard and render the existing failure presentation. |
| 9. Two nearby unknown messages | Pass | Concurrent backend jobs retain distinct progress and saved reports; frontend keeps running/terminal states separate and ignores mismatched message IDs. |
| 10. Reopen completed chat | Pass | Read-only message/progress requests preserve completed jobs and report count; frontend displays the saved result without a dashboard. |

These are automated integration, rendering, and browser checks. Backend integration tests use temporary databases/files and controlled local-model responses; they do not benchmark a live LLM. OCR is controlled for the image scenario. Chrome uses isolated synthetic jobs and intercepted API/WebSocket responses to verify the real React components without contacting the application backend or a model.

## Validation results

- Full `npm test`: 192 tests passed, including 12 frontend loading regressions; rerun after the scrollbar centering fix.
- `npm run typecheck`: passed.
- `npm run build`: passed.
- `npm run lint`: no errors; two existing Fast Refresh warnings in `AuthContext.tsx` and `ToastContext.tsx`.
- Initial implementation: `python -m unittest backend.tests.test_receiver_loading_lifecycle -v` passed 10 backend lifecycle regressions.
- Initial implementation: existing backend progress metrics, refresh, and seven selected chat lifecycle regressions passed 26 tests, 36 backend tests total. Existing module commands include `python -m unittest backend.tests.test_analysis_progress_metrics backend.tests.test_analysis_refresh`. The compact follow-up changes frontend layout and browser fixtures only; these backend results were not rerun for it.
- Initial standalone harness: `node .validation-ai-loading/browser_verify.mjs` passed 26 browser checks before the compact layout follow-up.
- Current compact harness: `node .validation-ai-loading-compact/browser_verify.mjs` passed all 51 browser checks. No unhandled fixture API requests, real backend/model requests, or uncaught browser exceptions occurred.

The compact harness checks the actual chat layout at viewport widths 1688, 1280, 1024, 768, 390, and 320px, including text, document, loaded image preview, tall attachment, multiple messages, and saved-contact fixtures. It also checks live running-to-terminal updates through the existing WebSocket event path, mobile scroll reachability, reduced motion, and unchanged result geometry. Detailed observations are recorded in [compact browser-results.json](../.validation-ai-loading-compact/browser-results.json).

Current screenshots: [desktop document](../.validation-ai-loading-compact/desktop-file-1688.png), [desktop image](../.validation-ai-loading-compact/desktop-image-1688.png), [390px top](../.validation-ai-loading-compact/responsive-390-top.png), [390px bottom](../.validation-ai-loading-compact/responsive-390-bottom.png), [320px top](../.validation-ai-loading-compact/responsive-320-top.png), [320px bottom](../.validation-ai-loading-compact/responsive-320-bottom.png), [completed result](../.validation-ai-loading-compact/completed-result.png). See the [compact harness instructions](../.validation-ai-loading-compact/README.md) to reproduce.

## Strict result-card preservation

Source and stylesheet hashes recorded before implementation match after implementation:

```text
SecurityResultCard.tsx
4BD9441EDE05B8FF7D446D13B40F4D3A7910BFA315444D1557B913ABEAD8832E

security-result-card.css
55A185184A3AA82913329F38360F655EA29EE5726F628709D3E6ABE3C85F9BB3
```

In Chrome, enabling and disabling the new loading stylesheet leaves the existing result card identical in measured width/height (624 × 526px), font, color, border, background, and padding. The frontend completion test also compares the actual result-card subtree to an independently rendered existing card, normalizing only React's generated accessibility IDs.
