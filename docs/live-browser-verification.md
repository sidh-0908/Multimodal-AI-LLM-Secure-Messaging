# Live browser verification

Verified on 30 October 2026 (Asia/Kolkata).

The unfinished live-browser check is complete. Headless Chrome passed 63 assertions against the real React application and FastAPI service. The complete frontend suite passed 142 tests, with no failures or skips. TypeScript, ESLint and the production build passed. ESLint retains two existing Fast Refresh warnings; Vite retains its existing outdated Browserslist-data notice.

## Defects found and fixed

The supplied ZIP's saved final assessment was `Threat Detected / Medium`, but the main chat card replaced its outcome with the model category `Suspicious`. The card now presents the final outcome and keeps the category separately visible. Its assessment details use the same final label.

Incomplete archives also replaced supported explanations with a generic unsettled-assessment message. Chat, analysis details, report details and exports now retain the saved explanation when the final outcome is `Threat Detected`. Coverage warnings remain visible, and explanations claiming unrestricted safety remain suppressed for incomplete archives.

Report presentation replaced the RAR/7z recommendation `Cannot Determine Safely` with a different action. It now preserves the saved recommendation while continuing to suppress clearance claims for incomplete results.

Two new integrated regressions exercise the production chat adapter, card, report mapper, report details and HTML export. They check positive partial-archive evidence and undetermined archives, including protection against misleading clearance claims.

## Browser coverage and results

- Real UI sign-in, authenticated profile, backend health and all six sidebar destinations.
- Sending through the composer and preserving the sent message after a full reload.
- All three saved archive chat cards, their full-report links, outcomes, risks, recommended actions, rendered canonical findings, incomplete-inspection notices and unscored confidence.
- The ZIP retains 45 canonical findings and its source-linked explanation. RAR/7z remain `Unable to Determine / Undetermined` with `Cannot Determine Safely`.
- Real printable HTML downloads for all three reports retain the partial assessment without a clean preliminary-model label or numeric confidence.
- Chat layouts at 320, 390, 768 and 1280 pixels; report layouts at 320, 768 and 1280 pixels; mobile navigation opens, routes and closes.
- Notification preference persistence through the authenticated settings API and reload, plus Security Center refresh.
- A newly sent incoming message creates visible receiver-owned progress, runs the actual local `qwen3:4b` adapter, and reaches a saved `completed` result with model status `verified`. The benign synthetic message's outcome is `No Threat Detected`. Its result survives navigation and full reload without stale progress.
- Logout clears authentication. The run recorded zero uncaught JavaScript exceptions, console errors or failing browser HTTP responses, and no requests to the production backend port.

## Isolation and evidence

The run used API port 8012, frontend port 5182 and a dedicated Chrome profile. Its fresh database, synthetic users, uploaded placeholders and downloads are under ignored `.validation-live-browser/`. Existing application data was not used for authentication or modified. The production database SHA-256 matched its pre-run value after verification and cleanup.

The archive results were seeded from the earlier actual-model pipeline output in `.validation-archive-files/pipeline-live-model-views.json`. They establish live browser presentation of those saved results; the original archives were not reuploaded or rescanned in this run. Archive attachment bytes in the browser fixture are explicitly synthetic placeholders. The new incoming text analysis used the normal worker and real model without inference or API stubs. RAR/7z member-content inspection remains outside the supported coverage.

Evidence is retained in `.validation-live-browser/`:

| Evidence | Result |
| --- | --- |
| `browser-results-before-fix.json`, `browser-run-before-fix.log`, `zip-card-before-fix.png` | Reproduced the original ZIP-card outcome mismatch |
| `browser-results.json`, `browser-run-final.log`, `browser-final-exit-code.txt` | 63 browser assertions passed; exit code 0 |
| `frontend-tests.log`, `frontend-tests-exit-code.txt` | 142 tests passed; exit code 0 |
| `frontend-typecheck.log`, `frontend-lint.log`, `frontend-build.log` and corresponding exit-code files | All exit code 0 |
| `report-*-320.png`, `report-*-1280.png`, `chat-*.png` | Desktop and mobile screenshots |
| `analysis-running.png`, `analysis-terminal.png` | Fresh real-model receiver-job states |
| `downloads/` | Actual browser-generated printable report downloads |
| `verification-summary.json`, `cleanup-final-processes.json` | Final check results, unchanged production database and completed temporary-process cleanup |

The sandbox initially prevented Vite/esbuild and Chrome worker startup. Their approved retry succeeded. The temporary services and local model process started for this verification were stopped afterward; their ports were confirmed closed.
