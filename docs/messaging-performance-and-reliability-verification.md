# Messaging performance and reliability verification

Initially verified on November 3, 2026, in the requested order: message delivery, chat/section loading, then refresh and database behavior. The loading investigation continued on November 4 with repeated measurements and a development dependency optimization fix. The original measurements, including slower observations, remain below; the loading follow-up reports the new development comparison and production measurements separately.

## Root causes and changes

| Cause | Implemented behavior |
| --- | --- |
| Delivery waited for repeated message polling. Independent components also polled chat lists, health, and report state. | One shared authenticated WebSocket delivers committed changes. Reconnect and browser visibility changes recover persisted snapshots; slower polling remains available when disconnected. |
| Conversations fetched and rendered their complete history. Message retrieval opened another database connection for many incoming rows. | Open the latest 50 messages, load older pages on scroll, and fetch new messages using durable ID cursors. SQL joins and indexed subqueries replace repeated per-message reads; the measured reader uses two connections. Legacy unpaginated API calls remain supported. |
| Multiple components fetched the same account data, and section changes discarded useful snapshots. | Share pending requests and cache small account-scoped snapshots. Invalidations use revisions so an older response cannot refill an invalidated cache. Aborting one consumer does not cancel another component's shared request. |
| A random default signing key invalidated logins on backend restart. Old-account failures could affect a newly signed-in account. | Reuse a private local signing-key file unless an explicit environment key overrides it. Authentication restoration remains gated; a 401 from an older token cannot log out the current account. |
| Read/write contention and query-plan choices could slow message retrieval and previews. | Enable SQLite WAL at initialization, retain foreign keys, use a bounded busy timeout, and add cursor/analysis/report indexes. Timestamp preview subqueries explicitly select their chronological index so the new ID index cannot introduce a per-preview sort. |
| The installed plain Uvicorn environment lacked a WebSocket transport. | Declare and verify `wsproto`; the real Uvicorn transport is covered by an HTTP-to-WebSocket regression. |
| A zero delta cursor was rejected, although empty conversations and the first message use it. | Accept `after_message_id=0`; older-message cursors remain positive and bounded. |
| A transient synchronization error discarded pending job/status/result refreshes. | Preserve the claimed batch and restore its flags and analysis IDs on failure, including events arriving while a request is in flight. Retry without requiring another socket event. |
| A response fetched before clearing a conversation could arrive after the clear. | Fence live and older-page application with the chat and snapshot revision, check again inside the state updater, and cancel older-page requests on clear/remove. |
| Contact trust changes could leave summary caches stale while report notifications were disabled. | A global data-sync subscriber invalidates contacts, Security Center, and report snapshots independently of optional notifications. |

The existing persistent `analysis_jobs` worker remains responsible for security analysis. Ordinary message snapshots perform no analysis and schedule no analysis. The socket carries small invalidations, not large evidence payloads; completed results and reports are read from the database. Real Qwen inference was tested while ordinary messages continued to send and arrive.

## Files changed for this performance work

The repository already contained substantial uncommitted work. This inventory is scoped to the performance implementation and continuation, rather than all changes relative to the initial Git commit.

| Backend file | Purpose |
| --- | --- |
| `backend/main.py` | Socket route and committed-change publication; joined message reads, pagination/deltas/search, bounded job snapshots, preview query plans. |
| `backend/realtime.py` | Account-scoped subscriptions, first-frame authentication, bounded queues, heartbeats, cleanup, and resync on overflow. |
| `backend/database.py` | WAL and additive indexes used by message, analysis, and report queries. |
| `backend/auth.py` | Reusable local signing key and common HTTP/socket principal validation. |
| `backend/requirements.txt` | WebSocket transport dependency. |

| Frontend files | Purpose |
| --- | --- |
| `frontend/src/App.tsx` | Lazy section loading and code splitting. |
| `frontend/vite.config.ts` | Restore normal icon-library dependency optimization for development loading; added during the November 4 continuation. |
| `frontend/src/pages/Chats.tsx` | Recent/older/delta loading, committed sends merged by ID, push synchronization, failure retry, stale-response protection, server-backed historical search. |
| `frontend/src/pages/Contacts.tsx`, `Reports.tsx`, `SecurityCenter.tsx` | Reuse valid snapshots and coordinate refreshes and cancellation. |
| `frontend/src/context/ChatUnreadContext.tsx` | Shared connection ownership and event-driven unread refresh. |
| `frontend/src/components/SecurityReportNotifications.tsx` | Event-driven report notification checks with disconnected recovery. |
| `frontend/src/components/SectionDataSync.tsx` | Global contact/report/summary invalidation, including when notifications are off. |
| `frontend/src/services/realtimeService.ts` | Shared authenticated socket, reconnect/backoff, heartbeat, stale-connection fencing. |
| `frontend/src/services/chatService.ts` | Shared reads, bounded snapshots, cursor requests, read-watermark coalescing, cache invalidation. |
| `frontend/src/services/contactService.ts`, `reportService.ts`, `sharedRequest.ts` | Account-scoped bounded caches and shared request lifetimes. |
| `frontend/src/services/api.ts` | Deadline/cancellation through response-body consumption; token-aware expired-session handling. |
| `frontend/src/utils/messageTimeline.ts` | Merge pages and confirmed sends without duplicates, preserving chronological order. |
| `frontend/src/utils/messageSynchronization.ts` | Retain retry work and validate response identities. |
| `frontend/package.json` | Include the realtime and synchronization regression suites. |

Regression coverage was added or updated in `backend/tests/test_messaging_performance.py`, `test_api_security_boundaries.py`, `test_messaging_workspace.py`, and frontend `realtime-messaging.test.mjs`, `message-synchronization.test.mjs`, `analysis-progress.test.mjs`, and `security-notifications.test.mjs`. Reproducible local checks are in `tools/performance/`. Setup instructions are updated in `docs/setup.md`; private test artifacts are excluded in `.gitignore`.

## Database and UI preservation

The changes use additive startup migrations. No application database was deleted or recreated. Tests and benchmarks used disposable bootstrap databases or the synthetic database under `.validation-performance/`.

The application database SHA256 before and after verification is identical:

```text
076bd9f89e3835232f6fbe2359109d25a0630195dcb3289248fd78a6939b5d90
```

Database startup applies the new indexes and WAL mode when the updated backend is run. Existing chronological, uniqueness, contact, retention, and foreign-key relationships remain in place. Important access paths include `(chat_id, message_id)`, `(chat_id, sent_at, message_id)`, recipient/message/latest-analysis, and recipient/analysis/report lookup. Query-plan regressions check the actual preview SQL and the cursor query.

All **12 CSS files** copied in the performance baseline are byte-for-byte unchanged. The 1440-pixel before/after chat screenshots were also inspected: navigation, header, conversation, message bubbles, and composer retain their layout. Scrollbar range and unread/health state can differ because only recent messages are initially mounted and read status is saved promptly.

The AI engine source is unchanged relative to the pre-performance snapshot.

## Dependencies

Added runtime requirement: **`wsproto>=1.3.2,<2`**, installed version **1.3.2**. It supplies the missing WebSocket transport in the backend environment. No frontend runtime dependency was added or removed. Existing FastAPI, SQLite, React, Vite, and local Ollama architecture is retained.

## Measured before and after

The isolated workload contains 33 users, 31 conversations, 3,600 initial messages, 600 historical messages in the selected conversation, and 200 synthetic reports. These are benchmark records, not simulated message delivery. Delivery probes use real authenticated HTTP, WebSockets, and Chrome. Qwen verification below uses the actual local model.

API and query rows are medians of ten samples; send/receive rows are medians of five. Startup/navigation are single observations. Chrome's condition checks poll every 150 ms, so browser delivery measurements include that observation granularity. The final browser run overlapped CPU work from the offline backend suite. These local development observations are not production percentile guarantees.

| Operation | Before | Final after |
| --- | ---: | ---: |
| Browser message receipt after HTTP commit | 3,417.31 ms | **178.82 ms** |
| Message send HTTP response | 23.38 ms | 24.86 ms |
| Recent-message HTTP snapshot | 463.99 ms | **22.64 ms** |
| Legacy full-history HTTP snapshot | 444.00 ms | 76.67 ms |
| Direct recent-message reader | 389.53 ms | **16.05 ms** |
| Reader database connections | 307 | **2** |
| Initially returned/rendered rows | Full history; 605 after probes | **50** |
| Cursor SQL alone | 0.252 ms | 0.161 ms |
| Idle API requests over 11 seconds | 24 | **0** |
| Chats API | 12.50 ms | 16.71 ms |
| Reports API | 19.05 ms | 26.28 ms |
| Security Center API | 30.99 ms | 38.07 ms |
| Contacts API | 6.18 ms | 12.00 ms |
| Cold login-page render | 7,311.20 ms | 9,970.01 ms |
| Login to Chats shell | 583.28 ms | 724.42 ms |
| Full document navigation into the 600-message conversation | 1,886.59 ms | 2,579.97 ms |

The last row includes a full browser document load; it does not isolate an in-app conversation click. Backend paging is much faster, but this cold document-load observation did not improve. Message sending was already fast at baseline and remains similar. The small section APIs did not show a latency improvement; their reduced duplicate/idle request load is the demonstrated benefit.

| Section browser navigation | First before | First after | Return before | Return after |
| --- | ---: | ---: | ---: | ---: |
| Contacts | 242.66 ms | 406.56 ms | 195.46 ms | 173.07 ms |
| Security Center | 247.44 ms | 387.82 ms | 166.58 ms | 184.73 ms |
| Reports | 365.46 ms | 588.33 ms | 11.69 ms | 350.28 ms |
| Settings | 344.69 ms | 493.68 ms | 183.76 ms | 183.88 ms |
| Unknown Senders | 221.45 ms | 255.71 ms | 18.38 ms | 281.02 ms |
| Chats | 80.68 ms | 130.16 ms | 18.53 ms | 115.84 ms |

These single navigation observations do not establish a general section-rendering speedup. The earlier post-change run is preserved separately in `.validation-performance/after/`; the table above consistently uses the final run rather than selecting the fastest run for each row.

## Automated and live verification

| Check | Final result |
| --- | --- |
| Complete backend discovery | **491 run: 479 passed, 12 skipped, 0 failures/errors**. Test runtime 282.576 seconds. |
| Backend mode | Isolated bootstrap database, `OLLAMA_HOST=http://127.0.0.1:1` for offline/failure-path regression. Real inference was verified separately below. |
| Focused API/preview/realtime tests | **27 passed**. Includes actual Uvicorn transport, rejected socket credentials, zero delta cursor, timestamp ordering, cleared history, and ownership. |
| Frontend complete test command | **176/176 passed**, 13 test files. |
| Frontend typecheck, lint, production build | Passed. Two existing Fast Refresh lint warnings and an outdated Browserslist data notice remain. |
| Browser measurement run | Passed: all sections, authenticated refresh, unique ordered IDs, and five real deliveries. No captured JavaScript runtime exceptions. |
| Real delivery/model reliability | **24/24 passed**. |
| Failure/late-response recovery | **9/9 passed**. |
| Whitespace verification | `git diff --check` passed; Git reported existing LF/CRLF conversion notices. |

The twelve backend skips are the already-optional original archive/document/log fixtures and an opt-in live-log test. Their exact reasons are retained in `current-backend-summary.json`. The offline full suite does not claim to run real inference in every parser test.

The 24 live reliability checks cover:

- Invalid socket authentication, two authenticated participants, and an unrelated account receiving no message events.
- Twenty concurrent committed sends, each delivered once to its participants.
- Older-history loading, chronological order, offline persistence, and reconnect catch-up without refresh.
- Incoming messages while navigating, unread badges and read receipts, actual browser sending, and logout.
- An unknown sender's actual attachment upload, persistent background Qwen stage, verified completed analysis, and independently saved report.
- Five ordinary sends and receives during Qwen inference: **17.15–41.86 ms** send responses and **187.31–212.94 ms** browser receipt; attachment commit **35.59 ms**.

The nine recovery checks use one deliberately injected HTTP 503 and one delayed **actual successful** older-history response. The status failure appears as an alert, retries successfully with the socket still connected, and clears its error without a refresh. Clearing the isolated conversation while the older response is held cannot restore cleared rows. A zero-cursor read accepts the empty conversation, and its next real message appears immediately. No fake successful API response or simulated delivered message is used.

During continuation, the initially recorded failures were resolved: an HTTP-only test assumed every route had `.methods`; a preview-plan regression selected the cursor index; obsolete frontend source assertions expected removed polling variables; and esbuild subprocess launch was denied by the execution sandbox. The production build passed when run with the approved subprocess permission. The new zero-cursor, retry-work, and stale-response regressions were then fixed and verified.

## Evidence and reproduction

Local artifacts are kept under the Git-ignored `.validation-performance/` directory because browser profiles and session records are private test data:

- `final-comparison.json`: all measurements, source/style comparison, installed versions, and database hash.
- `before-source/.bench/measurements.json`, `query-before.json`: captured pre-change evidence.
- `final/measurements.json`, `current-query.json`: final measurements and query plans.
- `current-backend-summary.json`, `current-backend-full.log`: successful full backend run and exact skips.
- `final-frontend-summary.json`, `final-frontend-*.log`: frontend totals and checks.
- `final/reliability-results.json`, `final/recovery-results.json`: actual-model/delivery and injected-failure recovery results.
- `before-source/.bench/chat-1440.png`, `final/chat-1440.png`: inspected screenshots.
- `quiet-final/measurements.json`: the additional development run captured after the original report; now included as supplementary evidence by the summarizer.
- `continuation-dev-before/icon-loading.json`, `continuation-dev-after/icon-loading.json`: repeated development login measurements for the icon dependency configuration, with separate warmup samples and captured console logs.
- `continuation-production/loading-profile.json`: five repeated production loading/navigation rounds, including resources, API errors, and runtime errors.

`tools/performance/seed.py` refuses to replace an existing benchmark database. `services.ps1` launches hidden local helpers and records their identities; `measure.mjs`, `query_benchmark.py`, `reliability.mjs`, and `recovery.mjs` run against those isolated services. `summarize.py` compiles the captured measurements without rerunning them. See `docs/setup.md` for normal application startup.

## Loading follow-up: November 4, 2026

The unreported `quiet-final` development run was complete: eight checks passed with no captured runtime exceptions. Its single login load was 6,275.57 ms and conversation document load was 1,975.75 ms. These observations are now preserved separately in `final-comparison.json`; they do not replace the original comparison or establish a repeated speedup.

The concrete development bottleneck was `optimizeDeps.exclude: ['lucide-react']` in Vite configuration. This made the browser fetch the icon library through a large ESM graph. Removing that exclusion lets Vite bundle the dependency through its normal optimizer. No application component, CSS, backend, database schema, or AI engine changed during this continuation.

The matched comparison below uses the same local development server and browser. Each configuration had one excluded warmup followed by five login document loads, with the browser HTTP cache disabled and cleared for each load. Vite's server transforms and the OS cache were warm; these figures do not measure starting a fresh development server. The optimizer rebuild is included in the separately retained warmup, not the medians. The resource timing buffer was enlarged to retain the full dependency graph.

| Development login measurement | Before | After |
| --- | ---: | ---: |
| Median rendered login, five loads | 2,365.92 ms | **371.63 ms** |
| Median document/resource requests | 1,618 | **83** |
| Median icon-library resource requests | 1,537 | **1** |
| Median decoded resource bytes | 11,032,945 | 4,622,470 |
| Captured runtime exceptions | 0 | 0 |

This is an approximately **84% reduction** in observed login duration under these development conditions. Resource sizes include development transforms and source maps; they are not production download sizes. DOM readiness checks poll every 150 ms, so durations include observation granularity.

Production loading was checked independently using a newly built artifact served by Vite preview, with its API URL pointing to the isolated synthetic database. The existing `frontend/dist` and application database were preserved. Five complete rounds passed: login, authenticated conversation, and first/return navigation to six sections, for **70 successful samples**. Section checks require populated data or completed settings state, rather than only a page wrapper. No application API HTTP errors or runtime exceptions were captured.

| Production operation | Median of five rounds |
| --- | ---: |
| Uncached login document | 200.49 ms |
| Uncached authenticated conversation document | 366.78 ms |
| Contacts, first / return | 173.22 / 8.66 ms |
| Security Center, first / return | 164.26 / 10.91 ms |
| Reports, first / return | 188.52 / 189.11 ms |
| Settings, first / return | 177.45 / 199.50 ms |
| Unknown Senders, first / return | 32.50 / 21.35 ms |
| Chats, first / return | 69.55 / 60.48 ms |

The login document loaded one production JavaScript resource: 121,475 encoded bytes and 401,587 decoded bytes. In-app transitions reuse loaded modules and account snapshots while browser HTTP caching remains disabled. These production observations establish a current local baseline; no matched pre-change production profile was captured, so they are not a production speedup claim.

The continuation also passed all **176 frontend tests**, typecheck, lint, and production build. The two existing Fast Refresh lint warnings and outdated Browserslist notice remain. Backend source was unchanged, so the earlier backend verification above was retained rather than rerun. The summarizer confirms the application database hash, all twelve baseline CSS files, and AI engine remain unchanged. The sandbox required subprocess permission for esbuild and Chrome; the production run completed after those local helpers were relaunched with that permission.

To reproduce production profiling, seed a fresh artifact directory with `seed.py`, build into that directory with the matching API URL, then launch `services.ps1 -FrontendMode preview -FrontendBuildDirectory <build-path>` using matching API/frontend/Chrome ports. Run `profile_loading.mjs` with `--artifacts`, `--origin`, `--api`, `--chrome`, and `--runs=5`; its output is `loading-profile.json`. Paths supplied to `FrontendBuildDirectory` resolve relative to `frontend`, or may be absolute. The profiler also works against development mode and records first-round samples separately to expose warming effects. Private benchmark credentials are not written by the profiler.

## Remaining limits and startup

- The original single development observations remain variable. The follow-up demonstrates faster development dependency loading under matched warm-server conditions and adds repeated production measurements; it does not establish universal startup/navigation improvements or production percentiles.
- The notification hub is process-local, matching the existing local SQLite deployment. Run one backend process; multiple API workers need a shared notification broker. Persisted HTTP recovery remains the source of truth after disconnects.
- Legacy unpaginated callers can still request large histories for compatibility. The application's chat view always requests bounded pages. Literal historical search remains scoped to one conversation and can scan that conversation's text.
- The optional fixture cases above were not executed. This local synthetic workload does not establish behavior at arbitrary production scale.
- Restart the backend after installing its updated requirements to load the transport, additive indexes, and signing-key behavior. The current environment already has `wsproto` installed. Keep an explicitly supplied signing key stable across restarts; tokens signed by an older ephemeral key still require a new login.
