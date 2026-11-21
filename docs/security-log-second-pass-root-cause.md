# Security-log second-pass root cause and verification

Date: 26 October 2026

This continuation diagnoses report **266**, analysis **266**, source message
**257**, using the existing SQLite database in read-only mode, its saved result,
the uploaded file, installed Ollama client/server, and actual local inference.
The application database was not reset. Integration and browser mutations use
temporary or isolated databases.

## Incident evidence and diagnosis

The saved `vpn_access.log` is 126,156 bytes, SHA-256
`473535730f161f2d6eb9f8f6b4ee50e150d6d038a4b29900ddd9962e0244c09d`.
Its scanner inspected all bytes and parsed 389 events, producing 35 canonical
findings across 15 rules. Deterministic scanning completed. One of three model
summaries completed, the next timed out, and the last was skipped after the
model deadline. All 35 findings and the successful interpretation were saved.

The saved receiver budget was 300 seconds. Only 120.985 seconds elapsed;
179.015 seconds remained and `deadline_reached` was false. The controlling
limit was the separate 120-second log-model budget, shared by its queue wait,
summary calls, and transient retries. Each successive HTTP read receives only
the remaining model deadline. There is no additional worker hard timeout
responsible for this saved failure. The frontend's former fixed 200-second
refresh timeout did not cause this incident, but could abort longer valid jobs.

The original requests were **three separate Ollama calls**, repeating the same
aggregate metadata with different eight-finding samples. Each prompt contained
about 6,700 characters. Responses echoed long hexadecimal evidence IDs in JSON,
in addition to prose. `think=False`, static JSON validation and an output cap
already existed; disabling thinking again or increasing every timeout would
not correct the repeated output-generation cost.

The actual saved summary was replayed through the unmodified inference path:

| Replay request | Prompt tokens | Generated tokens | Result | Request wall time |
| --- | ---: | ---: | --- | ---: |
| 1 | 2,105 | 256 | Output-token limit; rejected as incomplete | 38.672 s |
| 2 | 2,039 | 224 | Completed interpretation | 35.703 s |
| 3 | Unavailable | Unavailable | `ReadTimeout`, with 43.375 s left when started | 45.891 s |

The replay completed only **1/3** summaries and failed after **122.531 seconds**.
For its first two requests, generation consumed 35.923 and 32.667 seconds;
prompt evaluation consumed about 0.208 and 0.204 seconds with cached context.
This establishes generation and repeated response overhead as the observed
bottleneck, rather than a raw 126 KiB log being passed to the model or context
window overflow. It also exposed a status bug: an earlier malformed chunk could
hide a later timeout when selecting the overall failure reason.

Ollama reported zero VRAM allocation: this model ran on the CPU. The newly
captured server log also records unavailable supported GPU acceleration. The
application defaults to two analysis workers and one simultaneous model call
per process; the database records **zero other project jobs overlapping the
original incident**. Project-job concurrency is not supported as its cause.
Other applications using Ollama cannot be ruled out from project job records.

There was no retained contemporaneous API console trace for the original
incident, and the pre-existing Ollama `server.log` predates it. Its saved result
does not record the precise original socket exception class or per-call timing.
The observed `ReadTimeout` and output-token exhaustion above are from the real
replay; the ordering of successful/failed chunks differs from the original
snapshot. Those distinctions prevent attributing unsupported details to the
original incident.

## Implemented correction

The default is now one bounded, deduplicated summary with six representative
findings, all available rule aggregates, and source-event excerpts. Short wire
references (`F1`, `F2`, ...) map back to canonical evidence IDs locally. The
model does not spend its output budget reproducing hashes. Raw log text is
still excluded, and omitted examples remain persisted as deterministic
evidence. Explicit multi-chunk configurations remain supported.

| Setting | Current default |
| --- | ---: |
| `OLLAMA_LOG_MAX_CHUNKS` | 1 |
| `OLLAMA_LOG_FINDINGS_PER_CHUNK` | 6 |
| `OLLAMA_LOG_SUMMARY_MAX_CHARS` | 3,800 |
| `OLLAMA_LOG_NUM_PREDICT` | 192 tokens |
| Shared model budget, `OLLAMA_REQUEST_TIMEOUT_SECONDS` | 120 seconds |
| Connection timeout, `OLLAMA_CONNECT_TIMEOUT_SECONDS` | 5 seconds |
| Maximum model queue wait | 30 seconds, within the remaining budget |
| Default receiver budget | 300 seconds, or 600 for priority files |
| Default model concurrency | 1 per process |

No timeout was increased to make the model replay pass. Request-scoped HTTP
timeouts use the remaining shared budget. The authenticated application settings
now expose `analysis_request_timeout_seconds`: the maximum configured receiver
budget plus a 30-second response margin (630 seconds by default). The frontend
uses that bound instead of the former fixed 200-second cancellation. Its
account-scoped configuration cache expires after 30 seconds.

Each model attempt records chunk index, elapsed time, remaining budget, error
class, sanitized failure stage/reason, and available Ollama token/duration
metrics. Structured logs exclude source text and exception-supplied paths.
Connect/read, model queue, response validation, and shared-deadline failures
remain distinguishable. Timeouts take precedence over earlier chunk-format
errors. Transient transport failures retry at most once within the same budget;
read timeouts, invalid output and a missing model are not retried automatically.
Health/capability clients now close their connections as well.

The optimized replay completed **1/1** summaries in **38.156 seconds**, with a
3,946-character prompt, 1,136 prompt tokens and 99 generated tokens. It included
a 6.980-second model load and 15.913-second prompt evaluation. These are actual
local observations with different cache/load states, not a controlled throughput
benchmark or a detection-accuracy claim.

## Evidence semantics and outcome

The old `direct_deterministic_support` flag required the final outcome to equal
`Threat Detected`. That outcome gate explains its false value alongside 35
findings: it did not indicate lost evidence. The corrected version defines
direct support as canonical deterministic observations being present and records
the support scope separately. Model interpretations are excluded.

For report 266, applying the current read-response policy yields:

| Criterion | Value |
| --- | --- |
| `direct_deterministic_support` | true |
| `direct_finding_count` | 35, deduplicated by canonical ID |
| `deterministic_support_scope` | `recorded_log_activity` |
| `threat_assessment_supported` | false |
| `threat_supporting_finding_count` | 0 |
| `independent_source_count` | 1 |
| `independent_cross_source_corroboration` | false |
| `cross_source_match_count` | 0 |
| Highest supported rule severity | Medium |

One uploaded file remains one source, regardless of event count, multiple
parsers, or overlapping rule matches. Raw correlations remain available as
`cross_evidence_match_count`, but cannot become cross-source matches with only
one artifact. Gateway-recorded High/Critical severity is separate from the
configured rule's supported severity and the final threat risk.

The final outcome remains `Unable to Determine` for log observations alone,
even after successful model interpretation. Recorded events do not independently
prove compromise or malicious attachment behavior. No confidence percentage is
invented. A separate evidence-backed sender-caption threat retains the existing
deterministic outcome mapping. Existing read normalization applies the corrected
criteria without rewriting historical IDs or saved snapshots.

## Retry, persistence and UI

Chat cards and full reports expose **Retry Analysis**. They invoke the existing
authenticated message refresh endpoint, poll actual progress, and reload the
same permanent report. Repeated retries update one analysis/report, preserving
its expiry and canonical evidence IDs. The UI handles a partial result or failed
refresh attempt as incomplete, rather than reporting success.

An unexpected force-refresh exception previously overwrote the saved result with
an empty failure placeholder. It now preserves the prior snapshot and returns a
separate sanitized `refresh_attempt` error. The persistent job records the failed
attempt durably. Ordinary later-request failures retain earlier successful
interpretations in the final saved result. Intermediate chunks are not separate
database checkpoints: a process crash before final persistence can still lose
the in-flight interpretation. The default one-request plan avoids unnecessary
later chunks, and this limitation is not presented as crash-safe checkpointing.

The existing animated card now shows deterministic status, local interpretation
status, unique findings, parsed and per-event counts, supported severity,
cross-source corroboration and the actual limitation. Terminal results have no
loading spinner. Log cards grow with the additional content so summary, notice,
evidence and actions do not overlap. Other card layouts retain their existing
structure. A completed summary is labeled `Complete (summary only)`.

## Changed implementation files

| Area | Files |
| --- | --- |
| Compact prompts, short references, telemetry, bounded inference and client cleanup | `ai_engine/llm_processor.py` |
| Canonical evidence/support scope and corroboration accounting | `ai_engine/confidence.py` |
| Retry snapshot preservation, progress completion and timeout configuration | `backend/main.py` |
| Shared result summary and presentation | `frontend/src/utils/analysisSummary.ts`, `frontend/src/components/analysis/AnalysisStatusSummary.tsx`, `frontend/src/components/analysis/analysis-status-summary.css` |
| Chat card, status animation, responsive sizing and retry result handling | `frontend/src/components/chat/SecurityResultCard.tsx`, `frontend/src/components/chat/security-result-card.css`, `frontend/src/pages/Chats.tsx` |
| Report retry and report reconciliation | `frontend/src/components/reports/ReportDetails.tsx`, `frontend/src/pages/Reports.tsx`, `frontend/src/services/reportAnalysisService.ts` |
| API mapping, timeout lookup and types | `frontend/src/services/chatService.ts`, `frontend/src/types/index.ts` |
| Backend regressions | `backend/tests/test_log_llm.py`, `backend/tests/test_log_analysis_end_to_end.py`, `backend/tests/test_confidence_assessment.py`, `backend/tests/test_settings.py` |
| Frontend regressions and test command | `frontend/tests/analysis-summary.test.mjs`, `frontend/tests/analysis-refresh.test.mjs`, `frontend/tests/analysis-progress.test.mjs`, `frontend/package.json` |

## Actual verification results

| Check | Result |
| --- | --- |
| Full backend suite | 310 ran in 171.291 seconds: **307 passed, 3 optional checks skipped**, zero failures. Covers existing file formats, report history, retention, ownership and refresh behavior. |
| Real local-model upload/pipeline/persistence test | **1 passed in 39.515 seconds** against the final source, using the actual VPN file and Qwen3 4B, with a temporary database and uploads. The earlier run also passed in 36.797 seconds. |
| Frontend `npm test` | **130 passed** across ten scripts. Includes real service orchestration, correct report/message identity, cancellation, canonical deduplication and model-failure separation. |
| TypeScript | Passed. |
| ESLint | Zero errors; two existing Fast Refresh warnings in AuthContext and ToastContext. |
| Production build | Passed after the final responsive correction. Windows sandboxed esbuild initially returned `spawn EPERM`; the approved scoped build outside that sandbox succeeded. |
| Chrome/API integration | **25 checks passed**, zero uncaught runtime exceptions. Actual React/FastAPI/SQLite flow with a controlled model adapter, success/timeout/unexpected failure, repeated retries, stable identity/expiry/evidence, reload, chat/report buttons and responsive geometry at 320/768/1280 pixels. |
| Visual inspection | Report and chat summary/action screenshots inspected; the discovered fixed-grid overlap was corrected and geometry checks added. |

The first full backend attempt found a stale exact-response test expectation for
the newly exposed timeout setting; its expected contract was updated and the
full suite then passed. Early frontend checks found a test-loader relative-import
limitation after the report service extraction; the loader now resolves those
real modules. Early browser startup was blocked by Windows process permissions;
isolated Vite/Chrome launches passed after scoped execution approval. These
initial failures are retained in the local verification logs rather than counted
as successful checks.

The three full-suite skips are the optional original ZIP, optional original VPN
fixture, and opt-in live model case. The live case was explicitly enabled and
passed separately using `SECURECHAT_RUN_LIVE_LOG_MODEL=1` with
`SECURECHAT_VPN_LOG_FIXTURE` pointing to the actual upload. A warning from an
unclosed health client in that run led to the connection-cleanup correction;
the final real-model rerun passed without that resource warning.

Ignored artifacts are under `.validation-security-log`: `baseline-model-results.json`,
`optimized-model-results.json`, `live-integration-tests.log`,
`backend-second-pass-final-tests.log`, `frontend-second-pass-final-tests.log`,
`build-second-pass-final.log`, `browser-results.json`, and screenshots. Model
replay results contain timing/count metadata, not the raw log. Browser mutations
use a separate database; the normal report 266 is not overwritten by validation.
The verified isolated API, Vite and Chrome process trees were stopped; ports
8010, 5180 and 9230 were confirmed closed. The local Ollama service remains
available for the normal application.

Restart the normal backend and reload the frontend to use the changes. Retry
report 266 through its new action to replace its saved optional interpretation.
The existing report expiry and identity remain subject to the existing retention
policy. Live timings depend on model load, CPU demand and any other Ollama users;
successful inference does not measure threat-detection accuracy.

## Continuation checkpoint, 26 October 2026

A later read-only check of the normal database confirmed that the retry above
had already completed at 14:09:50 on 26 October. Report 266, analysis 266 and
source message 257 retain their identities. The report and analysis snapshots
match exactly: 35 unique findings, 389 parsed events, completed deterministic
scanning and verified model interpretation. One of one summary requests
completed, with six supplied findings reviewed and no failed or skipped chunks.
The persistent job is completed at 100%. The outcome remains `Unable to
Determine`; successful interpretation does not establish compromise or safety.
No additional retry was performed during this continuation.

The normal backend and frontend were stopped when this continuation began.
Both were started from the current source, at `http://127.0.0.1:8000` and
`http://127.0.0.1:5173`. The backend health endpoint returned healthy with a
connected database and available Qwen3 4B model. Frontend smoke checks confirmed
that Vite serves the app, uses the normal backend URL, and serves both chat and
report retry controls. Vite initially encountered the same Windows sandbox
`spawn EPERM` restriction described above; its scoped launch outside that
sandbox succeeded. Launch logs and process IDs are saved under the ignored
`.validation-security-log/resumed-*` artifacts. The earlier full-suite and
browser results above were not rerun during this operational continuation.
