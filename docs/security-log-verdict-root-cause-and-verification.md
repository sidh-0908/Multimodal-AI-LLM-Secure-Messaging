# VPN security-log verdict: root cause and verification

Continuation date: 27 October 2026. Implementation and initial regression logs are from 26 October 2026.

The correction gives source-linked attack alerts a deterministic assessment of **reported log activity**. A successful optional model summary is no longer required to recognize those alerts. The existing chat, report, refresh APIs, database schema, permanent identifiers and report-retention contract remain in use. This does not establish that an account was compromised or that the uploaded attachment is malicious.

## Incident and previous faulty conditions

The incident is report **266**, analysis **266**, source message **257**, uploaded as `vpn_access.log`. The inspected upload is 126,156 bytes with SHA-256 `473535730f161f2d6eb9f8f6b4ee50e150d6d038a4b29900ddd9962e0244c09d`. Earlier saved results contained 389 parsed events and 35 canonical findings. Deterministic scanning had completed, so the missing final threat support was not evidence loss or an unscanned suffix.

Three separate conditions explained the misleading result:

1. **The final mapping used the model category/risk without assessing the structured log findings.** The earlier `create_threat_assessment(category, risk, status)` had no log/evidence arguments. The approved-outcome mapper could return `Threat Detected` only for a nonempty category other than `Unknown`/`No Threat Detected`, paired with `Medium`, `High` or `Critical`. The bounded log-summary model deliberately returned `Unknown`/`Unknown`: interpreting a gateway export does not verify malicious attachment behavior. That pair reached the mapper's `Unable to Determine` fallback even after a successful summary. Model completion and deterministic attack support had been conflated.
2. **The confidence policy treated every recorded-log observation as ineligible threat support.** Its previous formula was `max(0, finding_count - log_finding_count)` only when the final outcome was `Threat Detected`, otherwise zero. It correctly distinguished deterministic observations from independent proof of compromise, but excluded contextual attack alerts together with geographic anomalies and routine correlations. Thus 35 direct observations could coexist with zero threat-supporting findings. The missing distinction was support for *reported attack activity* versus independently confirmed compromise.
3. **Recorded severity and rule severity were different fields without a contextual severity mapping.** Earlier recorded alerts used the generic `Medium` rule severity, while their gateway-provided `recorded_severity` could be `HIGH` or `CRITICAL`. The displayed highest rule severity was therefore `Medium`. The correction maps recognized attack rules to configured severity and displays the gateway label separately. A `CRITICAL` keepalive still cannot manufacture attack support.

The before-change failures are retained in `.validation-security-log/verdict-regression-before.log`: supported synthetic alerts, the original-file fixture and a repeated-refresh case returned `Unable to Determine` where `Threat Detected` was required. The same run showed absent log-specific explanations for legitimate or insufficient-context cases. `.validation-security-log/confidence-regression-before.log` records contextual-attack support assertions failing with `0 != 1`. These are regression reproductions, not a contemporaneous trace of the original incident.

An additional retention gap was found while completing this continuation: `ACCOUNT_LOCKOUT` was parsed but lacked a recorded-alert rule. It is now retained as an observation, increasing the original-file finding count from 35 to 36. Account lockout alone does **not** contribute threat support, since lockouts also have legitimate explanations. The completed refresh preserved all previous 35 finding identities.

The earlier model-generation timeout investigation is documented separately in [Security-log second-pass root cause](security-log-second-pass-root-cause.md). A timeout explains an incomplete interpretation; it does not explain why a completed interpretation with contextual deterministic attack alerts still had no supported log assessment. The blanket-log verdict description in that older report records the policy before this correction.

## Current decision trace

Line references below identify the implementation inspected for this continuation; later edits may move them.

| Stage | Current implementation | Result |
| --- | --- | --- |
| Parse and normalize | `ai_engine/security_log.py:61`, `:129` | Event names normalize case and space/hyphen separators. Timestamp, source address, account/session/destination context, action, recorded severity and source line are retained. |
| Produce canonical findings | `ai_engine/security_log.py:245`, `:300` | Stable IDs use rule version, rule ID, file hash and source-linked raw events. Findings include source-event snapshots, provenance and recorded severity. |
| Validate attack support | `ai_engine/security_log.py:74`, `:84` | A configured attack rule must match a source-event snapshot with a valid source IP, a timezone-aware timestamp and at least one usable account/session/destination field. Missing evidence or context yields explicit support issues. Imported support flags and severity labels cannot satisfy this check. |
| Assess reported activity | `ai_engine/assessment.py:60`, `:67` | Scanner findings are intersected with the canonical normalized file records. Supported attack alerts produce `Threat Detected`, category `Suspicious Log Activity`, and the highest configured supported rule severity. Unsupported observations yield `Unable to Determine` with an actionable explanation. |
| Preserve model interpretation | `ai_engine/assessment.py:141` | Final public category/risk/explanation align with the deterministic assessment. Differing provisional model values remain in `model_threat_category`, `model_risk_level` and `model_explanation`. |
| Assemble pipeline result | `ai_engine/ai_pipeline.py:1071` | The mapper receives `log_analysis` and canonical evidence before confidence is calculated. Model verification/completeness remains separate from the supported outcome. |
| Persist the same decision | `backend/main.py:1207` | Persistence repeats the same evidence-aware mapping and confidence calculation, preventing the save path from replacing a supported log assessment with the provisional model pair. Analysis/report summary columns agree with the serialized snapshot. |
| Count evidence support | `ai_engine/confidence.py:74`, `:91`, `:138` | Canonical IDs are deduplicated; model interpretations are excluded. Contextual log attack support is counted independently of model completion and the prior outcome. Other direct-evidence behavior is retained. |
| Present existing chat/report views | `frontend/src/utils/analysisSummary.ts:14`, `frontend/src/components/analysis/AnalysisStatusSummary.tsx:6` | The existing shared summary displays highest rule severity and highest recorded severity separately, keeps canonical counts, and states that recorded signals do not establish compromise or attachment safety. |

Configured rule severities are:

| Recorded event | Supported rule severity |
| --- | --- |
| `NETWORK_SCAN`, `BRUTE_FORCE` | Medium |
| `MFA_BYPASS_ATTEMPT`, `DNS_TUNNELING`, `LATERAL_MOVEMENT`, `UNAUTHORIZED_ACCESS` | High |
| `DATA_EXFILTRATION`, `SESSION_HIJACK` | Critical |

Geographic anomalies, impossible-travel alerts, country changes, concurrent sessions, repeated routine events and account lockouts remain observations unless a separately supported attack rule is present. The assessment explicitly records `scope: reported_log_activity`, `compromise_confirmed: false` and `attachment_safety: not_assessed`. Its investigation action asks the gateway owner to verify the export, referenced accounts, sessions, endpoints and actions; blocked or challenged alerts do not establish attack success.

An independently supported sender-caption credential request retains its existing outcome and takes precedence over the log-only mapping. Saved-contact policy, recipient ownership and automatic-analysis eligibility continue through their existing paths.

Review also found a grouped-event edge case: the bounded first-three/last-three source snapshots could omit the only middle event with valid attack context. `_finding` now checks whether the selected snapshots supply usable context; if necessary, it examines omitted middle events within the shared analysis budget and retains one supporting event in the same six-snapshot limit. Its source line is retained within the existing 100-reference limit. IDs still hash every original raw event, and recorded severity still aggregates the entire group. This preserves evidence identity and bounded payloads while preventing display sampling from deciding the threat-support result.

## Confidence and source independence

The correction does not introduce a confidence percentage. `confidence_assessment.score` remains `null` because the project has no labeled calibration set. Evidence counts and configured severity are descriptive criteria, not a measured probability of compromise.

One uploaded file remains one underlying source artifact regardless of its event count, number of rule matches or number of parsers. Its hash anchors source identity. Multiple findings from that file therefore do not create independent cross-source corroboration. Canonical model records cannot inflate the deterministic finding count, supported severity or source count.

## Regression coverage

The tests exercise real FastAPI uploads, pipeline assembly, SQLite persistence and authenticated chat/report reads with temporary databases and uploads. Controlled model responses make deterministic policy assertions reproducible; separately enabled live-model tests check the actual inference path.

| Coverage | Evidence |
| --- | --- |
| Eight recognized attack-alert types produce a persisted supported assessment despite an optional model timeout | `backend/tests/test_log_analysis_end_to_end.py:228` |
| Routine legitimate events, including `HIGH`/`CRITICAL` labels, do not create threat support | `backend/tests/test_log_analysis_end_to_end.py:238`, `backend/tests/test_security_log.py:63` |
| Geographic alerts remain undetermined and explain travel/geolocation alternatives | `backend/tests/test_log_analysis_end_to_end.py:249` |
| Account lockout is retained without increasing attack support, alone and alongside real attack alerts | `backend/tests/test_security_log.py:70`, `backend/tests/test_log_analysis_end_to_end.py:258` |
| Missing/invalid source IP, invalid timestamp, absent timezone or missing account/session/destination preserve observations and name the actual missing context | `backend/tests/test_log_analysis_end_to_end.py:274` |
| Groups of 7 and 101 events retain their only usable middle-event attack context, its line and Critical recorded label within bounded samples; all-invalid context stays unsupported | `backend/tests/test_security_log.py:82`, `backend/tests/test_log_analysis_end_to_end.py:305` |
| Repeated refreshes preserve report/analysis identity, original expiry and evidence IDs; stored columns and snapshots agree with authenticated responses | `backend/tests/test_log_analysis_end_to_end.py:326` |
| Source-linked counts survive model timeout, missing model, malformed output and unexpected retry failure | `backend/tests/test_log_analysis_end_to_end.py:362`, `:458`, `:548` |
| Supported caption threats retain their existing precedence and saved contacts do not run unknown-sender analysis | `backend/tests/test_log_analysis_end_to_end.py:477`, `:487`, `:497` |
| Original VPN fixture scans every byte, retains 389 parsed events and 36 findings, and reaches the same supported verdict for model timeout and successful interpretation | `backend/tests/test_log_analysis_end_to_end.py:571`, `:590` |
| Matching rule/event context is required; severity, imported support flags and model claims cannot create support; IPv6 and severity aliases remain valid | `backend/tests/test_confidence_assessment.py:27`, `:57`, `:71`, `:94`, `:106`, `:119` |
| Existing chat and report components display scoped suspicious activity, recorded severity and compromise limitation with no safe badge or confidence percentage | `frontend/tests/analysis-summary.test.mjs:106` |

## Verification results

Historical logs establish that the implementation before the final account-lockout addition ran 326 backend tests: 325 passed and one optional check was skipped. The frontend test command and production build also passed. These results are retained as `.validation-security-log/verdict-full-backend.log`, `verdict-frontend-tests.log` and `verdict-build.log`. The later source/test edits required final verification; the final-source results follow below.

The continuation's current frontend checks passed all **134 tests**, TypeScript, ESLint with zero errors and the two existing Fast Refresh warnings, and the production build; logs are `.validation-security-log/continuation-frontend-{tests,typecheck,lint,build}.log`.

Focused final-source backend verification ran **60 tests in 9.113 seconds: 59 passed and the opt-in live-model case was skipped**. It ran `backend.tests.test_security_log`, `backend.tests.test_log_analysis_end_to_end` and `backend.tests.test_confidence_assessment` using the project virtual environment. The actual uploaded VPN fixture was enabled, so both original-file deterministic timeout and successful-interpretation cases ran, along with the final 7/101-event sampling regressions.

An initial exploratory full run used the system Python rather than the project virtual environment. It ran 308 tests in 181.903 seconds with one import error and two skips because that interpreter lacked the `xlwt` fixture-writing dependency (`continuation-backend-final.log`). The dependency is present in `backend/venv`; subsequent focused and full checks use that environment. This initial run is an environment failure, not a passing suite or a demonstrated source regression. `git diff --check` passed, with only line-ending advisories.

The final full backend command, `backend/venv/Scripts/python.exe -m unittest discover -s backend/tests -q`, ran **330 tests in 211.060 seconds: 329 passed and one optional original-ZIP fixture check was skipped**, with zero failures or errors. `SECURECHAT_VPN_LOG_FIXTURE` pointed to the actual upload and `SECURECHAT_RUN_LIVE_LOG_MODEL=1` enabled the real local-model upload/pipeline/persistence case. Both original-file deterministic paths and the live inference case passed. The log is `.validation-security-log/continuation-backend-live-final.log`. No source changes followed this final run.

The authorized refresh of the **normal application database completed in 14.500 seconds** using the existing refresh handler and actual local model. The normal API was stopped for this maintenance, and the SQLite backup `.validation-security-log/before-verdict-refresh.db` was retained. Successful assertions and the saved result are recorded in `.validation-security-log/continuation-report-refresh.log` and `.validation-security-log/verdict-persisted-result.json`.

| Field | Actual stored result after refresh |
| --- | --- |
| Report / analysis / message IDs | 266 / 266 / 257, unchanged |
| Visible report number | 124, unchanged |
| Parsed events | 389 |
| Unique canonical findings | 36, preserving the previous 35 IDs |
| Threat-supporting findings | 9 |
| Direct deterministic support / threat-assessment support | true / true |
| Final outcome / category / risk | `Threat Detected` / `Suspicious Log Activity` / `Critical` |
| Highest supported rule severity | Critical |
| Highest recorded severity | Critical |
| Assessment scope | `reported_log_activity` |
| Confirmed compromise | false |
| Attachment safety | `not_assessed` |
| Confidence score | null |
| Independent sources / cross-source corroboration | 1 / false |
| Model interpretation | `verified` |
| Analysis status | `completed_with_warnings`, not incomplete |
| Persistent job | `completed`, 100%, attempt count 3 |
| Original creation / expiry values | `2026-10-25 22:50:46` / `2026-11-25 04:20:45`, unchanged |
| Report and analysis snapshots | Equal, with no duplicate report, analysis or message rows |

The actual saved explanation identifies nine source-linked findings matching the brute-force, data-exfiltration, DNS-tunneling, lateral-movement, MFA-bypass, network-scan and session-hijack rules across 389 events. It records Critical rule-supported and recorded severity while explicitly stating that this supports suspicious activity **reported by the log**, not independently confirmed compromise or a malicious attachment. The saved reason code is `supported_recorded_attack_activity`. `completed_with_warnings` records the supported findings and is separate from an incomplete model interpretation; the interpretation is verified, and the job is terminal at 100%.

The maintenance script `.validation-security-log/refresh_existing_report.py` verified the original IDs/creation/expiry, preserved prior evidence IDs, unchanged message/analysis/report row counts, equal report and analysis snapshots, response/persisted assessment agreement, verified model and completed job. It wrote sanitized assessment/count metadata only after all assertions succeeded. The existing 30-day retention policy was not reset by the retry. Neither raw log content nor authentication tokens are included in this report.

After the refresh, the normal backend and frontend were started from the current source at `http://127.0.0.1:8000` and `http://127.0.0.1:5173`. The backend health endpoint returned HTTP 200 with healthy status, a connected database and available Qwen3 model. The frontend root and transformed analysis-summary, status-summary, Chats and Reports modules returned HTTP 200, with separate rule/recorded severity labels present. Vite's initial sandboxed launch returned `spawn EPERM`; the approved scoped launch outside that sandbox succeeded. A read-only post-startup check confirmed that report 266 still matches its analysis snapshot with nine supported findings, `Threat Detected`/`Critical` and unchanged expiry. Results are retained in `.validation-security-log/continuation-smoke-results.json`.

These final service checks are HTTP/module-transform and persistence smoke checks. No new interactive browser session was claimed for this continuation; current rendering behavior is covered by the frontend component tests. Earlier browser integration results remain scoped to the earlier implementation documented in the second-pass report. The final scoped whitespace/diff check passed.

## Files in the verdict correction

- `ai_engine/security_log.py`: event normalization, attack/context validation, configured rule severity, source-linked support metadata and account-lockout observation retention.
- `ai_engine/assessment.py`: deterministic reported-log assessment and alignment of final public fields with preserved model interpretation.
- `ai_engine/ai_pipeline.py`: evidence-aware outcome mapping before confidence calculation.
- `ai_engine/confidence.py`: contextual log support counts, observed severity and model-record exclusion, with uncalibrated score remaining null.
- `backend/main.py`: the same evidence-aware assessment during persistence.
- `frontend/src/utils/analysisSummary.ts` and `frontend/src/components/analysis/AnalysisStatusSummary.tsx`: separate recorded/rule severity in the existing summary.
- `backend/tests/test_security_log.py`, `backend/tests/test_log_analysis_end_to_end.py`, `backend/tests/test_confidence_assessment.py` and `frontend/tests/analysis-summary.test.mjs`: focused regression and persisted-response coverage.
- This report: root cause, policy trace, verification evidence and explicit confidence limits.

The broader earlier log-summary reliability changes remain documented in the separate second-pass report. This continuation does not claim a detection-accuracy benchmark or independently verified source authenticity.
