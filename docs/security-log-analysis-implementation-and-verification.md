# Security-log attachment analysis

Date: 26 October 2026

The [second-pass root-cause report](security-log-second-pass-root-cause.md)
documents the subsequent real-model reproduction, compact summary defaults,
corrected evidence-support semantics, retry controls and final verification.

Security-log attachments now have separate deterministic scanning and local-model
interpretation. A model timeout, missing model, or malformed response preserves
the source-linked rule findings in the receiver's saved analysis and report.
Recorded alerts remain observations from an uploaded log; they do not establish
compromise, malicious attachment behavior, or file safety.

## Input and evidence contract

`ai_engine/security_log.py` parses timestamped `key=value` event records. The
streaming text path selects it when supported event content appears near the
beginning of an eligible text file, including `.log`. Ordinary `.log` files
without that structure retain generic static text inspection. Upload MIME labels do
not control recognition; an `application/octet-stream` log is still inspected.
Scripts and structured CSV/JSON/XML/RTF retain their existing processing paths.
Recognition examines the first 30 lines of a sample of up to 8 KiB. Supported
events appearing only after that sample do not activate structured log rules.

Rules retain recorded security alerts, repeated authentication/MFA failures,
new-country and concurrent-session alerts, repeated configuration changes and
session terminations, and changes in reported country between successful logins.
Time-window rules require valid timestamps with timezones. Counts, inspected
bytes, parsed/unparsed lines, retained-event counts, and limitations are saved
separately from findings. Unsupported lines and exhausted limits leave coverage
partial. Generic script and phishing text checks are omitted in log mode to
avoid treating recorded event messages as direct sender instructions; this
omission is disclosed in the inspection details. The sender's separate message
caption still passes through the existing deterministic checks.

Each finding includes a stable identifier, rule, severity, recorded severity,
source lines, bounded event snapshots, explanation, filename, SHA-256, and
provenance. Its observation scope is `reported_security_log_signal` and
`independent_observation` is false. The verifier merges these into canonical
evidence without counting a model's repetition as additional corroboration.

## Model and persistence contract

The local model receives aggregates and bounded representative findings rather
than the full extracted log. Its structured response contains an interpretation,
reviewed finding IDs, and unverified claims. Invented IDs, malformed JSON, and
output-token exhaustion cannot count as successful interpretation. Model
coverage records supplied/reviewed IDs and completed, failed, or skipped summary
chunks; raw-log model coverage remains zero.

All summary chunks and transient retries share one inference deadline, reduced
by the remaining analysis budget. Connection setup has its own timeout. A
transient transport failure can retry once; inference timeouts, malformed
responses, and a missing model do not repeat the failed request. A successful
chunk remains saved if a subsequent chunk fails.

The pipeline records `deterministic_analysis_status`, `preliminary_assessment`,
and `model_verification_status` independently. Zero findings are explicit and
do not grant clearance. Successful summary interpretation can complete while the
threat outcome remains `Unable to Determine`; failed interpretation leaves the
overall assessment partial. A separate evidence-backed threat in the sender's
caption retains the existing threat verdict.

The existing receiver-owned persistent job saves the same canonical findings
in chat snapshots and report snapshots. Model timeout classification uses
structured status, including during startup reconciliation, with a fallback for
older results. Saved contacts remain excluded from automatic analysis by the
existing policy. No database migration or dependency installation is needed.

## Resource defaults

| Setting | Environment variable | Default | Maximum |
| --- | --- | ---: | ---: |
| Retained parsed events | `SECURECHAT_MAX_LOG_EVENTS` | 100,000 | 250,000 |
| Retained findings | `SECURECHAT_MAX_LOG_FINDINGS` | 500 | 5,000 |
| Characters per log line | `SECURECHAT_MAX_LOG_LINE_CHARS` | 65,536 | 262,144 |
| Findings per model summary | `OLLAMA_LOG_FINDINGS_PER_CHUNK` | 6 | 12 |
| Summary chunks | `OLLAMA_LOG_MAX_CHUNKS` | 1 | 4 |
| Summary characters | `OLLAMA_LOG_SUMMARY_MAX_CHARS` | 3,800 | 12,000 |
| Model output tokens | `OLLAMA_LOG_NUM_PREDICT` | 192 | 768 |
| Connection timeout, seconds | `OLLAMA_CONNECT_TIMEOUT_SECONDS` | 5 | 30 |

Text byte/chunk limits and shared deadlines still apply; see
[text inspection limits](text-inspection-limits.md). Log correlation rules are
bounded heuristics over recorded events, not a general SIEM or malware scanner.

## First-pass verification

Tests use synthetic logs, isolated temporary databases and attachment
directories, and mocked inference. The optional original VPN log is supplied
through `SECURECHAT_VPN_LOG_FIXTURE`; it is never added to the repository.

| Check | Result |
| --- | --- |
| `backend/venv/Scripts/python.exe -m unittest discover -s backend/tests -q` | 302 tests ran in 164.994 seconds: 300 passed, two optional original-file fixtures skipped, zero failures. |
| Frontend `npm test` | All 126 tests passed across nine scripts. |
| Frontend `npm run typecheck` | Passed. |
| Whitespace checks | Tracked changes and the new scanner, regression tests, and documentation passed. |

The skipped fixtures require `SECURECHAT_EXACT_ZIP_FIXTURE` and
`SECURECHAT_VPN_LOG_FIXTURE`. The final backend log is retained locally at
`.validation-security-log/backend-tests.log`; the focused log-analysis run is
at `.validation-security-log/focused-tests.log`. These artifacts are ignored.

The full suite initially exposed two ordinary-log regressions: prose `.log`
files were incorrectly treated as unsupported security-event records, and
incremental static findings disappeared from unstructured `.log` files.
Content-based dispatch now preserves their original static inspection. Both
original failing tests and an added fallback regression pass in the final run.
Other added regressions cover timestamps, rule thresholds, stable provenance,
stream boundaries, resource limits, parser-shaped summaries, and a real summary
adapter's timeout through fresh and recovered persistent jobs.

These checks do not establish live Ollama availability or threat-detection
accuracy. The normal application database and uploads are not used as fixtures.
Restart the backend to load the updated analysis and job handling.
