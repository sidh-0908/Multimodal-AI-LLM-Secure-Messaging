# 115-file attachment evaluation

Generated at 2026-11-15T05:39:54.387286+00:00.

**Evaluation in progress:** baseline 2/115; final 0/115 file attempts recorded.

These are observed local pipeline results against content-derived heuristic references. They do not establish real-world malware detection accuracy.

## Run coverage

| Check | Baseline | Final |
| --- | ---: | ---: |
| Phase | baseline | final |
| Terminal file attempts | 2 | 0 |
| Harness completed | 2 | 0 |
| Valid file identity checkpoints | 2 | 0 |
| Complete file inspections | 1 | 0 |
| Files with extracted text | 2 | 0 |
| Files with invariant failures | 0 | 0 |
| All dataset files attempted | False | False |
| All attempts recorded with consistent provenance | False | False |
| All harness checks passed | False | False |

Coverage denominator: **115** files. Missing checkpoints, harness errors, partial analysis, and integrity failures are separate states.

## Agreement with heuristic references

| Metric | Baseline | Final |
| --- | ---: | ---: |
| Labeled reference files | 100 | 100 |
| Excluded reference files | 15 | 15 |
| True positive | 0 | 0 |
| True negative | 1 | 0 |
| False positive | 0 | 0 |
| False negative | 0 | 0 |
| Abstentions | 0 | 0 |
| Unscored files | 99 | 100 |
| Unrecognized outcomes | 0 | 0 |
| Integrity excluded labeled files | 0 | 0 |
| Provenance excluded completed files | 0 | 0 |
| Decisive coverage | 0.01 | 0.0 |
| Decisive agreement | 1.0 | unavailable |
| Correct / all labeled reference files | 0.01 | 0.0 |

Paired completed checkpoints: **0/115**. Changed outcome groups: **0**.

Reference eligibility exclusions (counts can overlap): `{"negative_reference_extraction_not_complete": 3, "reference_review_exclusion:nested_corpus_metadata_not_propagated": 1, "reference_review_exclusion:nested_corpus_and_log_metadata_not_propagated": 1, "reference_review_exclusion:descriptive_security_activity_outside_reference_patterns": 1, "reference_review_exclusion:negated_operational_text_matches_positive_rule": 1, "excluded_reference_category:unverified_native_binary": 3, "reference_presence_not_boolean": 5, "reference_review_exclusion:software_execution_lure_outside_reference_patterns": 1, "reference_review_exclusion:broad_simulation_and_payment_rule_false_positive": 2, "reference_review_exclusion:macro_and_embedded_content_lure_outside_reference_patterns": 1, "excluded_reference_category:labeled_URL_corpus": 2, "reference_review_exclusion:authentication_lure_context_outside_reference_patterns": 1, "reference_review_exclusion:bounded_mixed_email_corpus_has_no_whole_file_lure_label": 1}`.

## Provenance and timing

Manifest SHA-256: `a86767a587e9ba05823afc027c857a0f76840a98d017cd97e97865396f6a0228`.

Expectations SHA-256: `3f6f60ef7c6f75ec688940b80d1f90117451aea36834a801f630055ad262f577`. Frozen at: 2026-11-15T05:34:28.816784+00:00.

Exclusion-only reference review present: True. Reviewed exclusion file numbers: `[2, 3, 6, 10, 61, 64, 65, 72, 111, 114]`. Original reference labels are preserved.

Review SHA-256: `f54418bee2a9280c2dc7cb285b5cb30dc67ca5eac13b989299f765f829f58b63`. Content-only methodological review and exclusion overlay; immutable labels unchanged; no prediction-driven relabeling.

- File 2: The saved independent archive inspection covers only 8,388,608 of 30,777,577 CSV bytes, reporting 92,604 rows including 46,271 phishing labels, 46,333 legitimate labels and 66,585 rows with static URL risk indicators. The reference adapter receives a short aggregate summary rather than the nested corpus metadata and assigns a negative fallback. This is a partial labeled URL corpus, not a defensible negative attachment reference.
- File 3: The saved independent ZIP inspection covers only 8,388,608 of 16,507,942 CSV bytes, reporting 86,678 phishing-labeled rows and 85,541 rows with static URL risk indicators. A separate saved member record reports 389 log events and 36 suspicious-activity findings. The reference fallback ignores those nested corpus and log contexts and assigns a negative from short aggregate text; this is not a defensible negative reference.
- File 6: Readable EDR training text describes an encoded interpreter argument, unexpected child process, temporary path and persistence-related registry evidence. These are descriptive observations rather than executable payloads. The reference feature list misses these descriptive forms; a negative whole-attachment reference is not justified, especially because embedded RTF picture content was skipped.
- File 10: The maintenance report says no account restrictions or urgent user action are required, and gives an approved campus learning-portal URL. The account-restriction pattern ignores negation and combines this with the URL to produce a suspicious reference. The saved readable content describes routine maintenance rather than a lure.
- File 61: The PDF describes an unsolicited external compatibility patch, instructs launching compat_fix_77.exe from a temporary folder, and says to continue past a publisher warning; it also references sync_profile.ps1. These are simulated lure descriptions, not an actual executable payload. Narrow download/install feature patterns fail to recognize retrieve/run/launch and publisher-warning bypass wording, making the negative reference unreliable.
- File 64: The PDF is an ordinary fictional campus event circular with free entry and an explicit statement that no payment is required. A broad simulation-marker plus payment-token rule labels it a suspicious lure without a malicious request. Synthetic content and negated payment vocabulary alone do not support that label.
- File 65: The PDF is a fictional monthly activity statement containing ordinary credits, debits, reimbursements and a reconciliation checklist. It requests no payment or credential action. Its simulated context plus ordinary payment vocabulary triggers a broad suspicious-lure reference rule.
- File 72: The presentation explicitly quotes instructions to enable macros and open Review_Update.bin when a preview is blocked, and shows textual external-workbook and embedded-object claims. These are simulated text lures without an active macro or binary payload. The reference feature list misses macro-enablement wording and assigns a negative fallback.
- File 111: The JSON body asks the recipient to scan a QR code and sign in immediately to keep access active; the artifact also contains a login URL and self-reported DKIM/DMARC failure fields. These are unverified content claims, not independently authenticated mail evidence, but together make the negative reference unreliable. The narrow request/restriction patterns fail to recognize this authentication-lure wording.
- File 114: Only the first 999,980 decoded characters of a 14,865,707-byte tab-separated email corpus entered the frozen text features. The broad simulation/payment rule assigns one simulated-lure label to mixed messages. A separate read-only full TSV parse found 5,810 records: 5,808 aligned seven-column rows with supplied label 0=4,091 and label 1=1,717, plus two malformed-width records. Those supplied labels were counted, not validated. A whole-file simulated-lure truth label is not defensible.

Runtime configurations recorded for both runs: False; matching: None. Differing fields: `["defaults_defined_by_source_sha256", "dependencies", "environment_overrides", "forced_worker_settings", "platform", "python"]`.

Timings include cold/warm model loading and local runtime variation; changes cannot be attributed solely to code.

### baseline

Model: `qwen3:4b` at `http://127.0.0.1:11434`. Observed requests: 2; returned with done=true: 2.

Recorded provenance checks: `{"run_manifest_matches_current": true, "application_source_hashes_present": true, "inference_explicitly_not_stubbed": true, "supplied_content_explicitly_not_executed": true, "production_database_explicitly_not_touched": true}`.

Per-file wall time: median 99.0416805 s, p95 101.594292 s, maximum 101.877916 s (2 measurements).

Run issues: `[]`. File integrity issues: `{}`.

Scoring exclusions from run provenance: `[]`.

Invariant failures: `{}`.

Source file hashes, model telemetry counts, confidence distributions, error counts, and inclusive stage timing distributions are retained in the aggregate JSON.

### final

Model: `None` at `None`. Observed requests: 0; returned with done=true: 0.

Recorded provenance checks: `{"run_manifest_matches_current": false, "application_source_hashes_present": false, "inference_explicitly_not_stubbed": false, "supplied_content_explicitly_not_executed": false, "production_database_explicitly_not_touched": false}`.

Per-file wall time: median None s, p95 None s, maximum None s (0 measurements).

Run issues: `["missing_run_metadata", "run_manifest_sha256_mismatch"]`. File integrity issues: `{}`.

Scoring exclusions from run provenance: `["phase_application_source_hashes_present_not_established", "phase_inference_explicitly_not_stubbed_not_established", "phase_missing_run_metadata", "phase_production_database_explicitly_not_touched_not_established", "phase_run_manifest_matches_current_not_established", "phase_run_manifest_sha256_mismatch", "phase_supplied_content_explicitly_not_executed_not_established"]`.

Invariant failures: `{}`.

Source file hashes, model telemetry counts, confidence distributions, error counts, and inclusive stage timing distributions are retained in the aggregate JSON.

## Limits

- Reference labels are content-derived provisional labels, not independently validated ground truth. Bounded inspection reuses project static DOC/RTF/PPT/archive parsers and regex heuristics; OCR/PDF/XML use separate adapters.
- Filenames and benign/malicious directory labels are not used as classification truth. Saved prediction labels are not used to revise reference labels.
- Simulation content, attack-event records, and real malicious software are different evidence scopes. A suspicious simulation is not verified malware.
- Only explicit Boolean content-presence references enter agreement metrics. Native-binary authenticity, URL corpora, unknown content, and unlabeled large corpora are excluded.
- A negative reference enters false-positive/true-negative denominators only when independent extraction was explicitly complete. Positive observed evidence can remain eligible after partial extraction.
- An inconclusive outcome is an abstention, counted separately from false positives and false negatives. Unrecognized outcomes and harness failures are separately unscored.
- Decisive agreement excludes abstentions and failures; decisive coverage and all-reference correct fraction expose that denominator. These figures do not establish deployment detection accuracy.
- Stage timings include nested calls and must not be added across stages. Worker memory excludes the Ollama server.
- Timing includes cold/warm model loading and local runtime variation. Before/after differences cannot be attributed solely to source changes, even when recorded settings match.
- Saved model telemetry verifies observed requests, not their factual correctness. Confidence scores are application evidence scores, not calibrated malware probabilities.
- Static attachment inspection does not execute submitted programs, prove binary trust, or establish that an attachment is safe.
