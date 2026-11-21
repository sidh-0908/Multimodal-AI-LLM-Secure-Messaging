# Confidence scoring methodology

Method: `evidence_weighted_classification_v3`. Calibration status: `provisional_methodology_based`.

Every final security analysis and saved report has a numerical confidence score from 0 to 100, an explanation, evidence count and quality, completion status, and recorded scoring components. The score estimates support for the displayed classification. It is not the probability that an attachment is malicious, proof of safety, a measured detection rate, or the model's self-reported confidence. A low score on an unresolved result does not clear the content.

The weights and ceilings below are engineering policy choices. They have not been fitted or statistically calibrated against a representative labeled dataset. Percentage notation is a presentation convention for this bounded estimate.

## Inputs and source identity

The scorer uses the final threat assessment, normalized deterministic evidence, source provenance, actual extraction coverage, model verification and coverage, and a recorded consistency check. It runs after the pipeline completes and again at the persistence boundary. It does not change the threat verdict or recommended action.

Evidence records merge by stable normalized ID before counting. Model interpretations and pipeline correction notes do not become deterministic evidence. Log findings support reported attack activity only when the rule, event, timestamp, source address, and usable event context agree. A log's reported severity is retained separately from rule-assigned severity; neither establishes independently confirmed compromise.

Source count describes underlying inputs. A document, its OCR, static file checks, and a URL extracted from that document share one attachment identity. Archive members share their submitted container identity. A static URL check is derived from the message or attachment containing the address; it does not retrieve an independent observation. Unknown modality names cannot create an independent input. Corroboration requires at least two identified inputs and a recorded cross-source match. Distinct findings from one input may strengthen evidence, but do not receive independent corroboration points.

## Components

For normalized evidence, each record receives a traceability value between zero and one:

| Recorded property | Contribution |
| --- | ---: |
| Nonempty source excerpt, excluding extraction diagnostic markers | 0.25 |
| Source or file identity in provenance | 0.20 |
| Recorded deterministic extraction method | 0.15 |
| Rule identifier | 0.20 |
| Source location or line references | 0.10 |
| Indicators or a recorded log observation | 0.10 |

`Q` is the mean traceability of the distinct records. Legacy unstructured direct findings use `Q = 0.35` and an additional ceiling. With `N` threat-supporting findings, deterministic support is `S = 1 - (1 - Q)^min(N, 4)`. If no finding supports a threat, `S = 0`. The count contribution saturates after four distinct findings.

`C` is the arithmetic mean of applicable modality coverage: message, attachment, required OCR, and URL analysis. A retained message receives full message coverage only with evidence of completed deterministic/pipeline inspection. Completed attachment inspection starts at one, partial inspection at 0.5, and failed or unavailable extraction at zero. Recorded character and byte inspection ratios reduce coverage further; the smallest applicable ratio wins. Summary extraction fields and detailed extraction fields are combined. Retention length alone does not imply that omitted content was inspected.

For archives, accounted inspected members limit attachment coverage. Unknown counts, metadata-only inspection, skipped, encrypted, failed, unsupported, or incomplete members reduce coverage and keep limitations explicit. An encrypted attachment contributes zero attachment coverage. Empty archive metadata does not establish substantive content inspection. Required OCR receives full coverage only for a recorded successful extraction or successful recognition of no text; incomplete OCR reduces coverage.

`A` is model agreement, between zero and one. It requires completed verified interpretation, agreement with the final classification, and a recorded successful consistency check. The comparison uses the retained original model prediction before deterministic corrections or final-field alignment. For a threat result, its category must match the established final category exactly; another hostile category does not earn agreement points. An explicitly retained but unusable original prediction cannot fall back to aligned fields. `A` is multiplied by recorded model content coverage when available. Missing or failed model verification contributes no agreement credit. The model's confidence value is never an input.

| Final classification | Raw points before ceilings |
| --- | --- |
| Threat Detected | `40*S + 15*Q + 10*I + 25*C + 10*A` |
| No Threat Detected | `60*C + 10*A` |
| Unresolved or unavailable classification | `10*Q + 20*C + 15*L` |

For the threat row, the traceability and corroboration terms apply only with threat-supporting evidence. `I` is one when independent corroboration is recorded, otherwise zero. `L` is one when inspection limits, processing failures, encryption, or unavailable content are recorded, otherwise zero. This term records support for an unresolved classification; it is not evidence of maliciousness. Clean results receive credit for measured inspection, not merely the absence of findings.

## Ceilings and display

The final score is the rounded, nonnegative minimum of raw points and every applicable ceiling:

| Condition | Maximum score |
| --- | ---: |
| Any result using this provisional method | 95 |
| No threat detected; missed-threat rate uncalibrated | 70 |
| No-threat classification contradicted by deterministic findings | 25 |
| Unresolved classification | 45 |
| Threat classification without deterministic threat support | 25 |
| Partial or incomplete inspection | 55 |
| Required OCR incomplete | 45 |
| Attachment unavailable, unsupported, or encrypted | 15 |
| Model unavailable or incomplete, with a no-threat classification | 40 |
| Model unavailable or incomplete, with another classification | 60 |
| Recorded inconsistency | 40 |
| Legacy unstructured deterministic evidence | 60 |
| No evaluable source, deterministic finding, or documented inspection limit | 0 |

For example, full clean inspection with verified agreement can reach 70; it cannot become high-confidence proof of safety. An encrypted document remains at most 15 even if a model supplies a confident interpretation. Severity labels alone do not change the score.

Display bands are low below 50, moderate from 50 through 79, and high from 80. These are policy labels, not measured error-rate intervals. The circular indicator displays the actual bounded score, with an accessible textual percentage. Chat results, report cards, report details, and printable HTML use the same saved assessment and retain the provisional explanation.

## Persistence and historical records

The canonical `confidence_assessment` includes `score`, `method`, `calibration_status`, `explanation`, `interpretation`, `evidence_count`, `evidence_quality`, `analysis_completion_status`, `criteria`, and `components`. Top-level aliases and dedicated SQLite columns include `confidence_score`, `confidence_method`, `confidence_explanation`, `confidence_calibration_status`, and `confidence_components`. The legacy `confidence` alias matches the numerical score. Backend validation and database triggers reject omitted, invalid, or inconsistent saved confidence data.

Historical migration preserves the exact original serialized analysis and original row in `confidence_history` before rewriting confidence fields. It does not invent an original historical numerical score. Recomputed assessments are labeled `retrospective_saved_evidence`, with an explicit explanation and a historical-recalculation component. Records without enough retained content receive a conservative numerical estimate, including zero where nothing evaluable remains. Original verdict, evidence, ownership, timestamps, report numbering, and retention are preserved. Repeating initialization is idempotent; corrected scoring policy is reconciled with retained assessments.

Malformed optional historical metadata is ignored for scoring rather than treated as evidence. The original snapshot remains available in history. If the frontend encounters a missing or invalid assessment, it displays a zero-support fallback with an explicit unavailable-support explanation. That fallback is a presentation safeguard, not a replacement for backend persistence validation.

## Validation and limits

Policy tests check duplicate handling, underlying source identities, model-only claims, missing consistency, encryption, measured extraction limits, malformed legacy metadata, and bounded scores. Integration tests exercise real parsers, message/upload routes, persisted jobs, SQLite records, report summaries/details, historical migration, and storage rejection. Controlled model and OCR boundaries make failure scenarios reproducible. Separate live checks use actual Ollama inference and browser rendering; passing synthetic cases does not establish calibration or general detection accuracy.

To calibrate this method, assemble a representative labeled evaluation set covering clean and malicious messages, documents, archives, images, languages, and inspection failures. Separate training/tuning and held-out evaluation data; group duplicate artifacts and campaigns before splitting to avoid leakage. Evaluate each classification and modality using reliability diagrams, calibration error and proper scoring rules alongside precision, recall, false-negative rates, and uncertainty intervals. Compare against simpler baselines, test out-of-distribution and partial-inspection cases, and choose thresholds on held-out results. Publish the population, dataset limitations, method version, and measured error rates before interpreting the percentage as a calibrated probability.

See [confidence verification](confidence-scoring-verification.md) for actual checks and remaining limits in this workspace.
