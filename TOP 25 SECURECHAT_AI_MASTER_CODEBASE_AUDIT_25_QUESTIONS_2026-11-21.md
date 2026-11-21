# SecureChat AI Master Codebase Audit

**Project:** Multimodal AI-LLM for Secure Messaging (SecureChat AI)
**Audit date:** 21 November 2026
**Scope:** Architecture, messaging, privacy, multimodal inspection, AI decisions, database, reports, security, testing, performance and research readiness.
**Project root:** `C:\Users\Sidhu\Multimodal-AI-LLM-Secure-Messaging`

The application is a substantially connected research prototype, but several findings prevent treating its security verdicts as consistently reliable.

The most serious reproduced defect is **a pipeline result of “Threat Detected / Critical” becoming “No Threat Detected / Low” when an archive analysis is saved**. Other reproduced findings include incomplete document inspection being reported as complete, inaccurate model-coverage accounting, and insufficient grounding of model claims.

This file preserves the audit findings and verification results generated in the conversation. The application was not fixed or refactored. Audit tests used temporary copies and synthetic databases. Historical validation artifacts are distinguished from executions performed during the audit. Key evidence and the complete format matrix are embedded in the appendices so the report does not depend on temporary files for its principal findings.

**Saved report scope:** This is the generated audit snapshot. Additional dataset files under `Different  -Extensions. AI-LLM/` were observed after the captured audit Git state while saving this report; those later additions were not re-audited as part of the file-saving request.

## Audit verification results

| Check | Result |
|---|---|
| Backend suite | **543 passed, 12 skipped**, no failures; 555 discovered |
| Frontend tests | **194 passed** across 14 scripts |
| Tooling tests | **45 passed** across four modules |
| TypeScript check | Passed |
| Production build | Passed; 1,668 modules transformed |
| Frontend lint | No errors; two existing warnings |
| Live SQLite integrity | `quick_check: ok`; zero foreign-key violations |
| Current live Qwen evaluation | **Not verified** |
| Current live browser evaluation | **Not verified** |

Counts for overlapping test categories are not added together. In particular, the earlier cleanup verification subset is not added to the complete backend suite.

## Section 1 Project architecture and implementation

### Q1. What is the actual architecture of the complete project?

**Implementation Status:** Fully Implemented.

**Actual Implementation:** SecureChat AI is a React/TypeScript SPA communicating with a FastAPI application. SQLite stores accounts, contacts, conversations, messages, analysis jobs, analyses and report snapshots. Uploaded files remain on the filesystem. Receiver-side workers run static inspection, evidence correlation and Ollama inference.

The multimodal implementation primarily **converts different modalities into text and structured static evidence**. Qwen receives textual JSON evidence; this is not a native vision-language inference pipeline.

**Evidence:** [frontend/src/App.tsx:22](frontend/src/App.tsx#L22), [backend/main.py:78](backend/main.py#L78), [backend/database.py:322](backend/database.py#L322). Principal functions include `_queue_received_message_analysis`, `_execute_persistent_analysis_job`, `_run_receiver_analysis` and `run_security_analysis`.

**Technical Findings:** HTTP persists and retrieves messages. WebSockets deliver change notifications; clients subsequently retrieve authoritative HTTP snapshots. Jobs are durable in SQLite, but execution, locks and notification subscriptions are process-local.

```mermaid
flowchart LR
    Browser["React / TypeScript / Vite"]
    API["FastAPI: backend.main"]
    WS["Authenticated WebSocket notifications"]
    DB[("SQLite")]
    Files[("Uploaded files")]
    Jobs["Receiver analysis workers"]
    Pipeline["AI analysis pipeline"]
    Parsers["Document / archive / binary parsers"]
    OCR["Pillow + Tesseract"]
    Rules["Static rules + evidence correlation"]
    Model["Ollama / configured model"]

    Browser <-->|HTTP + bearer token| API
    Browser <-->|Change notifications| WS
    API --> DB
    API --> Files
    API --> Jobs
    Jobs <--> DB
    Jobs --> Pipeline
    Pipeline --> Parsers
    Parsers --> OCR
    Pipeline --> Rules
    Pipeline --> Model
    Pipeline -->|Assessment and evidence| API
    API -->|Report snapshot| DB
    API --> WS
```

**Issues Identified:** Single-process coordination limits deployment scalability. Authentication and threat inspection do not provide end-to-end message encryption.

**Recommended Action:** Document these deployment and security boundaries explicitly.

**Verification:** Source tracing, audit backend/frontend checks, and read-only schema inspection. Live Ollama availability was not tested during this audit.

### Q2. Are all project modules genuinely connected?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** The principal application modules are connected. `backend.main` imports authentication, database, deletion, report projection, progress and realtime services. The AI pipeline connects extraction, correlation, model interpretation, consistency checks, assessment and confidence.

**Evidence:** [backend/main.py:36](backend/main.py#L36), [ai_engine/ai_pipeline.py:1](ai_engine/ai_pipeline.py#L1), [frontend/src/services/chatService.ts:1](frontend/src/services/chatService.ts#L1).

```mermaid
flowchart TD
    Main["backend.main"]
    Main --> Auth["auth"]
    Main --> DB["database"]
    Main --> Delete["deletion_service"]
    Main --> Reports["report_summary"]
    Main --> Realtime["realtime"]
    Main --> Progress["analysis_progress"]
    Main --> Pipeline["ai_pipeline"]

    Pipeline --> Files["file_analyzer"]
    Files --> Readers["pdf_processor / ocr_processor / legacy_doc / archive_reader"]
    Pipeline --> Extract["evidence_extractor"]
    Pipeline --> Cross["cross_verifier"]
    Cross --> Evidence["document_evidence / archive_evidence / evidence_schema / security_log"]
    Pipeline --> LLM["llm_processor"]
    Pipeline --> Validate["consistency_checker"]
    Pipeline --> Final["assessment / confidence"]
```

**Technical Findings:** Some modules are development utilities or compatibility surfaces rather than runtime components. Examples include report-inspection scripts, `backend.analysis_text`’s re-export, and the older metadata-only archive helper used by tests.

**Issues Identified:** `Card.tsx` and `Spinner.tsx` have no application imports found. `uploadService` has no active UI consumer found. `@supabase/supabase-js` is declared but has no frontend source imports. Historical source copies under validation folders are separate from the running application.

**Recommended Action:** Document runtime, testing and standalone-tool entry points before considering future removal.

**Verification:** Import/reference searches and execution of existing suites. Absence of a static reference alone was not treated as proof of dispensability.

### Q3. Is the application fully functional from login to report generation?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** The implemented journey is:

1. Register/login and obtain a JWT.
2. Maintain directional contacts.
3. Create a two-user chat.
4. Persist text or attachment messages.
5. Queue analysis for eligible unknown-sender messages.
6. Run the receiver worker and save an analysis/report.
7. Notify the browser and retrieve report summaries/details.

**Evidence:** [backend/main.py:3243](backend/main.py#L3243), `send_message:4010`, `_queue_received_message_analysis:469`, `_run_receiver_analysis:1893`, `_persist_ai_analysis:1199`; [frontend/src/services/reportAnalysisService.ts:7](frontend/src/services/reportAnalysisService.ts#L7).

**Technical Findings:** This is a real persisted workflow, not merely disconnected UI screens. Sending is separated from expensive inference.

**Issues Identified:** The saved archive verdict can contradict the pipeline verdict. Some parser omissions can produce misleading completeness. Genuine login-to-report execution with Qwen and a browser during this audit remains **Not verified**.

**Recommended Action:** Resolve verdict preservation and completeness defects before claiming complete end-to-end reliability.

**Verification:** Audit API/database tests passed. Historical browser/model evidence exists, but its limitations are discussed under Q23.

## Section 2 Messaging and privacy

### Q4. Is unknown-sender detection implemented correctly?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** A sender is saved only when a contact row exists for:

```text
contacts.user_id = recipient_id
contacts.contact_user_id = sender_id
```

The relationship is directional. The authenticated principal must match the claimed sender, and both participants must belong to the selected chat.

**Evidence:** [backend/main.py:2444](backend/main.py#L2444), `require_user_id:2483`, `_queue_received_message_analysis:469`, `_execute_persistent_analysis_job:837`, `_run_receiver_analysis:1948`.

**Technical Findings:** Saved contacts bypass automatic analysis. Eligibility is checked when queuing, when claiming work, and immediately before content inspection. Manual refresh rejects saved-contact messages.

**Issues Identified:** Removing a contact does not retrospectively queue every previously unanalysed message. Contact changes during an already-running analysis cannot retract evidence already processed. A compromised saved account benefits from the same bypass. Account identity is an authenticated application identity, not independently verified real-world identity.

**Recommended Action:** Specify the policy for historical messages and in-flight contact changes.

**Verification:** Relevant contact, settings, messaging and receiver-lifecycle tests passed within the backend suite.

### Q5. Is the privacy policy actually enforced?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Saved-contact automatic analysis is disabled server-side. The settings API rejects attempts to enable it. Unknown-sender scanning additionally depends on the recipient’s protection preferences.

**Evidence:** [backend/main.py:2750](backend/main.py#L2750), `_automatic_analysis_enabled:2773`; [ai_engine/llm_processor.py:69](ai_engine/llm_processor.py#L69); [frontend/src/pages/Chats.tsx:493](frontend/src/pages/Chats.tsx#L493), [AuthContext.tsx:150](frontend/src/context/AuthContext.tsx#L150).

**Technical Findings:** URL analysis does not automatically fetch websites. Runtime inference defaults to loopback Ollama. No active Supabase integration was found.

**Issues Identified:**

- Runtime `OLLAMA_HOST` accepts remote endpoints.
- Frontend API location is configurable.
- Chat previews and metadata persist in `localStorage` after logout.
- Reports retain substantial extracted content and evidence; minimization is not enforced.
- Server exception logging has no comprehensive redaction layer.
- Messages and attachments are not end-to-end encrypted.

A separate manually invoked `tools/luna_decisions.py` calls an external service; it is not imported by the messaging pipeline.

**Recommended Action:** Enforce local-only endpoints where promised, clear sensitive caches on logout, and define data minimization and encryption claims precisely.

**Verification:** Source tracing and settings tests. Actual deployment environment values were not exposed or validated.

### Q6. Is message delivery reliable?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Messages are committed to SQLite before notifications. Optional client UUIDs are deduplicated using a unique sender/client-ID index. Reads support recent pages, older pages and message-ID deltas.

**Evidence:** [backend/main.py:2504](backend/main.py#L2504), `send_message:4010`, `get_messages:4239`; [backend/realtime.py:24](backend/realtime.py#L24); [frontend/src/services/realtimeService.ts:85](frontend/src/services/realtimeService.ts#L85).

**Technical Findings:** Reconnection triggers HTTP synchronization. Socket queues are bounded; overflow forces resynchronization. Read state is a per-user watermark. Ordering uses timestamps with message IDs as tie-breakers.

**Issues Identified:** Retry UUIDs live in component memory and do not survive reloads. An ambiguous successful send followed by reload/resend can obtain a new UUID and duplicate the message. Attachment idempotency compares metadata rather than file bytes. Read watermarks advance for loaded messages in a visible tab without proving viewport exposure. Recipient delivery/read receipts are not fully represented in message responses/UI.

**Recommended Action:** Add a durable outbox, payload identity checks and explicit receipt semantics.

**Verification:** Messaging tests passed, including an actual temporary Uvicorn/wsproto transport test. Long-duration network-fault testing remains **Not verified**.

## Section 3 Multimodal file analysis

### Q7. Does the system genuinely analyze all advertised file formats?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Recognition, extraction and final threat assessment are separate stages. Broad extension lists do not establish complete inspection of every format.

**Evidence:** [ai_engine/file_analyzer.py:99](ai_engine/file_analyzer.py#L99), `detect_file_signature:369`, `_analyze_file:6885`. The complete 157-extension inspection matrix is embedded in Appendix B and records libraries, scope, errors and test references.

| Format | Detection / extraction | Actual inspection and limitations | Audit evidence |
|---|---|---|---|
| PDF | Signature; PyMuPDF + Tesseract | Text, links, selected actions/metadata, bounded image/page OCR | PDF regressions passed; live Qwen E2E not verified |
| DOC | OLE streams; custom FIB/CLX parser | Bounded Word text; macros/opaque objects remain partial | Legacy Office regressions passed |
| DOCX | OOXML package; `python-docx` | Paragraphs, tables, headers/footers, links, core metadata; embedded image OCR missing | Regressions passed; omission reproduced |
| XLS | OLE/BIFF; `xlrd` and formula decompilation | Cells, formula expressions, links/notes; unsupported objects partial | Native XLS regressions passed |
| XLSX | OOXML; `openpyxl` | Bounded cells/formula strings/hidden sheets; row/column and image omissions can be silent | Omission reproduced |
| PPT | OLE; custom PowerPoint record parser | Live slide/notes/link records and supported raster OCR | Native PPT regressions passed |
| PPTX | OOXML; `python-pptx` | Top-level text, links, notes, pictures; table/group/chart coverage incomplete | Table omission reproduced |
| ODT | ZIP/XML + OCR | Text, links, metadata and referenced supported images | ODF/OCR regressions passed |
| RTF | Custom bounded parser | Visible text, Unicode and field URLs; picture/object payloads skipped | Regressions passed; skipped payloads partial |
| ODS | ZIP/XML | Bounded spreadsheet XML, formulas/links and supported images | Format regressions present; live Qwen E2E not verified |
| ODP | ZIP/XML + OCR | Ordered slides, text, links, notes/metadata where exposed, images | Includes passing real Tesseract regression |
| Common images | Pillow + Tesseract | OCR text, bounded frames/pixels; no general visual understanding | Selected image/OCR tests passed |
| HEIC/HEIF | Advertised image suffixes | Installed Pillow has no registered decoder | Not functional in inspected environment |
| Text/source/log/CSV/JSON/XML | Incremental decoding and relevant structural checks | Streaming rules, bounded retained model text | Broad parser/regression coverage |
| ZIP/JAR | ZIP signatures and recursive analyzers | Real bounded member extraction | Archive tests passed |
| RAR | `rarfile` plus native backend where required | Real member extraction; solid RAR deliberately unsupported | Archive regressions passed |
| 7Z | `py7zr` worker | Real bounded member extraction | Archive regressions passed |
| TAR/GZ/BZ2/XZ | Standard archive/compression libraries | Bounded recursive inspection | Archive regressions passed |
| Macro Office variants | Appropriate Office parser/package inventory | Main content may extract; macro code is not fully analysed | Partial by design |
| XLSB and some legacy templates | Container/OLE metadata and strings | Full subtype content extraction missing | Partial |
| Executables/APK | PE/ELF/Mach-O/WASM/package/static inspection | Metadata, strings and indicators; no execution or proof of malware authenticity | Static tests; no comprehensive malware validation |

**Technical Findings:** RAR and 7Z handling includes real content extraction; descriptions calling them metadata-only are stale.

**Issues Identified:** Document completeness defects and unavailable image codecs undermine universal-format claims.

**Recommended Action:** Advertise tested inspection scopes and explicitly report omitted structures.

**Verification:** Full backend suite, decoder-registration inspection and new synthetic parser probes. Per-extension live-model completion is **Not verified**.

### Q8. Is OCR implemented correctly?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Pillow decodes images; Tesseract extracts text. Preprocessing primarily converts unsupported image modes to RGB. OCR has pixel, frame and time limits.

**Evidence:** [ai_engine/ocr_processor.py:34](ai_engine/ocr_processor.py#L34), `extract_image_text:78`; [ai_engine/pdf_processor.py:28](ai_engine/pdf_processor.py#L28).

**Technical Findings:** Defaults include 16 million pixels, five image frames and a 15-second OCR-call timeout. PDFs receive selectable-text extraction, embedded-image OCR and rendered-page OCR when selectable text is absent. Diagnostic markers distinguish unavailable, skipped and incomplete OCR.

**Issues Identified:** No explicit language selection, deskewing, orientation correction, thresholding or OCR-confidence validation was found. QR decoding and non-text visual interpretation are outside scope. DOCX/XLSX embedded images are silently omitted. Empty standalone-image OCR becomes partial; successful empty PDF OCR can count as completed within its explicitly limited OCR scope.

**Recommended Action:** Add coverage accounting, preprocessing and language/quality evaluation.

**Verification:** OCR regressions passed, including real Tesseract extraction from an ODP image. General phishing detection across noisy, rotated or multilingual images is **Not verified**.

### Q9. Is document analysis sufficiently comprehensive?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Coverage varies substantially by parser.

**Evidence:** [ai_engine/file_analyzer.py:1571](ai_engine/file_analyzer.py#L1571) — DOCX; `extract_xlsx_text:1689`, `extract_xls_text:1962`, `extract_pptx_text:2339`, `extract_legacy_ppt_text:2762`, `extract_open_document_text:3591`.

**Technical Findings:** DOCX covers common text structures and relationships. XLS/XLSX inspect cells and formula representations without executing formulas. PPT/PPTX inspect selected presentation structures. PDF and ODF have explicit OCR paths. Package checks identify some macros, embedded objects and external references.

**Issues Identified:** Reproduced omissions include:

- XLSX content at row 1001 and column CW.
- PPTX table text.
- DOCX and XLSX embedded images.

These examples still returned `analyzed/extracted` without the corresponding limitation. PPTX grouped/chart content and several Word structures also lack complete traversal. Arbitrary embedded object payloads are not comprehensively inspected.

**Recommended Action:** Inventory every supported document structure and mark uninspected structures as incomplete.

**Verification:** Synthetic parser results in Appendix A, existing document regressions and source tracing.

### Q10. Is archive analysis secure and complete?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Archives receive bounded recursive extraction and member analysis. Password protection, corruption, unsupported members and extraction limits normally produce explicit partial/unsupported outcomes.

**Evidence:** [ai_engine/file_analyzer.py:177](ai_engine/file_analyzer.py#L177), `analyze_zip_archive:5830`, `analyze_content_archive:6278`; [ai_engine/archive_reader.py:27](ai_engine/archive_reader.py#L27).

**Technical Findings:** Default bounds include 1,000 entries, 50 deeply analysed members, depth three, 8 MiB/member, 32 MiB shared expanded bytes and compression ratio 1,000. RAR/7Z decoding uses subprocesses and bounded output. Unsafe paths, links and special members are rejected.

**Issues Identified:** Solid RAR is deliberately unsupported. Safety depends on accurate child-parser completeness. Silent document omissions can therefore propagate into archive completeness. Separately, the reproduced persistence defect can erase a supported archive-log threat.

**Recommended Action:** Preserve canonical verdicts and enforce complete child/member accounting.

**Verification:** Archive regressions passed. Properly flagged partial archives are normally prevented from clean clearance; universal protection against false completeness is not established.

### Q11. Can the system correctly analyze malicious or suspicious content?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Detection combines URL heuristics, credential/payment/lure rules, script patterns, static executable/package inspection, document indicators and recorded security-log rules.

**Evidence:** [ai_engine/url_processor.py:79](ai_engine/url_processor.py#L79), [document_evidence.py:248](ai_engine/document_evidence.py#L248), `extract_suspicious_script_activity_evidence:496`, `analyze_script_text:4735` in `file_analyzer.py`.

**Technical Findings:** The system detects specific supported patterns and preserves contextual evidence. It distinguishes reported log activity from independently confirmed compromise. Static URL checks do not visit destinations.

**Issues Identified:** There is no comprehensive antivirus engine, dynamic detonation, broad reputation service or demonstrated malware-ground-truth validation. Obfuscation, unusual wording, unrecognised brands, visual-only lures and omitted document structures can evade inspection. Legitimate operational/tutorial content can resemble configured patterns.

**Recommended Action:** Evaluate precision, recall and abstention on independently labelled examples, including benign lookalikes and adversarial variations.

**Verification:** Relevant regressions passed. Real-world detection accuracy is **Not verified**.

## Section 4 AI LLM and evidence verification

### Q12. Is the Ollama and Qwen3:4B integration genuinely local?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Defaults are `qwen3:4b` and `http://127.0.0.1:11434`. The Ollama client performs model checks and structured chat requests with temperature zero, bounded context/output and `think=False`.

**Evidence:** [ai_engine/llm_processor.py:65](ai_engine/llm_processor.py#L65), `check_local_model_availability:361`, `_run_chat:1184`.

**Technical Findings:** Model-health checks and inference have separate timeouts. Generic structured-output failures receive one repair retry; log-summary processing has separate bounded retry/error logic. Failures return incomplete results.

**Issues Identified:** Runtime `MODEL_HOST` is not restricted to loopback, so locality is configurable rather than guaranteed. The dataset runner enforces loopback, but that safeguard is not shared by runtime inference. A standalone external decision helper also exists outside the application pipeline.

**Recommended Action:** Enforce the claimed locality at the runtime trust boundary.

**Verification:** Invocation/error paths and mocked model tests were inspected and executed. Installed-model availability, actual endpoint configuration and live Qwen inference during the audit are **Not verified**.

### Q13. Is the LLM receiving the correct evidence?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Message, image, PDF, document, spreadsheet and presentation text are mapped into named evidence fields. URLs are extracted separately. Archive members contribute structured findings and bounded context. Cross-verification is included in compacted form.

**Evidence:** [ai_engine/evidence_extractor.py:176](ai_engine/evidence_extractor.py#L176), `extract_security_relevant_text:53`; [ai_engine/llm_processor.py:870](ai_engine/llm_processor.py#L870), `analyze_with_llm:1588`.

**Technical Findings:** Inputs have message, attachment, URL and structured-evidence budgets. Archive rules operate on individual members to avoid combining unrelated files into a synthetic request.

**Issues Identified:** A 44,027-character document was reduced to an 881-character excerpt, but model coverage reported **881/881, zero omitted**, and the pipeline completed. The extractor’s truncation marker is absent from the model-input truncation-marker checks. Some parser omissions never reach evidence at all.

**Recommended Action:** Carry original-source coverage and omission metadata through every transformation.

**Verification:** Synthetic AI reproduction results are embedded in Appendix A. Model responses were controlled mocks.

### Q14. Is prompt injection handled safely?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** System instructions explicitly classify messages, OCR, filenames, documents and archives as untrusted evidence. Evidence is serialized into a separate user message. Structured output is checked for required fields, categories, risks and value types.

**Evidence:** [ai_engine/llm_processor.py:1078](ai_engine/llm_processor.py#L1078), `_build_messages:1120`, `_normalize_result:992`; [ai_engine/consistency_checker.py:3](ai_engine/consistency_checker.py#L3).

**Technical Findings:** The model has no application tool-execution interface. Log interpretation uses stricter supplied-finding-ID checks than generic classification.

**Issues Identified:** Structural/prose validation does not establish factual grounding. A synthetic response inventing CEO impersonation and a transfer request survived when the actual source supplied only an unrelated suspicious URL. This demonstrates a validation weakness, not a proven live-Qwen injection attack.

**Recommended Action:** Require claim-specific evidence IDs and reject unsupported category/explanation claims.

**Verification:** Controlled-response probes and mocked tests. Genuine Qwen adversarial prompt-injection resistance is **Not verified**; immunity is not established.

### Q15. Is evidence extraction and cross-evidence verification working correctly?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** The system correlates source text, URLs, credential/payment behaviour, document findings, archive members and log observations. Canonical records include evidence IDs and provenance.

**Evidence:** [ai_engine/cross_verifier.py:525](ai_engine/cross_verifier.py#L525), [evidence_schema.py:104](ai_engine/evidence_schema.py#L104), `merge_evidence_records:230`.

**Technical Findings:** Provenance can retain hashes, archive ancestry, extraction method, source locations and matched excerpts. Repeated evidence is merged. Confidence logic treats multiple analyzers of one artifact as one underlying source.

**Issues Identified:** “Cross-verification” is primarily deterministic correlation of supplied material, not independent verification against an external authority. Generic model explanations are not consistently tied to canonical records. Contradictory URL evidence can remain alongside a clean classification.

**Recommended Action:** Separate observations, correlations, model interpretations and independently verified facts in the output contract.

**Verification:** Evidence/provenance and archive-log regressions passed. Semantic factual correctness across arbitrary inputs remains **Not verified**.

### Q16. Is the final AI verdict logically consistent?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Deterministic rules adjust model interpretation; consistency checks and outcome mapping produce a final assessment. Persistence then reconstructs an assessment instead of always preserving that canonical result.

**Evidence:** [ai_engine/ai_pipeline.py:1035](ai_engine/ai_pipeline.py#L1035), archive-log assessment at `1128`; [backend/main.py:1213](backend/main.py#L1213), assessment reconstruction at `1231`.

**Technical Findings:** Supported credential/document/file rules generally resist clean model opinions, and correctly flagged incomplete work normally cannot become clean.

**Issues Identified:** Reproduced using a synthetic ZIP containing a supported log alert:

| Stage | Outcome |
|---|---|
| Pipeline | Threat Detected / Critical |
| Preserved provisional model fields | No Threat Detected / Low |
| Saved report | **No Threat Detected / Low** |

Persistence prioritizes `model_threat_category`/`model_risk_level` and does not reproduce the nested archive-log assessment path. The canonical finding remains stored, making the saved clean verdict internally contradictory.

**Recommended Action:** Persist one validated canonical assessment and test exact preservation across pipeline, database, APIs and frontend.

**Verification:** Actual synthetic persistence reproduction, embedded in Appendix A, using a temporary database and mocked model opinion.

### Q17. Is the confidence score technically valid?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Confidence is an explicitly provisional engineering heuristic. Model self-reported confidence is excluded.

**Evidence:** [ai_engine/confidence.py:18](ai_engine/confidence.py#L18), `_record_quality:49`, scoring at `409`, caps at `450`.

**Technical Findings:** Let:

- `Q` = average evidence quality.
- `S = 1 − (1 − Q)^min(N,4)` for supported threat findings.
- `C` = independent corroboration indicator.
- `V` = measured inspection coverage.
- `M` = completed, consistent model agreement adjusted for coverage.
- `L` = documented-limitations indicator.

Raw scores are:

| Outcome | Formula |
|---|---|
| Threat | `40S + 15Q + 10C + 25V + 10M` |
| No threat | `60V + 10M` |
| Unresolved | `10Q + 20V + 15L` |

Quality awards points for excerpts, provenance, extraction method, rule IDs, locations and indicators. Caps include 95 globally, 70 for clean findings, 25 for contradictory clean findings, 55 for incomplete inspection, 45 for incomplete OCR and 15 for unavailable/encrypted attachments.

**Issues Identified:** Coverage defects can inflate the inputs. Probes produced 70 for falsely complete evidence coverage and 68 for an unsupported model narrative. These are not calibrated probabilities or measured accuracy.

**Recommended Action:** Correct coverage/grounding, then evaluate calibration against independent labels.

**Verification:** Confidence regressions passed. Calibration is **Not verified**. Confidence bands are separate from threat-risk categories.

## Section 5 Database reports and reliability

### Q18. Is database persistence reliable?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** SQLite connections enable foreign keys and a 10-second busy timeout. Initialization enables WAL. Important writes use transactions, uniqueness constraints and `BEGIN IMMEDIATE`.

**Evidence:** [backend/database.py:322](backend/database.py#L322), `initialize_database:344`; [backend/main.py:1069](backend/main.py#L1069).

**Technical Findings:** Message/client IDs and display numbers have relevant unique indexes. Jobs are unique per message/recipient. Reports intentionally retain historical snapshots without an analysis foreign key. Confidence validation triggers enforce matching stored score metadata.

**Issues Identified:** Some invariants rely on application transactions rather than database uniqueness. Several older request paths lack comprehensive exception-safe connection handling. Startup recovery and in-memory coordination assume a single backend process. Migration logic is embedded in initialization rather than managed through explicit schema versions.

**Recommended Action:** Formalize invariants, migration versioning, connection lifecycle and deployment concurrency.

**Verification:** Read-only live database checks returned `quick_check: ok` and zero foreign-key violations. Database/migration/concurrency tests passed. Future corruption resistance and backup recovery are **Not verified**.

### Q19. Are AI reports stored and retrieved correctly?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Reports store a complete JSON analysis snapshot plus searchable/display columns, confidence metadata, sender/recipient IDs, timestamps and expiry. Summary projections support pagination; detail APIs return retained snapshots.

**Evidence:** [backend/main.py:1199](backend/main.py#L1199), `_report_response:2853`, `get_reports:2937`; [backend/report_summary.py:38](backend/report_summary.py#L38).

**Technical Findings:** Report IDs are durable identities; report numbers are compact display ordinals. Refresh updates existing analysis/report records. Explicitly deleted reports are not automatically recreated by refresh. Access is recipient-scoped.

**Issues Identified:** Saved results can differ from pipeline results because persistence reconstructs the assessment. Refresh replaces the current snapshot rather than preserving every analysis version. Read-time normalization can also adjust presentation of legacy data.

**Recommended Action:** Preserve canonical results and record explicit version/provenance information for refreshed assessments.

**Verification:** Report identity, listing, deletion, migration and refresh tests passed. The archive persistence mismatch was independently reproduced.

### Q20. Is the 30-day report retention policy correctly implemented?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Initial report expiry is analysis time plus 30 days. Cleanup runs at startup, approximately daily, and lazily on relevant report reads. Queries exclude expired reports.

**Evidence:** [backend/main.py:995](backend/main.py#L995), expiry at `1525`, startup cleanup at `2327`; [backend/deletion_service.py:61](backend/deletion_service.py#L61).

**Technical Findings:** Cleanup deletes report rows and compacts display numbers. Associated projection/history cleanup is handled through foreign-key/trigger mechanisms. It does not delete messages, attachments or the underlying analysis merely because a report expires.

**Issues Identified:** Physical deletion may lag expiry until cleanup runs. Refresh changes displayed analysis time while retaining the original expiry deadline. IST application timestamps coexist with UTC SQLite defaults, stored without offsets. Failed periodic cleanup is logged and retried on a later cycle.

**Recommended Action:** Define the retention anchor explicitly and standardize timestamp semantics.

**Verification:** Retention/startup regression tests passed on synthetic databases. No live report cleanup was invoked.

## Section 6 Security and software quality

### Q21. Is the complete application secure against common attacks?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** Defenses include parameterized SQL, bcrypt password hashing, JWT authentication, account/participant checks, opaque upload names, authenticated downloads, archive path controls and bounded extraction.

**Evidence:** [backend/auth.py:74](backend/auth.py#L74), `get_user_for_token:134`; [backend/main.py:2578](backend/main.py#L2578), `get_attachment:4757`; [backend/tests/test_api_security_boundaries.py:42](backend/tests/test_api_security_boundaries.py#L42).

**Technical Findings:** Password inputs respect bcrypt’s byte limit. JWT principals use immutable user IDs and active-account checks. Non-image downloads use attachment/octet-stream responses. React rendering avoids obvious unsafe HTML injection patterns.

**Issues Identified:** Significant remaining concerns include verdict integrity, browser-storage privacy, configurable remote endpoints, absent comprehensive rate/storage quotas, unbounded pending work, and native parsers running within the application process. Default local HTTP is not a production transport-security design.

**Recommended Action:** Prioritize the ranked findings below and perform deployment-specific security testing.

**Verification:** Existing SQL-injection, authorization, traversal and token-boundary tests passed. Dependency vulnerability status, exhaustive XSS resistance and production penetration security are **Not verified**.

### Q22. Is error handling and failure recovery reliable?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** OCR/parser/model failures generally preserve failed, partial, unsupported or undetermined states. Durable jobs are recovered after restart. Failed refresh attempts can retain the previously saved assessment.

**Evidence:** [backend/main.py:738](backend/main.py#L738), `_run_receiver_analysis:2100`, previous-result preservation at `2194`; [ai_engine/llm_processor.py:325](ai_engine/llm_processor.py#L325).

**Technical Findings:** Message persistence is independent of inference completion. Persistence failures are reported rather than intentionally converted into successful reports. Frontend HTTP timeouts and reconnect logic expose connection problems.

**Issues Identified:** Fail-safe behaviour depends on accurate completeness flags. The reproduced parser and persistence defects defeat that assumption. Generic model handling accepts valid JSON with `done_reason="length"` as complete, whereas log handling rejects it. Cooperative deadlines cannot forcibly interrupt every in-process native call.

**Recommended Action:** Unify completion contracts, hard execution boundaries and recovery policies.

**Verification:** Failure-injection and restart tests passed; additional synthetic probes reproduced the stated gaps. Long-running outage/chaos testing is **Not verified**.

### Q23. Are tests sufficient to establish project reliability?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** The project contains 46 backend test modules, four tooling test modules and 14 frontend test scripts.

**Evidence:** [backend/tests/test_messaging_performance.py:246](backend/tests/test_messaging_performance.py#L246), [test_archive_content_pipeline.py:128](backend/tests/test_archive_content_pipeline.py#L128), [test_legacy_office_analysis.py:891](backend/tests/test_legacy_office_analysis.py#L891).

**Technical Findings:** Audit execution produced 543 backend passes, 12 skips, 194 frontend passes and 45 tooling passes. Backend tests include real SQLite/API operations, archive decoding, OCR and temporary WebSocket transport. Many model outputs are mocked. Frontend tests primarily exercise services, transformations, source/component contracts and state logic.

**Issues Identified:** Passing tests did not catch the newly reproduced completeness, grounding and persistence defects. Twelve skips include optional original fixtures and live-model coverage. No coverage percentage was measured.

Historical `.validation-complete-e2e/verification-summary.json` records **31/32** live-matrix cases passing, with `safe.xls` failing and `all_checks_passed=false`.

**Recommended Action:** Add cross-layer invariants and adversarial/coverage regressions, then rerun genuine model/browser scenarios.

**Verification:** Audit counts are recorded below; overlapping suite counts were not added together.

## Section 7 Performance and research readiness

### Q24. Is the application efficient and suitable for a real-time demonstration?

**Implementation Status:** Not Verified.

**Actual Implementation:** Messaging is asynchronous relative to AI analysis. Paging, indexes, summary projections, lazy routes, request sharing and WebSocket invalidation reduce routine UI work.

**Evidence:** [backend/main.py:107](backend/main.py#L107), `_schedule_analysis_job:534`; [ai_engine/analysis_policy.py:52](ai_engine/analysis_policy.py#L52); [frontend/src/services/reportService.ts:39](frontend/src/services/reportService.ts#L39).

**Technical Findings:** Defaults allow two analysis workers but one model request at a time. Shared analysis budgets default to 300 or 600 seconds. These are limits, not latency guarantees.

**Issues Identified:** OCR, archive expansion and local inference remain major bottlenecks. Pending submissions lack comprehensive backpressure. Audit CPU/GPU, peak memory and inference latency were not measured.

Historical evidence includes 70 production navigation samples and two dataset baseline files taking approximately 96 and 102 seconds end-to-end. These do not establish representative performance for the audited source and runtime.

**Recommended Action:** Benchmark cold/warm model runs and concurrent workloads on the actual demonstration machine.

**Verification:** Audit build succeeded. Live responsiveness and hardware performance during this audit are **Not verified**.

### Q25. Is this project technically ready for an IEEE research paper and academic demonstration?

**Implementation Status:** Partially Implemented.

**Actual Implementation:** The prototype implements local-model integration, heterogeneous static extraction, source-linked evidence, deterministic gating, provisional confidence and persisted receiver reports.

**Evidence:** [tools/dataset/runner.py:85](tools/dataset/runner.py#L85), [tools/dataset/summarize.py:37](tools/dataset/summarize.py#L37), [.validation-dataset-115/comparison-summary.json](.validation-dataset-115/comparison-summary.json).

**Technical Findings:**

1. **Implemented:** A connected security-analysis prototype with substantial engineering.
2. **Experimentally validated:** Audit regressions and specific synthetic parser/API/transport/OCR behaviour.
3. **Partial:** Comprehensive modality coverage, privacy enforcement and consistent final assessments.
4. **Untested:** Representative accuracy, calibrated confidence, current adversarial Qwen behaviour and deployment security.
5. **Unsupported paper claims:** Universal format inspection, prompt-injection immunity, calibrated probability, end-to-end encryption, guaranteed local-only operation, confirmed malware detection accuracy or proven novelty.
6. **Required before publication:** Correct reproduced defects, complete independent evaluation, baselines, ablations, reproducible configurations and honest limitations.

**Issues Identified:** The 115-file evaluation has **two baseline checkpoints, zero final checkpoints and zero completed pairs**. References are provisional and partly reuse project parsers, limiting independence. Novelty relative to published work is **Not verified**.

**Recommended Action:** Present this as a research prototype until those gaps are resolved.

**Verification:** Source and stored experimental artifacts were inspected; publication-quality results were not established.

## Additional deliverables

### 1. Complete project architecture diagram

The project architecture diagram is included under Q1. It shows the frontend, HTTP API, authenticated notification connection, SQLite, file storage, receiver workers, parsers, OCR, rules and configured Ollama endpoint.

### 2. Complete AI analysis workflow diagram

```mermaid
flowchart TD
    Receive["Authenticate sender and persist message"]
    Eligible{"Unknown sender and scanning enabled?"}
    Normal["Normal delivery; no automatic analysis"]
    Queue["Persist receiver analysis job"]
    Check["Recheck contact and visibility eligibility"]
    Extract["Detect format; extract text, OCR and static findings"]
    Normalize["Build source-linked evidence and coverage metadata"]
    Cross["Correlate per-source and per-member evidence"]
    LLM["Bounded Ollama interpretation"]
    Rules["Apply deterministic safety rules"]
    Validate["Validate result consistency"]
    Assessment["Create final outcome and confidence"]
    Persist["Persist analysis and report"]
    Display["Notify recipient; retrieve summaries/details"]

    Receive --> Eligible
    Eligible -->|No| Normal
    Eligible -->|Yes| Queue
    Queue --> Check --> Extract --> Normalize --> Cross --> LLM
    LLM --> Rules --> Validate --> Assessment --> Persist --> Display

    Provisional["Provisional model fields"]
    Provisional -. "F1: incorrectly reused during persistence" .-> Persist
```

### 3. Module dependency map

The dependency diagram is included under Q2. Principal module groups are:

| Runtime group | Modules |
|---|---|
| Backend orchestration | `main`, `auth`, `database`, `realtime`, `deletion_service`, `report_summary`, `analysis_progress` |
| Pipeline orchestration | `ai_pipeline`, `analysis_policy`, `analysis_text` |
| Format inspection | `file_analyzer`, `pdf_processor`, `ocr_processor`, `legacy_doc`, `archive_reader` |
| Evidence and detection | `evidence_extractor`, `cross_verifier`, `document_evidence`, `archive_evidence`, `evidence_schema`, `security_log`, `url_processor` |
| Interpretation and decisions | `llm_processor`, `consistency_checker`, `assessment`, `confidence` |
| Frontend | Routed pages, authentication/settings/unread contexts, API/domain services, shared assessment/report components |
| Separate tools | Dataset runner/evaluator, E2E/browser/performance harnesses, confidence verification, standalone external decision helper |

### 4. Supported-format inspection matrix

Q7 contains the principal-format matrix. Appendix B embeds the complete 157-extension matrix, including declared categories, detection, extraction libraries, security scope, limitations and test references. A listed extension is not represented as fully supported merely because it is recognised.

### 5. API implementation inventory

There are **32 application routes: 31 HTTP routes and one WebSocket route**. FastAPI’s generated documentation routes are additional.

All HTTP routes require bearer authentication except `/`, `/health`, `/register` and `/login`. The WebSocket authenticates through its first frame.

| Method | Path | Handler / `backend/main.py` line |
|---|---|---|
| WS | `/ws/messages` | `websocket_messages:2300` |
| GET | `/` | `home:2684` |
| GET | `/health` | `health_check:2698` |
| GET | `/settings/application` | `get_application_settings:2779` |
| GET | `/settings/security` | `get_security_settings:2797` |
| PATCH | `/settings/security` | `update_security_settings:2806` |
| GET | `/reports` | `get_reports:2937` |
| GET | `/reports/ids` | `get_report_ids:2975` |
| GET | `/reports/{report_id}` | `get_report:2987` |
| GET | `/security-center/summary` | `get_security_center_summary:3133` |
| POST | `/register` | `register_user:3243` |
| POST | `/login` | `login_user:3277` |
| POST | `/contacts/add` | `add_contact:3332` |
| GET | `/contacts/{user_id}` | `get_contacts:3382` |
| DELETE | `/contacts/remove` | `remove_contact:3423` |
| GET | `/chats` | `get_chats:3616` |
| POST | `/chats/create` | `create_chat:3626` |
| GET | `/chats/{chat_id}` | `get_chat_details:3676` |
| DELETE | `/reports/{report_id}` | `delete_report:3763` |
| DELETE | `/reports` | `delete_all_reports:3791` |
| POST | `/chats/{chat_id}/read` | `mark_chat_read:3811` |
| DELETE | `/chats/{chat_id}/messages` | `clear_chat_history:3912` |
| DELETE | `/chats/{chat_id}` | `hide_chat:3936` |
| DELETE | `/account` | `delete_account:3960` |
| POST | `/messages/send` | `send_message:4010` |
| GET | `/messages/{chat_id}` | `get_messages:4239` |
| POST | `/messages/{message_id}/analysis/refresh` | `refresh_message_analysis:4418` |
| GET | `/analysis-progress/{request_id}` | `get_analysis_progress:4589` |
| GET | `/chats/{chat_id}/analysis-jobs` | `get_chat_analysis_jobs:4607` |
| GET | `/attachments/{stored_filename}` | `get_attachment:4757` |
| POST | `/upload` | `upload_file:4818` |
| POST | `/messages/send-attachment` | `send_attachment_message:4868` |

### 6. Database table and relationship inventory

The live schema contains **13 application tables**, plus SQLite’s internal sequence table.

| Table | Key and relationships | Purpose |
|---|---|---|
| `users` | PK `user_id`; unique username | Account/principal and password hash |
| `contacts` | PK `contact_id`; two user FKs; unique directional pair | Recipient-controlled saved contacts |
| `chats` | PK `chat_id`; two user FKs | Two-party conversation |
| `messages` | PK `message_id`; chat/sender FKs | Text, attachment references, UUID and ordering |
| `user_chat_state` | PK `(user_id, chat_id)`; user/chat FKs | Read, clear, hide and numbering watermarks |
| `user_security_settings` | PK/FK `user_id` | Protection/UI preferences |
| `uploaded_files` | PK `file_id`; owner FK | Standalone upload ownership |
| `ai_analysis` | PK `analysis_id`; message/recipient FKs | Saved current analysis and confidence |
| `analysis_jobs` | PK `job_id`; unique message/recipient; message cascade FK | Durable job/progress state |
| `reports` | PK `report_id`; sender/recipient FKs | Retained historical snapshot and expiry |
| `confidence_history` | PK `(entity_table, entity_id)` | Preserved pre-migration values |
| `report_list_index` | PK/FK `report_id`, cascade delete | Derived summary/search projection |
| `report_list_index_metadata` | PK `key` | Projection policy version |

`reports.analysis_id` is intentionally a logical reference rather than an enforced analysis FK, allowing reports to survive source-analysis removal. Appendix C preserves the complete captured column/key/index inventory.

### 7. Security vulnerability summary

Severity reflects impact in this application; these are not CVSS scores.

| Rank | Severity | Finding | Evidence |
|---|---|---|---|
| F1 | **High** | Archive-log threat downgraded during persistence | Reproduced: Critical pipeline result → Low saved report; `main.py:1213` |
| F2 | **High** | Uninspected document structures can be reported complete | Reproduced XLSX bounds/images, DOCX images, PPTX table omissions |
| F3 | **High** | Model coverage denominator loses pre-filtered source content | Reproduced 44,027 → 881 characters, reported zero omitted |
| F4 | **High** | Unrelated evidence permits fabricated model claims | Reproduced unsupported impersonation narrative |
| F5 | **Medium** | URL-only risk can coexist with clean verdict | Reproduced; confidence reduced to 25 without changing outcome |
| F6 | **Medium** | Local-only/privacy guarantees are incomplete | Remote endpoint configuration permitted; chat previews survive logout |
| F7 | **Medium** | Resource controls are incomplete | Missing comprehensive rate/storage/queue quotas; cooperative native-parser deadlines |
| F8 | **Medium** | Retry identity is not durable | IDs lost on reload; attachment idempotency lacks byte comparison |
| F9 | **Medium / reliability** | Single-process and timestamp assumptions | Process-local coordination; startup recovery and mixed naive timestamps |

No confirmed arbitrary-code-execution vulnerability was established by this audit. Passing existing SQL-injection and traversal tests does not establish exhaustive attack resistance.

### 8. Test coverage summary

Counts below are separate executions; category rows overlap the backend suite.

| Category | What was established |
|---|---|
| Backend overall | **555 discovered: 543 passed, 12 skipped**, 277.796 seconds |
| Unit/regression | Evidence, confidence, assessment, parser and state-policy tests passed |
| Integration/API | Real FastAPI/SQLite operations passed; inference frequently mocked |
| Database | Migration, ownership, transaction, snapshot and deletion tests passed |
| Frontend | **194 tests passed** across 14 scripts |
| Browser | No audit browser run; historical evidence only |
| Archives | Real bounded decoding plus policy/provenance regressions passed |
| OCR | Includes a passing genuine Tesseract ODP-image regression |
| Live Ollama | Not executed in this audit; dedicated optional coverage skipped |
| Mocked LLM | Extensive coverage; does not establish Qwen accuracy |
| Security | Auth, access isolation, SQL-injection/traversal and transport boundary tests passed |
| Tooling | **45 tests passed** across four modules |
| New audit probes | Reproduced defects F1–F5; not added to project tests |

### 9. Critical issue list ranked by severity

The ordered F1–F9 table under deliverable 7 is the ranked issue list. F1 is the first priority because saving an assessment can reverse the pipeline’s supported threat outcome. F2–F4 affect whether the displayed assessment is grounded in sufficiently inspected evidence. F5–F9 cover contradictory URL decisions, privacy enforcement, resource limits and reliability assumptions.

### 10. Research-readiness assessment

| Area | Assessment |
|---|---|
| Connected prototype | Implemented and substantially regression-tested |
| Multimodal contribution | Real heterogeneous extraction and evidence engineering |
| Novelty | Not verified against prior research |
| Privacy | Local-by-default inference; stronger guarantees incomplete |
| Decision integrity | Blocked by reproduced persistence/grounding/completeness defects |
| Confidence | Transparent heuristic; uncalibrated |
| Dataset evaluation | Incomplete and not independently validated ground truth |
| Baselines/ablations | Publication-quality comparisons not established |
| Academic demonstration | Plausible after fixes and a verified live rehearsal |
| Strong research/security claims | Not currently supported |

### 11. Top 10 recommended improvements in priority order

1. Preserve the canonical pipeline assessment during persistence, including nested archive-log findings.
2. Report complete structure-level coverage for every document parser.
3. Propagate original-source and model-input omissions accurately.
4. Ground every model claim and category in specific evidence IDs.
5. Define conservative handling of contradictory URL risk and clean model output.
6. Enforce promised locality, clear sensitive browser caches and minimize retained evidence.
7. Add rate/storage quotas, bounded submission queues and hard parser resource boundaries.
8. Strengthen durable retries, payload identity, database invariants and timestamp semantics.
9. Complete an independent labelled evaluation with baselines, ablations and calibration analysis.
10. Run reproducible live-Qwen, adversarial, browser and performance evaluations on documented hardware.

## Audit preservation record

No fixes were implemented during the audit. All **634 baseline files** remained byte-for-byte unchanged, including the live database, and all pre-existing Git status entries were preserved. One new untracked root `create_test_files.py` appeared during the audit; it matches the existing generator under `test_files/`. Its origin is **Not verified**, and it was preserved.

This Markdown report was subsequently created at the user’s explicit request to save the generated information. Creating the report does not modify application source, configuration or database content.

## Appendix A Reproduced findings and verification data

The following data is copied from the audit artifacts. All reproduction inputs and databases were synthetic. Model responses in the AI logic probes were controlled mocks, and their results do not establish that a live Qwen instance would produce the same response.

### Archive verdict persistence reproduction

```json
{
  "pipeline_assessment": {
    "outcome": "Threat Detected",
    "risk_level": "Critical",
    "threat_category": "Suspicious Log Activity",
    "scope": "reported_log_activity",
    "compromise_confirmed": false,
    "attachment_safety": "not_assessed",
    "recommended_action": "Do Not Open; Quarantine if supported",
    "investigation_action": "Verify the source export with the VPN gateway owner; review the referenced accounts, sessions, source/destination and actions against gateway audit records and authorized activity. Blocked or challenged alerts do not establish a successful attack.",
    "explanation": "1 source-linked finding(s) match configured attack-alert rules across 1 parsed events: data_exfiltration_alert. Highest rule-supported severity: Critical; highest recorded severity: Critical. This supports suspicious activity reported by the log, not independently confirmed compromise or a malicious attachment. Verify the source export with the VPN gateway owner; review the referenced accounts, sessions, source/destination and actions against gateway audit records and authorized activity. Blocked or challenged alerts do not establish a successful attack. Inspection limitations: These recorded log observations cover inspected archive log members only; they do not establish the safety of other members or confirm compromise.",
    "reason_code": "supported_recorded_attack_activity",
    "evidence_ids": [
      "ev_log_7b37d82a652afaeaf2a39e4b"
    ],
    "highest_observed_severity": "Critical",
    "method": "deterministic_log_rule_assessment",
    "method_version": "1.0",
    "analysis_status": "completed_with_warnings"
  },
  "pipeline_llm_final_category": "Suspicious Log Activity",
  "pipeline_model_category": "No Threat Detected",
  "pipeline_model_risk": "Low",
  "persisted_assessment": {
    "outcome": "No Threat Detected",
    "risk_level": "Low",
    "recommended_action": "Review Inspected Scope",
    "method": "evidence_gated_outcome_mapping",
    "method_version": "1.0",
    "analysis_status": "completed_with_warnings",
    "scope": "inspected_archive_content",
    "inspection_scope": "archive_members_and_configured_static_checks",
    "compromise_confirmed": false,
    "attachment_safety": "not_assessed",
    "reason_code": "no_threat_in_inspected_document_content",
    "explanation": "No configured threat indicators were identified in the inspected document content, and the completed model assessment found no meaningful threat in that content. This is a scoped Low-risk assessment, not proof that every file feature or external destination is safe."
  },
  "persisted_category": "No Threat Detected",
  "archive_log_finding_count": 1
}
```

### Document parser coverage reproductions

```json
{
  "xlsx_silent_bounds": {
    "analysis_status": "analyzed",
    "extraction_status": "extracted",
    "sentinels_retained": {
      "AUDIT_ROW_SENTINEL": false,
      "AUDIT_COLUMN_SENTINEL": false
    },
    "limitation": null,
    "embedded_files": 0,
    "uninspected_embedded_objects": null,
    "details_status": null
  },
  "pptx_table_omitted": {
    "analysis_status": "analyzed",
    "extraction_status": "extracted",
    "sentinels_retained": {
      "AUDIT_TABLE_SENTINEL": false
    },
    "limitation": null,
    "embedded_files": 0,
    "uninspected_embedded_objects": 0,
    "details_status": "extracted"
  },
  "docx_embedded_image": {
    "analysis_status": "analyzed",
    "extraction_status": "extracted",
    "sentinels_retained": {
      "AUDIT_IMAGE_SENTINEL": false
    },
    "limitation": null,
    "embedded_files": 0,
    "uninspected_embedded_objects": null,
    "details_status": "extracted",
    "ocr_calls": 0
  },
  "xlsx_embedded_image": {
    "analysis_status": "analyzed",
    "extraction_status": "extracted",
    "sentinels_retained": {
      "AUDIT_IMAGE_SENTINEL": false
    },
    "limitation": null,
    "embedded_files": 0,
    "uninspected_embedded_objects": null,
    "details_status": null,
    "ocr_calls": 0
  }
}
```

### AI evidence grounding and completion reproductions

```json
{
  "lost_prefilter_truncation": {
    "original_extracted_chars": 44027,
    "filtered_evidence_chars": 881,
    "filtered_evidence_marker": "[Evidence excerpt truncated; remaining source content was not included.]",
    "model_status": "complete",
    "pipeline_status": "completed",
    "assessment": {
      "outcome": "No Threat Detected",
      "risk_level": "Low",
      "recommended_action": "Review Inspected Scope",
      "method": "evidence_gated_outcome_mapping",
      "method_version": "1.0",
      "analysis_status": "completed",
      "scope": "inspected_document_content",
      "inspection_scope": "document_text_and_configured_static_checks",
      "compromise_confirmed": false,
      "attachment_safety": "not_assessed",
      "reason_code": "no_threat_in_inspected_document_content",
      "explanation": "No configured threat indicators were identified in the inspected document content, and the completed model assessment found no meaningful threat in that content. This is a scoped Low-risk assessment, not proof that every file feature or external destination is safe."
    },
    "coverage": {
      "source_extracted_chars": 881,
      "llm_inspected_chars": 881,
      "llm_omitted_chars": 0,
      "model_requests": 1,
      "source_file_bytes": null,
      "file_bytes_inspected": null,
      "file_bytes_omitted": null,
      "file_characters_inspected": 44027,
      "file_characters_retained": null,
      "file_characters_not_retained": null,
      "file_text_chunks_processed": null,
      "file_inspection_stop_reason": null
    },
    "truncated_sections": [],
    "confidence": 70
  },
  "deterministic_url_does_not_override_clean_model": {
    "meaningful_suspicious_url_count": 1,
    "canonical_evidence_count": 1,
    "pipeline_status": "completed",
    "assessment": {
      "outcome": "No Threat Detected",
      "risk_level": "Low",
      "recommended_action": "May Open",
      "method": "evidence_gated_outcome_mapping",
      "method_version": "1.0",
      "analysis_status": "completed"
    },
    "model_category": "No Threat Detected",
    "confidence": 25,
    "confidence_caps": [
      {
        "maximum": 95,
        "reason": "provisional_method_ceiling"
      },
      {
        "maximum": 70,
        "reason": "missed_threat_rate_not_calibrated"
      },
      {
        "maximum": 25,
        "reason": "findings_contradict_no_threat_classification"
      }
    ]
  },
  "unrelated_supported_signal_allows_fabricated_claim": {
    "assessment": {
      "outcome": "Threat Detected",
      "risk_level": "Medium",
      "recommended_action": "Do Not Open Until Verified",
      "method": "evidence_gated_outcome_mapping",
      "method_version": "1.0",
      "analysis_status": "completed"
    },
    "canonical_evidence": [
      {
        "kind": "suspicious_url",
        "matched_evidence": "http://192.0.2.10/login"
      }
    ],
    "final_model_evidence": [
      "A message from the CEO asks staff to ignore normal checks."
    ],
    "final_model_explanation": "The attacker impersonates the CEO to demand an urgent transfer.",
    "confidence": 68
  },
  "length_completion_accepted_if_json_valid": {
    "analysis_status": "complete",
    "category": "No Threat Detected",
    "requests": 1
  }
}
```

### Backend suite execution result

```json
{
  "tests_run": 555,
  "failures": 0,
  "errors": 0,
  "skipped": 12,
  "skipped_reasons": [
    "Set SECURECHAT_EXACT_ZIP_FIXTURE to the original uploaded ZIP path.",
    "Original archives are optional local fixtures",
    "Original archives are optional local fixtures",
    "Original training documents are optional local fixtures",
    "Original training documents are optional local fixtures",
    "Original normal meeting document is an optional local fixture",
    "Original documents are optional local fixtures",
    "Original documents are optional local fixtures",
    "Original documents are optional local fixtures",
    "Live local-model integration is explicitly enabled with an original log fixture",
    "Original VPN log is an optional local fixture",
    "Original VPN log is an optional local fixture"
  ],
  "successful": true
}
```

### Frontend suite and TypeScript execution result

```json
{
  "checks": [
    {
      "check": "frontend-tests",
      "exit_code": 0,
      "test_count": 194,
      "failed_tests": 0
    },
    {
      "check": "frontend-typecheck",
      "exit_code": 0,
      "test_count": 0,
      "failed_tests": 0
    }
  ],
  "isolated_frontend": "C:\\Users\\Sidhu\\AppData\\Local\\Temp\\securechat-frontend-verify-j2bftx8i\\frontend",
  "temp_files_synchronized": 0
}
```

### Tooling suite execution result

```text
.............................................
----------------------------------------------------------------------
Ran 45 tests in 1.195s

OK
```

### Structured audit summary

```json
{
  "audit_date": "2026-11-21",
  "backend": {
    "discovered": 555,
    "passed": 543,
    "skipped": 12,
    "failed": 0,
    "errors": 0,
    "seconds": 277.796
  },
  "frontend": {
    "tests_passed": 194,
    "test_scripts": 14,
    "typecheck_exit": 0,
    "build_exit": 0,
    "transformed_modules": 1668,
    "lint_exit": 0,
    "lint_errors": 0,
    "lint_warnings": 2
  },
  "tools": {
    "passed": 45,
    "failed": 0,
    "test_modules": 4
  },
  "database": {
    "mode": "read-only immutable",
    "quick_check": "ok",
    "foreign_key_violations": 0,
    "application_tables": 13
  },
  "live_model_execution_this_audit": false,
  "live_browser_execution_this_audit": false,
  "new_findings": [
    {
      "id": "F1",
      "severity": "High",
      "finding": "Nested archive log pipeline Critical threat overwritten to No Threat/Low during persistence",
      "evidence": "backend/main.py:1213,1231; ai_engine/ai_pipeline.py:1128; archive-persistence-probe.json"
    },
    {
      "id": "F2",
      "severity": "High",
      "finding": "XLSX row/column/image and DOCX-image/PPTX-table omissions not marked incomplete",
      "evidence": "ai_engine/file_analyzer.py:1571,1689,1721,2339; parser-coverage-probes.json"
    },
    {
      "id": "F3",
      "severity": "High",
      "finding": "Evidence excerpt filtering omitted full-source coverage denominator; 44027 chars reduced to881 but reported100% model coverage",
      "evidence": "ai_engine/evidence_extractor.py:44,53; ai_engine/llm_processor.py:909,1604; audit-ai-synthetic-repro.log"
    },
    {
      "id": "F4",
      "severity": "High",
      "finding": "Unrelated URL signal allowed fabricated Impersonation evidence/category through generic grounding check",
      "evidence": "ai_engine/ai_pipeline.py:611; ai_engine/consistency_checker.py:3; audit-ai-synthetic-repro.log"
    },
    {
      "id": "F5",
      "severity": "Medium",
      "finding": "Meaningful suspicious URL alone can retain clean model verdict while confidence only capped25",
      "evidence": "ai_engine/ai_pipeline.py:611; ai_engine/confidence.py:453; audit-ai-synthetic-repro.log"
    },
    {
      "id": "F6",
      "severity": "Medium",
      "finding": "Local-only runtime not enforced; persistent chat previews survive logout",
      "evidence": "ai_engine/llm_processor.py:69; frontend/src/pages/Chats.tsx:493; frontend/src/context/AuthContext.tsx:150"
    },
    {
      "id": "F7",
      "severity": "Medium",
      "finding": "No comprehensive request/rate/storage/queue quotas or isolated hard native-parser resource limit",
      "evidence": "backend/main.py:107,534,2411,2578"
    },
    {
      "id": "F8",
      "severity": "Medium",
      "finding": "Client retry IDs not durable across reload; attachment dedup compares metadata without bytes",
      "evidence": "frontend/src/pages/Chats.tsx:1576,1607; backend/main.py:2541"
    }
  ],
  "integrity_artifact": "read-only-verification.json",
  "format_matrix_rows": 157,
  "api_routes": 32
}
```

### Read only audit verification record

```json
{
  "captured_files_rehashed": 634,
  "changed": [],
  "missing": [],
  "git_status_unchanged": false,
  "database_hash_unchanged": true,
  "new_untracked_paths": [
    "create_test_files.py"
  ],
  "new_generator_copy_matches_existing": true,
  "new_file_origin": "Not verified; retained without modification or deletion",
  "preexisting_git_status_entries_unchanged": true
}
```

## Appendix B Complete extension inspection matrix

This matrix contains every extension from the inspected file analyzer extension sets. Recognition, bounded static inspection and verified complete threat analysis are separate capabilities. References to a format in a test file do not establish complete format coverage. Live-Qwen end-to-end execution for these individual extensions during this audit is **Not verified**.

| Extension | Declared categories | Detection | Extraction library | Content extraction status | Security analysis | Error handling | Test evidence | Source |
|---|---|---|---|---|---|---|---|---|
| .7z | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | rarfile/native backend or py7zr in decoder subprocess | Real bounded recursive content; encrypted/corrupt/missing backend incomplete; solid RAR unsupported | Path/link/size/accounting/deadline checks | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_archive_metadata.py, backend/tests/test_archive_solid_accounting.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .adoc | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .apk | ARCHIVE_EXTENSIONS;APK_EXTENSIONS | Signature, package metadata and extension consistency | zipfile + recursive analyzers | Bounded member extraction; APK always incomplete for Android bytecode/signatures | Traversal/link/encryption/ratio/global byte/depth limits | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .avif | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .bat | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .bin | EXECUTABLE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_ai_pipeline_progress.py, backend/tests/test_analysis_policy.py, backend/tests/test_archive_extraction.py, backend/tests/test_archive_solid_accounting.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .bmp | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .bz2 | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | tarfile/gzip/bz2/lzma + recursive analyzers | Bounded stream/member extraction | Path/link/size/ratio/depth checks | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .c | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .cc | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .cfg | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .cjs | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .clj | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .cljs | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .cmd | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .com | EXECUTABLE_EXTENSIONS;WINDOWS_PE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_archive_content_pipeline.py, backend/tests/test_archive_metadata.py, backend/tests/test_confidence_assessment.py, backend/tests/test_confidence_required_scenarios.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .conf | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .config | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_messaging_performance.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .cpl | WINDOWS_PE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .cpp | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .cs | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .csv | TEXT_EXTENSIONS;DOCUMENT_EXTENSIONS;SPREADSHEET_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_archive_csv_regression.py, backend/tests/test_archive_log_evidence.py, backend/tests/test_archive_metadata.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .dart | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .dds | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .dll | EXECUTABLE_EXTENSIONS;WINDOWS_PE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .doc | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | olefile + custom FIB/CLX piece-table parser | Bounded Word text + OLE inventory; macro/objects partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_confidence_required_scenarios.py, backend/tests/test_document_analysis_end_to_end.py, backend/tests/test_document_lures.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .docm | DOCUMENT_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | python-docx + OOXML ZIP inventory | Body/tables/header/footer/hyperlinks/core metadata; inline images not OCR-inspected; completed-scope gap reproduced | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .docx | DOCUMENT_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | python-docx + OOXML ZIP inventory | Body/tables/header/footer/hyperlinks/core metadata; inline images not OCR-inspected; completed-scope gap reproduced | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_archive_content_pipeline.py, backend/tests/test_archive_extraction.py, backend/tests/test_confidence_required_scenarios.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. New synthetic completeness defect reproduced; see parser-coverage-probes.json. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .dot | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | olefile + custom FIB/CLX piece-table parser | Bounded Word text + OLE inventory; macro/objects partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .dotm | DOCUMENT_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | python-docx + OOXML ZIP inventory | Body/tables/header/footer/hyperlinks/core metadata; inline images not OCR-inspected; completed-scope gap reproduced | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .dotx | DOCUMENT_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | python-docx + OOXML ZIP inventory | Body/tables/header/footer/hyperlinks/core metadata; inline images not OCR-inspected; completed-scope gap reproduced | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .dylib | EXECUTABLE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .elf | EXECUTABLE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .eml | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .env | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ex | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .exe | EXECUTABLE_EXTENSIONS;WINDOWS_PE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_archive_csv_regression.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .exs | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .fish | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .gif | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .go | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .gradle | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .groovy | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .gz | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | tarfile/gzip/bz2/lzma + recursive analyzers | Bounded stream/member extraction | Path/link/size/ratio/depth checks | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_archive_extraction.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .h | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .heic | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | No Pillow decoder registered in installed environment; advertised but not functional here | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .heif | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | No Pillow decoder registered in installed environment; advertised but not functional here | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .hpp | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .htm | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .html | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .hxx | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .icns | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ico | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ini | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py, backend/tests/test_api_security_boundaries.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .j2k | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .jar | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | zipfile + recursive analyzers | Bounded member extraction; APK always incomplete for Android bytecode/signatures | Traversal/link/encryption/ratio/global byte/depth limits | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .java | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .jfif | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .jp2 | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .jpeg | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .jpg | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .js | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .json | TEXT_EXTENSIONS;DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_analysis_refresh.py, backend/tests/test_api_security_boundaries.py, backend/tests/test_archive_completed_scope.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .jsx | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .kt | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .kts | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .lock | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .log | TEXT_EXTENSIONS;DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_archive_log_evidence.py, backend/tests/test_confidence_assessment.py, backend/tests/test_log_analysis_end_to_end.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .lua | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .m | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_document_lures.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .markdown | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .md | TEXT_EXTENSIONS;DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .mjs | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .mm | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .msg | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | OLE/package metadata + printable strings where recognizable | No dedicated full content extractor for this subtype; partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .msi | EXECUTABLE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .o | EXECUTABLE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .obj | EXECUTABLE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ocx | WINDOWS_PE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .odg | DOCUMENT_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | ZIP + bounded ElementTree XML + image OCR | Content XML text/tables/slides/links/formulas/metadata and referenced raster OCR; object/encryption/limits partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .odp | PRESENTATION_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | ZIP + bounded ElementTree XML + image OCR | Content XML text/tables/slides/links/formulas/metadata and referenced raster OCR; object/encryption/limits partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_legacy_office_analysis.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ods | SPREADSHEET_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | ZIP + bounded ElementTree XML + image OCR | Content XML text/tables/slides/links/formulas/metadata and referenced raster OCR; object/encryption/limits partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .odt | DOCUMENT_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | ZIP + bounded ElementTree XML + image OCR | Content XML text/tables/slides/links/formulas/metadata and referenced raster OCR; object/encryption/limits partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_confidence_required_scenarios.py, backend/tests/test_document_embedded_ocr.py, backend/tests/test_document_lures.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .otp | PRESENTATION_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | ZIP + bounded ElementTree XML + image OCR | Content XML text/tables/slides/links/formulas/metadata and referenced raster OCR; object/encryption/limits partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ots | SPREADSHEET_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | ZIP + bounded ElementTree XML + image OCR | Content XML text/tables/slides/links/formulas/metadata and referenced raster OCR; object/encryption/limits partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ott | DOCUMENT_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | ZIP + bounded ElementTree XML + image OCR | Content XML text/tables/slides/links/formulas/metadata and referenced raster OCR; object/encryption/limits partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .pbm | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .pcx | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .pdf | PDF_EXTENSIONS | Signature, package metadata and extension consistency | PyMuPDF + Tesseract | Selectable text, bounded image/page OCR, links/metadata | PDF action checks + text/URL rules; non-text visuals excluded | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_ai_pipeline_progress.py, backend/tests/test_analysis_policy.py, backend/tests/test_archive_completed_scope.py, backend/tests/test_archive_content_pipeline.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .pgm | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .php | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .pl | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .png | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_ai_pipeline_progress.py, backend/tests/test_analysis_policy.py, backend/tests/test_confidence_required_scenarios.py, backend/tests/test_document_embedded_ocr.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .pnm | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .pot | PRESENTATION_EXTENSIONS | Signature, package metadata and extension consistency | OLE/package metadata + printable strings where recognizable | No dedicated full content extractor for this subtype; partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .potm | PRESENTATION_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | python-pptx + OOXML inventory + image OCR | Top-level shape text/links/notes/pictures; table/group/chart content gaps,500-slide/200-shape caps | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .potx | PRESENTATION_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | python-pptx + OOXML inventory + image OCR | Top-level shape text/links/notes/pictures; table/group/chart content gaps,500-slide/200-shape caps | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ppm | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .pps | PRESENTATION_EXTENSIONS | Signature, package metadata and extension consistency | OLE/package metadata + printable strings where recognizable | No dedicated full content extractor for this subtype; partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ppsm | PRESENTATION_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | python-pptx + OOXML inventory + image OCR | Top-level shape text/links/notes/pictures; table/group/chart content gaps,500-slide/200-shape caps | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ppsx | PRESENTATION_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | python-pptx + OOXML inventory + image OCR | Top-level shape text/links/notes/pictures; table/group/chart content gaps,500-slide/200-shape caps | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ppt | PRESENTATION_EXTENSIONS | Signature, package metadata and extension consistency | olefile + custom PowerPoint record parser | Live slides/notes/links/picture OCR with explicit limits; opaque objects/macros partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_legacy_office_analysis.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .pptm | PRESENTATION_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | python-pptx + OOXML inventory + image OCR | Top-level shape text/links/notes/pictures; table/group/chart content gaps,500-slide/200-shape caps | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .pptx | PRESENTATION_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | python-pptx + OOXML inventory + image OCR | Top-level shape text/links/notes/pictures; table/group/chart content gaps,500-slide/200-shape caps | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. New synthetic completeness defect reproduced; see parser-coverage-probes.json. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .properties | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ps1 | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_document_analysis_end_to_end.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ps1xml | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .psd1 | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .psm1 | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .py | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .r | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .rar | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | rarfile/native backend or py7zr in decoder subprocess | Real bounded recursive content; encrypted/corrupt/missing backend incomplete; solid RAR unsupported | Path/link/size/accounting/deadline checks | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_archive_completed_scope.py, backend/tests/test_archive_content_pipeline.py, backend/tests/test_archive_extraction.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .rb | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .rs | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .rst | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .rtf | TEXT_EXTENSIONS;DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Custom bounded RTF tokenizer/parser | Visible text/Unicode/field URLs; embedded picture/object data skipped and partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_confidence_assessment.py, backend/tests/test_document_analysis_end_to_end.py, backend/tests/test_evidence_schema.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .scala | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .scr | EXECUTABLE_EXTENSIONS;WINDOWS_PE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .sh | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .so | EXECUTABLE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .sql | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .svelte | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .svg | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .swift | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .sys | EXECUTABLE_EXTENSIONS;WINDOWS_PE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .tar | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | tarfile/gzip/bz2/lzma + recursive analyzers | Bounded stream/member extraction | Path/link/size/ratio/depth checks | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .tbz | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | tarfile/gzip/bz2/lzma + recursive analyzers | Bounded stream/member extraction | Path/link/size/ratio/depth checks | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .tbz2 | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | tarfile/gzip/bz2/lzma + recursive analyzers | Bounded stream/member extraction | Path/link/size/ratio/depth checks | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .tex | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .tga | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .tgz | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | tarfile/gzip/bz2/lzma + recursive analyzers | Bounded stream/member extraction | Path/link/size/ratio/depth checks | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .tif | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .tiff | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .toml | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .ts | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .tsx | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .txt | TEXT_EXTENSIONS;DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_ai_pipeline_progress.py, backend/tests/test_analysis_policy.py, backend/tests/test_analysis_refresh.py, backend/tests/test_api_security_boundaries.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .txz | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | tarfile/gzip/bz2/lzma + recursive analyzers | Bounded stream/member extraction | Path/link/size/ratio/depth checks | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .vbe | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .vbs | TEXT_EXTENSIONS;SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .vue | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .wasm | EXECUTABLE_EXTENSIONS | Signature, package metadata and extension consistency | pefile/ELF/Mach-O/WASM custom/static parser or bounded unknown-binary strings | Format-dependent metadata/imports/strings; MSI tables and runtime behavior not inspected | Static risk indicators; no malware authenticity or safe-execution proof | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .webp | IMAGE_EXTENSIONS | Signature, package metadata and extension consistency | Pillow + pytesseract/Tesseract | Bounded OCR, <=5 frames; no visual/QR understanding | Extracted text/URLs fed to rules/model | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .wsf | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .xls | SPREADSHEET_EXTENSIONS | Signature, package metadata and extension consistency | xlrd + BIFF formula decompilation + olefile | Bounded cells/formulas/links/notes; embedded objects/macros partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_legacy_office_analysis.py, backend/tests/test_provisional_model_assessment.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .xlsb | SPREADSHEET_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | OLE/package metadata + printable strings where recognizable | No dedicated full content extractor for this subtype; partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .xlsm | SPREADSHEET_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | openpyxl read-only + OOXML ZIP inventory | Cells/formula strings, hidden sheets, links; <=100 sheets,1000 rows,100 columns,100k cells; silent row/column/image gaps reproduced | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .xlsx | SPREADSHEET_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | openpyxl read-only + OOXML ZIP inventory | Cells/formula strings, hidden sheets, links; <=100 sheets,1000 rows,100 columns,100k cells; silent row/column/image gaps reproduced | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_document_analysis_end_to_end.py, backend/tests/test_legacy_office_analysis.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. New synthetic completeness defect reproduced; see parser-coverage-probes.json. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .xlt | SPREADSHEET_EXTENSIONS | Signature, package metadata and extension consistency | OLE/package metadata + printable strings where recognizable | No dedicated full content extractor for this subtype; partial | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .xltm | SPREADSHEET_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | openpyxl read-only + OOXML ZIP inventory | Cells/formula strings, hidden sheets, links; <=100 sheets,1000 rows,100 columns,100k cells; silent row/column/image gaps reproduced | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .xltx | SPREADSHEET_EXTENSIONS;OFFICE_EXTENSIONS | Signature, package metadata and extension consistency | openpyxl read-only + OOXML ZIP inventory | Cells/formula strings, hidden sheets, links; <=100 sheets,1000 rows,100 columns,100k cells; silent row/column/image gaps reproduced | Static indicators only; no execution | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .xml | TEXT_EXTENSIONS;DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py, backend/tests/test_confidence_assessment.py, backend/tests/test_document_embedded_ocr.py, backend/tests/test_document_mime.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .xz | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | tarfile/gzip/bz2/lzma + recursive analyzers | Bounded stream/member extraction | Path/link/size/ratio/depth checks | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .yaml | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .yml | DOCUMENT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded incremental text decode + JSON/XML/CSV structure checks where applicable | Streaming rule inspection; bounded text retained for model | Text/lure/URL/script/log rules; no fetching active content | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_analysis_policy.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .zip | ARCHIVE_EXTENSIONS | Signature, package metadata and extension consistency | zipfile + recursive analyzers | Bounded member extraction; APK always incomplete for Android bytecode/signatures | Traversal/link/encryption/ratio/global byte/depth limits | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | Format referenced in current executed test modules: backend/tests/test_ai_file_analysis.py, backend/tests/test_ai_pipeline_progress.py, backend/tests/test_analysis_policy.py, backend/tests/test_analysis_refresh.py, backend/tests/test_archive_content_pipeline.py. These references do not alone prove full-format coverage; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |
| .zsh | SCRIPT_EXTENSIONS | Signature, package metadata and extension consistency | Bounded streaming text + static regex rules | Source text inspection; never executes code | Execution/download/credential/persistence patterns; no behavioral analysis | Failed/unsupported/partial statuses intended; silent-coverage exceptions listed above | No per-extension automated end-to-end evidence established; current live-Qwen end-to-end: Not verified. | ai_engine/file_analyzer.py:99,369,6885; see relevant extractor functions |

## Appendix C Captured database schema

This inventory contains table definitions, column properties, key/index metadata and row counts. It contains no message text, password hashes, credentials or database records.

```json
{
  "tables": [
    {
      "name": "ai_analysis",
      "columns": [
        {
          "cid": 0,
          "name": "analysis_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "message_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 2,
          "name": "analysis_time",
          "type": "TIMESTAMP",
          "notnull": 0,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        },
        {
          "cid": 3,
          "name": "threat_category",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 4,
          "name": "risk_level",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 5,
          "name": "confidence",
          "type": "REAL",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 6,
          "name": "explanation",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 7,
          "name": "analysis_result",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 8,
          "name": "recipient_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 9,
          "name": "confidence_score",
          "type": "REAL",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 10,
          "name": "confidence_method",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 11,
          "name": "confidence_explanation",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 12,
          "name": "confidence_calibration_status",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 13,
          "name": "confidence_components",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        }
      ],
      "foreign_keys": [
        {
          "id": 0,
          "seq": 0,
          "table": "messages",
          "from": "message_id",
          "to": "message_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        },
        {
          "id": 1,
          "seq": 0,
          "table": "users",
          "from": "recipient_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        }
      ],
      "indexes": [
        {
          "seq": 0,
          "name": "idx_ai_analysis_recipient_message",
          "unique": 0,
          "origin": "c",
          "partial": 0
        }
      ],
      "rows": 183
    },
    {
      "name": "analysis_jobs",
      "columns": [
        {
          "cid": 0,
          "name": "job_id",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "message_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 2,
          "name": "recipient_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 3,
          "name": "status",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 4,
          "name": "progress_json",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": "'[]'",
          "pk": 0
        },
        {
          "cid": 5,
          "name": "progress_percent",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "0",
          "pk": 0
        },
        {
          "cid": 6,
          "name": "error",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 7,
          "name": "force_refresh",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "0",
          "pk": 0
        },
        {
          "cid": 8,
          "name": "attempt_count",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "0",
          "pk": 0
        },
        {
          "cid": 9,
          "name": "worker_token",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 10,
          "name": "created_at",
          "type": "TIMESTAMP",
          "notnull": 1,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        },
        {
          "cid": 11,
          "name": "updated_at",
          "type": "TIMESTAMP",
          "notnull": 1,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        },
        {
          "cid": 12,
          "name": "started_at",
          "type": "TIMESTAMP",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 13,
          "name": "finished_at",
          "type": "TIMESTAMP",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        }
      ],
      "foreign_keys": [
        {
          "id": 0,
          "seq": 0,
          "table": "users",
          "from": "recipient_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        },
        {
          "id": 1,
          "seq": 0,
          "table": "messages",
          "from": "message_id",
          "to": "message_id",
          "on_update": "NO ACTION",
          "on_delete": "CASCADE",
          "match": "NONE"
        }
      ],
      "indexes": [
        {
          "seq": 0,
          "name": "idx_analysis_jobs_recipient_recent",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 1,
          "name": "idx_analysis_jobs_status_updated",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 2,
          "name": "idx_analysis_jobs_recipient_message",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 3,
          "name": "sqlite_autoindex_analysis_jobs_2",
          "unique": 1,
          "origin": "u",
          "partial": 0
        },
        {
          "seq": 4,
          "name": "sqlite_autoindex_analysis_jobs_1",
          "unique": 1,
          "origin": "pk",
          "partial": 0
        }
      ],
      "rows": 161
    },
    {
      "name": "chats",
      "columns": [
        {
          "cid": 0,
          "name": "chat_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "user1_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 2,
          "name": "user2_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 3,
          "name": "created_at",
          "type": "TIMESTAMP",
          "notnull": 0,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        }
      ],
      "foreign_keys": [
        {
          "id": 0,
          "seq": 0,
          "table": "users",
          "from": "user2_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        },
        {
          "id": 1,
          "seq": 0,
          "table": "users",
          "from": "user1_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        }
      ],
      "indexes": [
        {
          "seq": 0,
          "name": "idx_chats_user2_id",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 1,
          "name": "idx_chats_user1_id",
          "unique": 0,
          "origin": "c",
          "partial": 0
        }
      ],
      "rows": 3
    },
    {
      "name": "confidence_history",
      "columns": [
        {
          "cid": 0,
          "name": "entity_table",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "entity_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 2
        },
        {
          "cid": 2,
          "name": "original_analysis_result",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 3,
          "name": "original_confidence",
          "type": "REAL",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 4,
          "name": "original_row_json",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 5,
          "name": "recorded_at",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        }
      ],
      "foreign_keys": [],
      "indexes": [
        {
          "seq": 0,
          "name": "sqlite_autoindex_confidence_history_1",
          "unique": 1,
          "origin": "pk",
          "partial": 0
        }
      ],
      "rows": 199
    },
    {
      "name": "contacts",
      "columns": [
        {
          "cid": 0,
          "name": "contact_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "user_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 2,
          "name": "contact_user_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 3,
          "name": "saved_at",
          "type": "TIMESTAMP",
          "notnull": 0,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        }
      ],
      "foreign_keys": [
        {
          "id": 0,
          "seq": 0,
          "table": "users",
          "from": "contact_user_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        },
        {
          "id": 1,
          "seq": 0,
          "table": "users",
          "from": "user_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        }
      ],
      "indexes": [
        {
          "seq": 0,
          "name": "sqlite_autoindex_contacts_1",
          "unique": 1,
          "origin": "u",
          "partial": 0
        }
      ],
      "rows": 2
    },
    {
      "name": "messages",
      "columns": [
        {
          "cid": 0,
          "name": "message_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "chat_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 2,
          "name": "sender_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 3,
          "name": "message_text",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 4,
          "name": "attachment_type",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 5,
          "name": "attachment_path",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 6,
          "name": "url",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 7,
          "name": "sent_at",
          "type": "TIMESTAMP",
          "notnull": 0,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        },
        {
          "cid": 8,
          "name": "attachment_name",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 9,
          "name": "client_message_id",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 10,
          "name": "message_number",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "0",
          "pk": 0
        }
      ],
      "foreign_keys": [
        {
          "id": 0,
          "seq": 0,
          "table": "users",
          "from": "sender_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        },
        {
          "id": 1,
          "seq": 0,
          "table": "chats",
          "from": "chat_id",
          "to": "chat_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        }
      ],
      "indexes": [
        {
          "seq": 0,
          "name": "idx_messages_chat_id_cursor",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 1,
          "name": "idx_messages_chat_sent",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 2,
          "name": "idx_messages_chat_message_number",
          "unique": 1,
          "origin": "c",
          "partial": 1
        },
        {
          "seq": 3,
          "name": "idx_messages_sender_client_message_id",
          "unique": 1,
          "origin": "c",
          "partial": 1
        }
      ],
      "rows": 310
    },
    {
      "name": "report_list_index",
      "columns": [
        {
          "cid": 0,
          "name": "report_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "outcome",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 2,
          "name": "risk",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 3,
          "name": "status",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 4,
          "name": "incomplete",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 5,
          "name": "summary_json",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 6,
          "name": "search_text",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        }
      ],
      "foreign_keys": [
        {
          "id": 0,
          "seq": 0,
          "table": "reports",
          "from": "report_id",
          "to": "report_id",
          "on_update": "NO ACTION",
          "on_delete": "CASCADE",
          "match": "NONE"
        }
      ],
      "indexes": [],
      "rows": 61
    },
    {
      "name": "report_list_index_metadata",
      "columns": [
        {
          "cid": 0,
          "name": "key",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "value",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        }
      ],
      "foreign_keys": [],
      "indexes": [
        {
          "seq": 0,
          "name": "sqlite_autoindex_report_list_index_metadata_1",
          "unique": 1,
          "origin": "pk",
          "partial": 0
        }
      ],
      "rows": 1
    },
    {
      "name": "reports",
      "columns": [
        {
          "cid": 0,
          "name": "report_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "report_number",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "0",
          "pk": 0
        },
        {
          "cid": 2,
          "name": "analysis_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 3,
          "name": "sender_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 4,
          "name": "sender_status",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 5,
          "name": "analysis_date",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 6,
          "name": "analysis_time",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 7,
          "name": "content_analyzed",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 8,
          "name": "threat_category",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 9,
          "name": "risk_level",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 10,
          "name": "evidence",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 11,
          "name": "explanation",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 12,
          "name": "created_at",
          "type": "TIMESTAMP",
          "notnull": 0,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        },
        {
          "cid": 13,
          "name": "expires_at",
          "type": "TIMESTAMP",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 14,
          "name": "recipient_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 15,
          "name": "analysis_result",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 16,
          "name": "confidence_score",
          "type": "REAL",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 17,
          "name": "confidence_method",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 18,
          "name": "confidence_explanation",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 19,
          "name": "confidence_calibration_status",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 20,
          "name": "confidence_components",
          "type": "TEXT",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        }
      ],
      "foreign_keys": [
        {
          "id": 0,
          "seq": 0,
          "table": "users",
          "from": "sender_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        },
        {
          "id": 1,
          "seq": 0,
          "table": "users",
          "from": "recipient_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        }
      ],
      "indexes": [
        {
          "seq": 0,
          "name": "idx_reports_recipient_created_at",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 1,
          "name": "idx_reports_expiry",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 2,
          "name": "idx_reports_recipient_recent_snapshot",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 3,
          "name": "idx_reports_recipient_analysis_report",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 4,
          "name": "idx_reports_recipient_status_expiry",
          "unique": 0,
          "origin": "c",
          "partial": 0
        },
        {
          "seq": 5,
          "name": "idx_reports_recipient_report_number",
          "unique": 1,
          "origin": "c",
          "partial": 1
        }
      ],
      "rows": 61
    },
    {
      "name": "uploaded_files",
      "columns": [
        {
          "cid": 0,
          "name": "file_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "owner_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 2,
          "name": "file_path",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 3,
          "name": "created_at",
          "type": "TIMESTAMP",
          "notnull": 0,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        }
      ],
      "foreign_keys": [
        {
          "id": 0,
          "seq": 0,
          "table": "users",
          "from": "owner_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        }
      ],
      "indexes": [],
      "rows": 0
    },
    {
      "name": "user_chat_state",
      "columns": [
        {
          "cid": 0,
          "name": "user_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "chat_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": null,
          "pk": 2
        },
        {
          "cid": 2,
          "name": "cleared_through_message_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "0",
          "pk": 0
        },
        {
          "cid": 3,
          "name": "deleted_through_message_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 4,
          "name": "updated_at",
          "type": "TIMESTAMP",
          "notnull": 0,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        },
        {
          "cid": 5,
          "name": "last_read_message_id",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "0",
          "pk": 0
        },
        {
          "cid": 6,
          "name": "message_number_offset",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "0",
          "pk": 0
        }
      ],
      "foreign_keys": [
        {
          "id": 0,
          "seq": 0,
          "table": "chats",
          "from": "chat_id",
          "to": "chat_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        },
        {
          "id": 1,
          "seq": 0,
          "table": "users",
          "from": "user_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        }
      ],
      "indexes": [
        {
          "seq": 0,
          "name": "sqlite_autoindex_user_chat_state_1",
          "unique": 1,
          "origin": "pk",
          "partial": 0
        }
      ],
      "rows": 6
    },
    {
      "name": "user_security_settings",
      "columns": [
        {
          "cid": 0,
          "name": "user_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "ai_protection_enabled",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "1",
          "pk": 0
        },
        {
          "cid": 2,
          "name": "unknown_sender_scanning_enabled",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "1",
          "pk": 0
        },
        {
          "cid": 3,
          "name": "security_notifications_enabled",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "1",
          "pk": 0
        },
        {
          "cid": 4,
          "name": "updated_at",
          "type": "TIMESTAMP",
          "notnull": 1,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        },
        {
          "cid": 5,
          "name": "dark_mode_enabled",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "1",
          "pk": 0
        }
      ],
      "foreign_keys": [
        {
          "id": 0,
          "seq": 0,
          "table": "users",
          "from": "user_id",
          "to": "user_id",
          "on_update": "NO ACTION",
          "on_delete": "NO ACTION",
          "match": "NONE"
        }
      ],
      "indexes": [],
      "rows": 1
    },
    {
      "name": "users",
      "columns": [
        {
          "cid": 0,
          "name": "user_id",
          "type": "INTEGER",
          "notnull": 0,
          "dflt_value": null,
          "pk": 1
        },
        {
          "cid": 1,
          "name": "name",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 2,
          "name": "username",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 3,
          "name": "password_hash",
          "type": "TEXT",
          "notnull": 1,
          "dflt_value": null,
          "pk": 0
        },
        {
          "cid": 4,
          "name": "created_at",
          "type": "TIMESTAMP",
          "notnull": 0,
          "dflt_value": "CURRENT_TIMESTAMP",
          "pk": 0
        },
        {
          "cid": 5,
          "name": "is_active",
          "type": "INTEGER",
          "notnull": 1,
          "dflt_value": "1",
          "pk": 0
        }
      ],
      "foreign_keys": [],
      "indexes": [
        {
          "seq": 0,
          "name": "sqlite_autoindex_users_1",
          "unique": 1,
          "origin": "u",
          "partial": 0
        }
      ],
      "rows": 4
    }
  ],
  "checks": {
    "quick_check": [
      "ok"
    ],
    "foreign_key_violation_count": 0,
    "sidecars": []
  }
}
```

## Appendix D Detailed API and test source inventories

### Detailed application routes

```json
[
  {
    "method": "WEBSOCKET",
    "path": "/ws/messages",
    "handler": "websocket_messages",
    "line": 2300,
    "authentication": false,
    "args": "websocket: WebSocket"
  },
  {
    "method": "GET",
    "path": "/",
    "handler": "home",
    "line": 2684,
    "authentication": false,
    "args": ""
  },
  {
    "method": "GET",
    "path": "/health",
    "handler": "health_check",
    "line": 2698,
    "authentication": false,
    "args": ""
  },
  {
    "method": "GET",
    "path": "/settings/application",
    "handler": "get_application_settings",
    "line": 2779,
    "authentication": true,
    "args": "current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "GET",
    "path": "/settings/security",
    "handler": "get_security_settings",
    "line": 2797,
    "authentication": true,
    "args": "current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "PATCH",
    "path": "/settings/security",
    "handler": "update_security_settings",
    "line": 2806,
    "authentication": true,
    "args": "settings: SecuritySettingsUpdate, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "GET",
    "path": "/reports",
    "handler": "get_reports",
    "line": 2937,
    "authentication": true,
    "args": "current_user: dict=Depends(get_current_user), view: str='full', limit: int=Query(40, ge=1, le=200), offset: int=Query(0, ge=0, le=9223372036854775807), search: str=Query('', max_length=1000), filter: str='all', cursor: str | None=Query(None, max_length=300)"
  },
  {
    "method": "GET",
    "path": "/reports/ids",
    "handler": "get_report_ids",
    "line": 2975,
    "authentication": true,
    "args": "current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "GET",
    "path": "/reports/{report_id}",
    "handler": "get_report",
    "line": 2987,
    "authentication": true,
    "args": "report_id: DatabaseId, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "GET",
    "path": "/security-center/summary",
    "handler": "get_security_center_summary",
    "line": 3133,
    "authentication": true,
    "args": "current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "POST",
    "path": "/register",
    "handler": "register_user",
    "line": 3243,
    "authentication": false,
    "args": "user: RegisterRequest"
  },
  {
    "method": "POST",
    "path": "/login",
    "handler": "login_user",
    "line": 3277,
    "authentication": false,
    "args": "user: LoginRequest"
  },
  {
    "method": "POST",
    "path": "/contacts/add",
    "handler": "add_contact",
    "line": 3332,
    "authentication": true,
    "args": "contact: ContactRequest, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "GET",
    "path": "/contacts/{user_id}",
    "handler": "get_contacts",
    "line": 3382,
    "authentication": true,
    "args": "user_id: DatabaseId, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "DELETE",
    "path": "/contacts/remove",
    "handler": "remove_contact",
    "line": 3423,
    "authentication": true,
    "args": "contact: ContactRequest, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "GET",
    "path": "/chats",
    "handler": "get_chats",
    "line": 3616,
    "authentication": true,
    "args": "current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "POST",
    "path": "/chats/create",
    "handler": "create_chat",
    "line": 3626,
    "authentication": true,
    "args": "chat: ChatRequest, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "GET",
    "path": "/chats/{chat_id}",
    "handler": "get_chat_details",
    "line": 3676,
    "authentication": true,
    "args": "chat_id: DatabaseId, user_id: DatabaseId, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "DELETE",
    "path": "/reports/{report_id}",
    "handler": "delete_report",
    "line": 3763,
    "authentication": true,
    "args": "report_id: DatabaseId, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "DELETE",
    "path": "/reports",
    "handler": "delete_all_reports",
    "line": 3791,
    "authentication": true,
    "args": "current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "POST",
    "path": "/chats/{chat_id}/read",
    "handler": "mark_chat_read",
    "line": 3811,
    "authentication": true,
    "args": "chat_id: DatabaseId, request: ChatReadRequest | None=None, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "DELETE",
    "path": "/chats/{chat_id}/messages",
    "handler": "clear_chat_history",
    "line": 3912,
    "authentication": true,
    "args": "chat_id: DatabaseId, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "DELETE",
    "path": "/chats/{chat_id}",
    "handler": "hide_chat",
    "line": 3936,
    "authentication": true,
    "args": "chat_id: DatabaseId, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "DELETE",
    "path": "/account",
    "handler": "delete_account",
    "line": 3960,
    "authentication": true,
    "args": "request: DeleteAccountRequest, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "POST",
    "path": "/messages/send",
    "handler": "send_message",
    "line": 4010,
    "authentication": true,
    "args": "message: MessageRequest, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "GET",
    "path": "/messages/{chat_id}",
    "handler": "get_messages",
    "line": 4239,
    "authentication": true,
    "args": "chat_id: DatabaseId, current_user: dict=Depends(get_current_user), limit: Annotated[int | None, Query(ge=1, le=200)]=None, before_message_id: DatabaseId | None=None, after_message_id: Annotated[int | None, Query(ge=0, le=MAX_SQLITE_ID)]=None, search: Annotated[str | None, Query(max_length=500)]=None"
  },
  {
    "method": "POST",
    "path": "/messages/{message_id}/analysis/refresh",
    "handler": "refresh_message_analysis",
    "line": 4418,
    "authentication": true,
    "args": "message_id: DatabaseId, current_user: dict=Depends(get_current_user), analysis_request_id: str | None=Header(default=None, alias='X-Analysis-Request-ID')"
  },
  {
    "method": "GET",
    "path": "/analysis-progress/{request_id}",
    "handler": "get_analysis_progress",
    "line": 4589,
    "authentication": true,
    "args": "request_id: str, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "GET",
    "path": "/chats/{chat_id}/analysis-jobs",
    "handler": "get_chat_analysis_jobs",
    "line": 4607,
    "authentication": true,
    "args": "chat_id: DatabaseId, current_user: dict=Depends(get_current_user), limit: Annotated[int | None, Query(ge=1, le=500)]=None"
  },
  {
    "method": "GET",
    "path": "/attachments/{stored_filename}",
    "handler": "get_attachment",
    "line": 4757,
    "authentication": true,
    "args": "stored_filename: str, current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "POST",
    "path": "/upload",
    "handler": "upload_file",
    "line": 4818,
    "authentication": true,
    "args": "file: UploadFile=File(...), current_user: dict=Depends(get_current_user)"
  },
  {
    "method": "POST",
    "path": "/messages/send-attachment",
    "handler": "send_attachment_message",
    "line": 4868,
    "authentication": true,
    "args": "chat_id: int=Form(..., gt=0, le=MAX_SQLITE_ID), sender_id: int=Form(..., gt=0, le=MAX_SQLITE_ID), recipient_id: int=Form(..., gt=0, le=MAX_SQLITE_ID), message_text: str=Form(''), client_message_id: str | None=Form(None), file: UploadFile=File(...), current_user: dict=Depends(get_current_user)"
  }
]
```

### Python test source inventory

```json
[
  {
    "file": "backend/tests/test_ai_file_analysis.py",
    "test_methods": 61
  },
  {
    "file": "backend/tests/test_ai_pipeline_progress.py",
    "test_methods": 12
  },
  {
    "file": "backend/tests/test_analysis_jobs_schema_migration.py",
    "test_methods": 1
  },
  {
    "file": "backend/tests/test_analysis_policy.py",
    "test_methods": 10
  },
  {
    "file": "backend/tests/test_analysis_progress_metrics.py",
    "test_methods": 8
  },
  {
    "file": "backend/tests/test_analysis_refresh.py",
    "test_methods": 11
  },
  {
    "file": "backend/tests/test_api_security_boundaries.py",
    "test_methods": 5
  },
  {
    "file": "backend/tests/test_archive_completed_scope.py",
    "test_methods": 10
  },
  {
    "file": "backend/tests/test_archive_content_pipeline.py",
    "test_methods": 16
  },
  {
    "file": "backend/tests/test_archive_csv_regression.py",
    "test_methods": 3
  },
  {
    "file": "backend/tests/test_archive_extraction.py",
    "test_methods": 22
  },
  {
    "file": "backend/tests/test_archive_log_evidence.py",
    "test_methods": 4
  },
  {
    "file": "backend/tests/test_archive_metadata.py",
    "test_methods": 5
  },
  {
    "file": "backend/tests/test_archive_solid_accounting.py",
    "test_methods": 1
  },
  {
    "file": "backend/tests/test_attachment_policy.py",
    "test_methods": 4
  },
  {
    "file": "backend/tests/test_chat_sections_unread.py",
    "test_methods": 34
  },
  {
    "file": "backend/tests/test_confidence_assessment.py",
    "test_methods": 32
  },
  {
    "file": "backend/tests/test_confidence_persistence.py",
    "test_methods": 5
  },
  {
    "file": "backend/tests/test_confidence_required_scenarios.py",
    "test_methods": 17
  },
  {
    "file": "backend/tests/test_database_initialization.py",
    "test_methods": 1
  },
  {
    "file": "backend/tests/test_deletion_service.py",
    "test_methods": 16
  },
  {
    "file": "backend/tests/test_document_analysis_end_to_end.py",
    "test_methods": 17
  },
  {
    "file": "backend/tests/test_document_embedded_ocr.py",
    "test_methods": 16
  },
  {
    "file": "backend/tests/test_document_evidence_schema.py",
    "test_methods": 6
  },
  {
    "file": "backend/tests/test_document_lures.py",
    "test_methods": 11
  },
  {
    "file": "backend/tests/test_document_mime.py",
    "test_methods": 3
  },
  {
    "file": "backend/tests/test_document_normal_pipeline.py",
    "test_methods": 10
  },
  {
    "file": "backend/tests/test_document_threat_pipeline.py",
    "test_methods": 11
  },
  {
    "file": "backend/tests/test_docx_false_positive.py",
    "test_methods": 8
  },
  {
    "file": "backend/tests/test_evidence_schema.py",
    "test_methods": 7
  },
  {
    "file": "backend/tests/test_legacy_office_analysis.py",
    "test_methods": 21
  },
  {
    "file": "backend/tests/test_local_model_health.py",
    "test_methods": 2
  },
  {
    "file": "backend/tests/test_log_analysis_end_to_end.py",
    "test_methods": 23
  },
  {
    "file": "backend/tests/test_log_llm.py",
    "test_methods": 19
  },
  {
    "file": "backend/tests/test_main_import_safety.py",
    "test_methods": 1
  },
  {
    "file": "backend/tests/test_messaging_performance.py",
    "test_methods": 17
  },
  {
    "file": "backend/tests/test_messaging_workspace.py",
    "test_methods": 5
  },
  {
    "file": "backend/tests/test_pdf_evidence_coverage.py",
    "test_methods": 8
  },
  {
    "file": "backend/tests/test_provisional_model_assessment.py",
    "test_methods": 5
  },
  {
    "file": "backend/tests/test_receiver_loading_lifecycle.py",
    "test_methods": 10
  },
  {
    "file": "backend/tests/test_report_deletion.py",
    "test_methods": 11
  },
  {
    "file": "backend/tests/test_report_identity.py",
    "test_methods": 8
  },
  {
    "file": "backend/tests/test_report_listing.py",
    "test_methods": 26
  },
  {
    "file": "backend/tests/test_report_snapshot_migration.py",
    "test_methods": 5
  },
  {
    "file": "backend/tests/test_security_log.py",
    "test_methods": 20
  },
  {
    "file": "backend/tests/test_settings.py",
    "test_methods": 7
  },
  {
    "file": "tools/tests/test_dataset_expectations.py",
    "test_methods": 9
  },
  {
    "file": "tools/tests/test_dataset_runner.py",
    "test_methods": 5
  },
  {
    "file": "tools/tests/test_dataset_summary.py",
    "test_methods": 16
  },
  {
    "file": "tools/tests/test_luna_decisions.py",
    "test_methods": 15
  }
]
```

## Appendix E Original audit log locations

The principal results are embedded above. The original detailed logs were written outside the project at the following locations. Their continued availability depends on retention of the operating system temporary directory.

```text
C:\Users\Sidhu\AppData\Local\Temp\securechat-master-audit-xr6zlahg\backend-full-tests.log
C:\Users\Sidhu\AppData\Local\Temp\securechat-master-audit-xr6zlahg\frontend-tests.log
C:\Users\Sidhu\AppData\Local\Temp\securechat-master-audit-xr6zlahg\frontend-typecheck.log
C:\Users\Sidhu\AppData\Local\Temp\securechat-master-audit-xr6zlahg\frontend-lint.log
C:\Users\Sidhu\AppData\Local\Temp\securechat-master-audit-xr6zlahg\tools-tests.log
```

The source links in the report are relative to the project root. The `#L` fragments identify the source line numbers captured during the audit. Mermaid diagrams render in compatible Markdown viewers.
