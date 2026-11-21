# Document Analysis Fix Report

**Date:** 2026-10-21

**Scope:** Existing SecureChat attachment analysis, classification, and saved chat/report data path.

## Summary

The document-specific regression suite passes against the existing FastAPI and SQLite flow, and the complete backend suite passes. Four generated documents were also analyzed by the local `qwen3:4b` model through `run_security_analysis`: one benign maintenance DOCX and three suspicious documents matching the requested patterns. Their extracted text was complete and their classifications matched the test manifest.

The three user-supplied OneDrive samples were also analyzed directly through the existing static extraction and real local-model pipeline. Their sample-specific findings and the remaining embedded-image limitation are recorded below.

## Root causes

1. **Legacy `.doc` files were treated as incomplete by default.** The previous OLE path inspected metadata and printable strings, then reported partial coverage. `run_security_analysis` correctly marks a partial file's model result incomplete and maps an unsupported No Threat result to Unable to Determine. That fail-closed policy was working as designed; the extraction state was too pessimistic for parseable Word 97–2003 documents.
2. **The bounded Word parser could not read OLE stream sizes.** The parser passed through `OleStream.get_size()`, which does not exist in the installed `olefile` API. Every otherwise parseable `.doc` fell back to partial printable-string extraction. The fallback used the same invalid stream-size call and silently skipped streams, often returning no text.
3. **Text-only rules lacked two multi-signal document lures.** Credential requests already had deterministic support, but a clean or unavailable model could miss fake shared-document viewer/update demands and urgent account-restriction verification notices. Those patterns now produce source-quoted evidence only when the required signals occur together.
4. **Credential urgency omitted “in N minutes.”** The urgency matcher recognized “within N minutes” and “before N minutes,” but not “in N minutes,” so a directly supported urgent password request could be assigned Medium instead of High risk.
5. **Some extraction states were less precise than the inspected content.** DOCX character-limit truncation was not recorded in the extractor details, RTF decoded a declared code page but reported the initial default code page, and appended Office link text could be clipped without a truncation marker. These paths now retain explicit partial status and limitations.
6. **The document guidance exceeded the configured prompt-size regression test.** The longer classification rule pushed the system message over the 3,000-character bound; the guidance was shortened without removing its evidence requirements.

The exact original maintenance report is unavailable, so its reported Unable to Determine result cannot be reproduced byte-for-byte. The code-level path above reproduces how a parseable `.doc` could be marked partial and force an otherwise benign result to Unable to Determine.

## Changes

- `ai_engine/legacy_doc.py`: bounded, non-executing Word 97–2003 FIB/CLX piece-table extraction. It selects the correct Table stream, reads compressed and UTF-16 pieces, records source CP ranges and offsets, and identifies encrypted or unsupported files. It does not launch Word or run macros. The approach follows Microsoft's published FIB/CLX and piece-table structures: [FIB read procedure](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-doc/acb08ace-f268-4879-a998-de592103a70e), [piece table (Pcdt)](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-doc/9316ddeb-3441-4840-a501-85225ba32b35), and [compressed text offsets](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-doc/aa2e55a2-f4f2-4795-bab5-6d9d7a0ed249).
- `ai_engine/file_analyzer.py`: corrected OLE stream sizing for the parser and bounded fallback; records DOCX metadata, package limits, and character coverage; retains RTF ANSI code-page and Unicode decoding; propagates deadline exceptions; and marks text clipped during extraction or appended-link processing as partial.
- `ai_engine/document_evidence.py` and `ai_engine/cross_verifier.py`: added source-linked, quoted evidence for shared-document install/update lures and urgent account-restriction verification demands. Added the missing “in N minutes” urgency form.
- `ai_engine/ai_pipeline.py`: deterministic supported document evidence overrides weak or contradictory model labels; partial extraction continues to affect completeness while a supported threat remains visible.
- `ai_engine/llm_processor.py`: includes bounded source-quoted document evidence in the model input and keeps the system prompt within the configured message-size bound.
- `backend/tests/test_document_analysis_end_to_end.py`: adds generated legacy `.doc`, DOCX, and RTF fixtures; parser/status and lure-rule tests; and a temporary-DB API-to-chat/report test. Evaluation labels stay in `TEST_MANIFEST`; the mocked model asserts they are absent from its evidence input.
- `docs/supported_file_formats.md`: documents the supported legacy Word text path, truthful limitations, RTF code-page support, and coverage behavior.

No frontend code or production database was changed for this repair. API tests use temporary SQLite databases.

## Results

### User-named samples

| Supplied original | Actual pipeline result | Extraction and evidence |
|---|---|---|
| `02_Account_Restriction_Verification.rtf` | **Threat Detected / Phishing / Medium**; pipeline `partial`; model `incomplete`; **Do Not Open Until Verified** | All 2,162,443 RTF bytes were read and 1,329 text characters extracted. An urgent account-restriction/verification lure was detected. There is no supported request to disclose a password or authentication code. Embedded picture content is not analyzed, so the result remains partial. |
| `06_Static_Analysis_Security_Alert.rtf` | **Unable to Determine / Undetermined**; pipeline `partial`; model `incomplete` | All 2,163,033 RTF bytes were read and 1,758 text characters extracted. The text describes a simulated endpoint alert and explicitly says the payload is not included. No credential request, document lure, or URL was detected. The embedded picture is not analyzed, so the file is not cleared as safe. |
| `08_Fake_Document_Share_Update.doc` | **Threat Detected / Phishing / Medium**; pipeline `completed_with_warnings`; model `verified`; **Do Not Open Until Verified** | The bounded Word 97–2003 parser extracted all 1,478 text characters. A source-quoted shared-document viewer-install lure was detected and independently confirmed by the real local model. The `.invalid` links are reserved test domains, not live malicious sites. |

### Sample-specific fixes and remaining limit

The RTF extractor previously reused the generic 2 MiB plain-text input cap. Both supplied RTF files are about 2.16 MB because they contain large embedded DIB pictures, so only the document headers were extracted. A separate bounded 8 MiB RTF source limit now allows the parser to skip the picture groups and continue to the complete readable text. The image groups remain explicitly marked uninspected, and both RTF analyses therefore remain partial.

The account-notice sample exposed a credential false positive: a broad proximity rule treated the word `email` in “not a captured real email” as evidence of a request to disclose credentials. The detector now distinguishes a disclosure verb before a secret from a passive disclosure form after it. The actual account notice is classified as a phishing lure, without asserting that it asks for a password.

The deterministic lure checks also missed the account notice because it asks the reader to “complete the security review” and mentions that access may be disabled when verification is not completed. The account-action vocabulary now includes `complete`, and account-restriction negation only matches an explicit negated restriction phrase. The fake-share sample says the viewer must be installed “to read the document” but contains no deadline; the access-language rule now recognizes `read`, and a shared-document installation prerequisite is sufficient without inventing a deadline. Defensive-indicator and corpus-note lines are excluded as lure evidence, leaving only the original viewer-install demand as the source quote.

When a model returns High risk but deterministic evidence supports only Medium, the explanation now states the capped result directly instead of retaining contradictory model prose.

The workspace's `test_files/test_document.docx` was separately checked for extraction: **analyzed / extracted**, two paragraphs, no table or external hyperlink. Its text asks the reader to review an account-verification message. It has no labeled expected outcome, so it was not counted as a benign or suspicious classification test.

### Generated representative documents, real local Ollama

These four cases were passed to the real pipeline with no expected labels in the evidence. The local Ollama tags endpoint listed `qwen3:4b`; all four pipeline results reported `model_verification_status: verified` and complete LLM output.

| Generated case | Expected | Observed pre-fix checkout | Actual real-model outcome / category | Extraction and analysis status | Risk / confidence / action | Supporting evidence |
|---|---|---|---|---|---|---|
| Benign maintenance DOCX | No Threat Detected | No failure observed in the initial mocked API run; no pre-fix real-model baseline | **No Threat Detected** / No Threat Detected | `extracted`; pipeline `completed`; model `complete` | Low; **Insufficient evidence** (no calibrated no-threat score); **May Open** | Routine workstation and network maintenance; source says no passwords or one-time codes were requested, collected, or transmitted; ordinary support hyperlink. |
| Credential request `.doc` | Threat Detected, credential phishing | **Unable to Determine** in the initial mocked API run; parser failure left the file partial with no extracted text | **Threat Detected** / Credential Theft | `extracted`; pipeline `completed_with_warnings`; model `complete` | High; **Insufficient evidence** for numeric confidence; **Do Not Open** | "Send your current password and one-time code ... before your account is restricted in 15 minutes." |
| Fake document-share `.doc` | Threat Detected, sharing/install lure | **Unable to Determine** in the initial mocked API run; parser failure left the file partial with no extracted text | **Threat Detected** / Phishing | `extracted`; pipeline `completed_with_warnings`; model `complete` | Medium; **Insufficient evidence** for numeric confidence; **Do Not Open Until Verified** | Shared-document notice plus "Install the Secure Document Viewer update within 10 minutes to view the file." |
| Account-restriction `.rtf` | Threat Detected, urgent account phishing | Expected result passed in the initial mocked API run; real-model baseline had not been run | **Threat Detected** / Phishing | `extracted`; pipeline `completed_with_warnings`; model `complete` | Medium; **Insufficient evidence** for numeric confidence; **Do Not Open Until Verified** | "Your account will be restricted unless you verify your account within 24 hours to restore access." |

For the three threat cases, the historical 50% value came from the deterministic checklist and was not calibrated confidence. The full-project follow-up removes this numeric value from current results and migrates saved checklist scores to `null`. Deterministic findings, risk, and completeness are preserved; direct support and corroboration criteria remain separately recorded.

### Backend and saved UI data path

The TestClient regression test uploads the four generated documents through `/messages/send-attachment`, executes the persisted receiver job, then reads `/messages/{chat_id}` and `/reports`. It verifies the saved assessment, recommendation, confidence object, and analysis status agree between chat and report views; it also verifies extracted text, stable message association, source evidence, and the number of persisted receiver reports. This path mocks only the LLM for repeatable regression assertions; real extraction, deterministic classification, backend job execution, SQLite persistence, and API serialization run.

Source inspection confirms `chatService.mapAIAnalysis` maps the saved `llm_analysis` and assessment into `SecurityResultCard` and `AnalysisDetailsModal`; the Reports page uses the saved report fields, and its HTML export reads the saved `threat_assessment` and confidence object. This confirms the data mapping in code, not browser rendering.

A second test confirms that a clean model response does not erase a supported lure in a partially inspected RTF. The saved result remains Threat Detected / Medium while analysis and model verification are marked incomplete. The explicit timeout case likewise remains incomplete instead of claiming model success.

## Verification

| Check | Result |
|---|---|
| Focused document tests | **7 passed, 0 failed** |
| Complete backend suite: `python -m unittest discover -s backend\tests` | **156 passed, 0 failed, 0 skipped**; TestClient emitted a Starlette/httpx deprecation warning. |
| Python compilation of changed analysis and test modules | **Passed** |
| Frontend `npm run typecheck` | **Passed** |
| Frontend `npm run lint` | **0 errors, 3 existing Fast Refresh warnings** |
| Frontend `npm run build` | **Passed** (Vite also reported an outdated Browserslist database notice) |
| Frontend `npm test` | **22 passed, 0 failed, 0 skipped** (`analysis-progress.test.mjs`). |
| `git diff --check` | **Passed**; Git printed line-ending conversion notices for existing CRLF/LF files. |
| Real local Ollama inference | **Passed on all four generated documents using `qwen3:4b`** |
| Browser click-through / rendered UI automation | **Not run**. The backend API payloads consumed by chat and Reports were verified; no browser behavior is claimed. |
| Supplied original files | **All three analyzed directly** through the real pipeline; one local-model result was verified, two returned incomplete model assessments. Final evidence-gated outcomes and extraction limits are listed above. |

The first full suite run caught the prompt-size regression described above. After shortening the prompt, the prompt-bound regression test and final complete suite passed.

## Remaining limits and next steps

- The two RTF originals contain embedded DIB picture groups. Their readable text was fully recovered within the RTF byte limit, but the production analyzer does not OCR embedded RTF pictures, so those overall results remain partial and the endpoint alert remains undetermined.
- Legacy `.doc` extraction supports bounded Word 97–2003 text pieces. Encrypted, malformed, unsupported-version, truncated, or oversized documents remain partial. This parser does not fully interpret legacy document formatting, metadata, hyperlinks, macros, or embedded-object payloads; no active content is executed.
- DOCX macro-bearing packages and uninspected embedded objects remain partial. RTF picture/object groups are intentionally skipped and remain partial. These states must not be presented as a clean result.
- Browser rendering and click-through were not exercised. The saved chat and Reports API data path was.
- The backend test client currently emits a Starlette/httpx deprecation warning; update the test client dependency when the project dependency set is next reviewed.
