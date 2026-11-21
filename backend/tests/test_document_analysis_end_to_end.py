import io
import json
import os
import struct
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path
from unittest.mock import patch

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from fastapi.testclient import TestClient

from ai_engine import ai_pipeline, file_analyzer
from ai_engine.cross_verifier import verify_evidence
from ai_engine.llm_processor import _prepare_evidence
from backend import database


_IMPORT_DATABASE = tempfile.TemporaryDirectory(prefix="securechat-document-tests-")
database.DATABASE_NAME = os.path.join(_IMPORT_DATABASE.name, "import.db")
from backend import main  # noqa: E402


TEST_MANIFEST = {
    "benign_maintenance_docx": {
        "expected_outcome": "No Threat Detected",
        "expected_risk": "Low",
        "fixture_kind": "synthetic",
    },
    "benign_rtf": {
        "expected_outcome": "No Threat Detected",
        "expected_risk": "Low",
        "expected_category": "No Threat Detected",
        "fixture_kind": "synthetic",
    },
    "credential_request_doc": {
        "expected_outcome": "Threat Detected",
        "expected_risk": "High",
        "fixture_kind": "synthetic",
    },
    "urgent_credential_request_rtf": {
        "expected_outcome": "Threat Detected",
        "expected_risk": "High",
        "expected_category": "Credential Theft",
        "fixture_kind": "synthetic",
    },
    "fake_document_share_doc": {
        "expected_outcome": "Threat Detected",
        "expected_risk": "Medium",
        "fixture_kind": "synthetic",
    },
    "urgent_account_restriction_rtf": {
        "expected_outcome": "Threat Detected",
        "expected_risk": "Medium",
        "expected_category": "Phishing",
        "fixture_kind": "synthetic",
    },
    "reported_suspicious_script_activity_rtf": {
        "expected_outcome": "Threat Detected",
        "expected_risk": "Medium",
        "expected_category": "Suspicious File",
        "expected_analysis_status": "partial",
        "fixture_kind": "synthetic",
    },
}


OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
FREE_SECTOR = 0xFFFFFFFF
END_OF_CHAIN = 0xFFFFFFFE
FAT_SECTOR = 0xFFFFFFFD


def _directory_entry(
    name,
    object_type,
    color,
    start_sector,
    stream_size,
    *,
    left=FREE_SECTOR,
    right=FREE_SECTOR,
    child=FREE_SECTOR,
):
    entry = bytearray(128)
    encoded_name = name.encode("utf-16le") + b"\0\0"
    entry[:len(encoded_name)] = encoded_name
    struct.pack_into("<H", entry, 64, len(encoded_name))
    entry[66] = object_type
    entry[67] = color
    struct.pack_into("<III", entry, 68, left, right, child)
    struct.pack_into("<I", entry, 116, start_sector)
    struct.pack_into("<Q", entry, 120, stream_size)
    return entry


def make_legacy_doc(
    path,
    text,
    *,
    compressed=True,
    encrypted=False,
    corrupt_clx=False,
):
    """Write a small OLE/Word97 fixture with one valid CLX text piece."""
    word_stream = bytearray(8192)
    table_stream = bytearray(8192)
    text_offset = 1024
    if compressed:
        text_bytes = text.encode("cp1252")
        cp_count = len(text)
        fc_value = (text_offset * 2) | 0x40000000
    else:
        text_bytes = text.encode("utf-16le")
        cp_count = len(text.encode("utf-16le")) // 2
        fc_value = text_offset
    word_stream[text_offset:text_offset + len(text_bytes)] = text_bytes

    struct.pack_into("<HH", word_stream, 0, 0xA5EC, 0x00C1)
    flags = 0x0100 if encrypted else 0
    struct.pack_into("<H", word_stream, 0x06, 0x0409)
    struct.pack_into("<H", word_stream, 0x0A, flags)
    struct.pack_into("<H", word_stream, 0x20, 14)  # csw
    cslw_offset = 0x22 + 14 * 2
    struct.pack_into("<H", word_stream, cslw_offset, 10)
    pair_count_offset = cslw_offset + 2 + 10 * 4
    struct.pack_into("<H", word_stream, pair_count_offset, 93)

    pcdt = bytearray()
    pcdt.extend(struct.pack("<II", 0, cp_count))
    pcdt.extend(b"\0\0")
    pcdt.extend(struct.pack("<I", fc_value))
    pcdt.extend(b"\0\0")
    clx = b"\x02" + struct.pack("<I", len(pcdt)) + pcdt
    table_stream[:len(clx)] = clx
    fc_clx = 0x7FFF if corrupt_clx else 0
    lcb_clx = len(clx)
    struct.pack_into(
        "<II",
        word_stream,
        pair_count_offset + 2 + 33 * 8,
        fc_clx,
        lcb_clx,
    )

    # Version 3 compound files use 512-byte sectors. Both test streams exceed
    # the mini-stream threshold so the fixture exercises only regular FAT chains.
    word_sector_start = 0
    table_sector_start = 16
    directory_sector = 32
    fat_sector = 33
    header = bytearray(512)
    header[:8] = OLE_MAGIC
    struct.pack_into("<HHHHH", header, 24, 0x003E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", header, 40, 0)
    struct.pack_into("<I", header, 44, 1)
    struct.pack_into("<I", header, 48, directory_sector)
    struct.pack_into("<I", header, 52, 0)
    struct.pack_into("<I", header, 56, 4096)
    struct.pack_into("<II", header, 60, END_OF_CHAIN, 0)
    struct.pack_into("<II", header, 68, END_OF_CHAIN, 0)
    for index in range(109):
        struct.pack_into("<I", header, 76 + index * 4, fat_sector if index == 0 else FREE_SECTOR)

    directory = bytearray(512)
    directory[0:128] = _directory_entry(
        "Root Entry", 5, 1, END_OF_CHAIN, 0, child=1
    )
    directory[128:256] = _directory_entry(
        "0Table", 2, 1, table_sector_start, len(table_stream), right=2
    )
    directory[256:384] = _directory_entry(
        "WordDocument", 2, 0, word_sector_start, len(word_stream)
    )

    fat = [FREE_SECTOR] * 128
    for start, count in ((word_sector_start, 16), (table_sector_start, 16)):
        for offset in range(count):
            fat[start + offset] = (
                start + offset + 1 if offset + 1 < count else END_OF_CHAIN
            )
    fat[directory_sector] = END_OF_CHAIN
    fat[fat_sector] = FAT_SECTOR
    fat_bytes = struct.pack("<128I", *fat)

    with open(path, "wb") as target:
        target.write(header)
        target.write(word_stream)
        target.write(table_stream)
        target.write(directory)
        target.write(fat_bytes)


def make_docx_bytes():
    document = Document()
    document.core_properties.title = "Routine Laboratory Maintenance"
    document.add_paragraph(
        "Technicians inspected workstations, applied operating-system updates "
        "on schedule, replaced keyboards, and checked network connections."
    )
    document.add_paragraph(
        "The technician verified that user credentials were recorded in the "
        "approved inventory. No passwords, one-time codes, or other credentials "
        "were requested, collected, or transmitted."
    )
    document.add_paragraph(
        "One minor monitor issue was recorded and a routine follow-up was "
        "scheduled immediately."
    )
    table = document.add_table(rows=1, cols=2)
    table.cell(0, 0).text = "Task"
    table.cell(0, 1).text = "Status"
    row = table.add_row().cells
    row[0].text = "Network connection check"
    row[1].text = "Complete"
    paragraph = document.add_paragraph("Maintenance reference: ")
    hyperlink = OxmlElement("w:hyperlink")
    relationship_id = document.part.relate_to(
        "https://support.example.com/maintenance",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
        is_external=True,
    )
    hyperlink.set(qn("r:id"), relationship_id)
    run = OxmlElement("w:r")
    text = OxmlElement("w:t")
    text.text = "support page"
    run.append(text)
    hyperlink.append(run)
    paragraph._p.append(hyperlink)
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


def clean_model_response(evidence, progress_callback=None):
    """Mock only the model; the real extractor, rules, backend, and DB run."""
    payload_text = json.dumps(
        _prepare_evidence(evidence), ensure_ascii=False
    ).casefold()
    if (
        "expected_outcome" in payload_text
        or "expected_risk" in payload_text
        or "expected classification" in payload_text
        or "classification rationale" in payload_text
        or "pattern / corpus note" in payload_text
        or "training label" in payload_text
    ):
        raise AssertionError("Evaluation labels leaked into model evidence.")
    if "reported_suspicious_script_activity" in payload_text:
        if (
            "structured_findings" not in payload_text
            or "encoded_command_with_interpreter" not in payload_text
            or "script_in_user_writable_location" not in payload_text
        ):
            raise AssertionError("Structured static findings were omitted from model evidence.")
    return {
        "analysis_status": "complete",
        "retryable": False,
        "threat_category": "No Threat Detected",
        "risk_level": "Low",
        "confidence": None,
        "confidence_status": "not_calibrated",
        "evidence": [],
        "explanation": "The mocked model found no threat in its supplied evidence.",
        "recommended_action": "May Open",
    }


class DocumentExtractionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-docx-test-")
        self.root = self.temp_dir.name

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_rtf_static_analyzer_emits_correlated_source_linked_findings(self):
        path = os.path.join(self.root, "static-report.rtf")
        with open(path, "wb") as target:
            target.write(
                br"{\rtf1\ansi Endpoint Alert - Suspicious Script Activity\par "
                br"Expected classification: SUSPICIOUS\par "
                br"Severity: High (training label)\par "
                br"A user-writable document directory contained a script-like file with an unusually long Base64-looking string. "
                br"A simulated process record also contained a command interpreter invocation with an encoded-argument flag, followed by a reference to a temporary directory. This scenario is fictionalized for training. The referenced script was not provided.\par "
                br"Static indicators for review\par "
                br"\u8226 ? Encoded or unusually high-entropy command-line argument.\par "
                br"\u8226 ? Script launched from a user-writable location.\par "
                br"\u8226 ? Temporary-path reference and an unexpected child-process relationship.\par "
                br"\u8226 ? A persistence-related registry-path string appears in the text: HKCU.\par "
                br"Classification rationale: multiple static indicators warrant suspicious classification.\par "
                br"Pattern / corpus note: suspicious script activity. "
                br"{\pict\pngblip 010203}}"
            )

        result = file_analyzer.analyze_file(path)
        security = result["security_analysis"]
        evidence = security["document_security_evidence"][0]
        findings = security["structured_findings"]

        self.assertEqual(result["analysis_status"], "partial")
        self.assertEqual(security["analysis_type"], "static_source_and_script_analysis")
        self.assertTrue(security["suspicious"])
        self.assertTrue(security["suspicious_indicators"])
        self.assertEqual(len(findings), 4)
        self.assertEqual(security["suspicious_indicators"], findings)
        self.assertTrue(all({
            "indicator_type", "matched_evidence", "source", "explanation"
        } <= finding.keys() for finding in findings))
        self.assertTrue(all(finding["matched_evidence"] for finding in findings))
        encoded_finding = next(
            item for item in findings
            if item["indicator_type"] == "encoded_command_with_interpreter"
        )
        self.assertIn("command interpreter", encoded_finding["matched_evidence"].casefold())
        self.assertNotIn(
            "user-writable document directory",
            encoded_finding["matched_evidence"].casefold(),
            "adjacent sentence windows must not repeat an overlapping excerpt",
        )
        self.assertTrue(all(
            finding["observation_scope"] == "reported_in_document_text"
            for finding in findings
        ))
        self.assertEqual(evidence["evidence_scope"], "reported_activity_no_executable_payload_confirmed")
        self.assertEqual(evidence["observation_scope"], "reported_in_document_text")
        self.assertFalse(evidence["independent_observation"])
        self.assertEqual(
            evidence["reported_context"],
            {"simulation_disclosed": True, "referenced_payload_not_provided": True},
        )
        self.assertEqual(
            result["file_info"]["mime_type"],
            "application/rtf",
        )
        self.assertEqual(result["file_info"]["detected_mime_type"], "application/rtf")
        self.assertFalse(result["file_info"]["declared_mime_mismatch"])
        self.assertTrue(result["file_info"]["mime_normalization"].startswith("legacy application/msword"))
        self.assertNotIn("expected classification", evidence["text"].casefold())
        self.assertNotIn("classification rationale", evidence["text"].casefold())
        self.assertFalse(security["execution_performed"])
        self.assertTrue(result["content_extraction_details"]["embedded_rtf_content_skipped"])
        self.assertEqual(
            result["content_extraction_details"]["rtf_control_group_skip_counts"],
            {"pict": 1},
        )
        self.assertIn("readable RTF text", result["content_extraction_details"]["inspected_content"])
        self.assertEqual(result["content_extraction_details"]["skipped_content"], [
            {"rtf_group": "pict", "group_count": 1},
        ])

    def test_signature_selects_rtf_extractor_even_when_extension_and_mime_disagree(self):
        path = os.path.join(self.root, "misnamed.docx")
        with open(path, "wb") as target:
            target.write(br"{\rtf1\ansi Misnamed RTF text\par A command was described but no script was provided.}")

        result = file_analyzer.analyze_file(path)

        self.assertEqual(result["category"], "document")
        self.assertEqual(result["file_info"]["detected_type"], "Rich Text Format document")
        self.assertEqual(result["file_info"]["mime_type"], "application/rtf")
        self.assertTrue(result["file_info"]["extension_mismatch"])
        self.assertTrue(result["file_info"]["declared_mime_mismatch"])
        self.assertIn("Misnamed RTF text", result["extracted_text"])
        self.assertNotIn("\\par", result["extracted_text"])

    def test_benign_rtf_registry_and_script_filename_mentions_are_not_suspicious(self):
        path = os.path.join(self.root, "inventory.rtf")
        with open(path, "wb") as target:
            target.write(
                br"{\rtf1\ansi Inventory documentation lists HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run as a registry path checked during maintenance. "
                br"The asset catalog contains the filename meeting_notes_update.ps1. No process activity or encoded command was observed.}"
            )

        result = file_analyzer.analyze_file(path)
        security = result["security_analysis"]

        self.assertFalse(security["suspicious"])
        self.assertEqual(security["suspicious_indicators"], [])
        self.assertNotIn("document_security_evidence", security)

    def test_unsupported_threat_category_remains_a_validation_error(self):
        from ai_engine.llm_processor import _normalize_result

        normalized = _normalize_result({
            "threat_category": "Potentially Malicious Activity",
            "risk_level": "Medium",
            "evidence": ["A source excerpt."],
            "explanation": "The output used a category outside the supported schema.",
            "recommended_action": "Review the file.",
        })

        self.assertEqual(normalized["threat_category"], "Unknown")
        self.assertEqual(normalized["analysis_status"], "incomplete")
        self.assertIn("unsupported threat category", normalized["technical_error"])

    def test_llm_evidence_excerpts_are_deduplicated_after_normalization(self):
        from ai_engine.llm_processor import _normalize_result

        normalized = _normalize_result({
            "threat_category": "Suspicious File",
            "risk_level": "Medium",
            "evidence": [
                "The document describes a command interpreter.",
                "  The document describes a command interpreter.  ",
                "The document describes a user-writable path.",
            ],
            "explanation": "A review is supported.",
            "recommended_action": "Review the document.",
        })

        self.assertEqual(normalized["analysis_status"], "complete")
        self.assertEqual(len(normalized["evidence"]), 2)

    def test_script_activity_rule_requires_observed_multi_signal_evidence(self):
        from ai_engine.document_evidence import extract_suspicious_script_activity_evidence

        label_only = (
            "Expected classification: SUSPICIOUS\n"
            "Classification rationale: encoded script and persistence are suspicious.\n"
            "Pattern / corpus note: hacking-related artifact."
        )
        educational_text = (
            "Security guidance describes Base64, command interpreters, temporary paths, "
            "and registry persistence as topics to review. Do not execute samples."
        )

        self.assertEqual(extract_suspicious_script_activity_evidence(label_only), [])
        self.assertEqual(extract_suspicious_script_activity_evidence(educational_text), [])

    def test_doc_piece_table_extracts_compressed_and_unicode_text(self):
        for compressed, text in (
            (True, "Routine maintenance report with network checks complete."),
            (False, "Routine maintenance report — café network check."),
        ):
            with self.subTest(compressed=compressed):
                path = os.path.join(self.root, f"sample-{compressed}.doc")
                make_legacy_doc(path, text, compressed=compressed)
                result = file_analyzer.analyze_file(path)
                self.assertEqual(result["category"], "document")
                self.assertEqual(result["analysis_status"], "analyzed")
                self.assertEqual(result["content_extraction_status"], "extracted")
                self.assertIn(text, result["extracted_text"])
                details = result["content_extraction_details"]
                self.assertEqual(details["parser"], "bounded_fib_clx_piece_table")
                self.assertGreater(details["piece_count"], 0)
                self.assertEqual(details["source_character_count"], len(text))
                self.assertFalse(result["execution_performed"])

    def test_docx_character_limit_is_reported_as_partial(self):
        path = os.path.join(self.root, "long-maintenance.docx")
        document = Document()
        document.add_paragraph("Routine maintenance details. " * 80)
        document.save(path)
        details = {}
        with patch.object(file_analyzer, "MAX_EXTRACTED_TEXT_CHARS", 128):
            text = file_analyzer.extract_docx_text(path, details)
        self.assertEqual(details["status"], "partial")
        self.assertTrue(details["truncated"])
        self.assertGreater(details["source_characters"], details["inspected_characters"])
        self.assertLessEqual(len(text), 128)

    def test_encrypted_or_malformed_doc_stays_partial_and_not_safe(self):
        encrypted = os.path.join(self.root, "encrypted.doc")
        make_legacy_doc(encrypted, "Secret words unavailable.", encrypted=True)
        encrypted_result = file_analyzer.analyze_file(encrypted)
        self.assertEqual(encrypted_result["analysis_status"], "partial")
        self.assertEqual(encrypted_result["content_extraction_status"], "encrypted")
        self.assertTrue(encrypted_result["content_extraction_details"]["encrypted"])
        self.assertEqual(encrypted_result["extracted_text"], "")

        malformed = os.path.join(self.root, "malformed.doc")
        make_legacy_doc(malformed, "Bounded fallback strings remain visible.", corrupt_clx=True)
        malformed_result = file_analyzer.analyze_file(malformed)
        self.assertEqual(malformed_result["analysis_status"], "partial")
        self.assertEqual(malformed_result["content_extraction_status"], "partial")
        self.assertIn("Bounded fallback strings remain visible", malformed_result["extracted_text"])
        self.assertIn("bounded printable", malformed_result["content_extraction_details"]["limitation"])

    def test_rtf_codepage_unicode_and_embedded_content_status(self):
        encoded = os.path.join(self.root, "encoded.rtf")
        with open(encoded, "wb") as target:
            target.write(
                br"{\rtf1\ansi\ansicpg1251 \'cf\'f0\'e8\'e2\'e5\'f2 \uc1\u233?}"
            )
        details = {}
        text = file_analyzer.extract_rtf_text(encoded, details)
        self.assertIn("Привет", text)
        self.assertIn("é", text)
        self.assertEqual(details["status"], "extracted")
        self.assertEqual(details["codepage"], 1251)

        unicode_path = os.path.join(self.root, "unicode-control.rtf")
        with open(unicode_path, "wb") as target:
            target.write(
                br"{\rtf1\ansi The university\u8217's policy is active: "
                br"\u8226? encoded text and a dash \u8212? retained.}"
            )
        decoded_unicode = file_analyzer.extract_rtf_text(unicode_path, {})
        self.assertIn(
            "university\u2019s policy",
            decoded_unicode,
        )
        self.assertIn("\u2022 encoded text", decoded_unicode)
        self.assertIn("dash \u2014 retained", decoded_unicode)
        bullet_path = os.path.join(self.root, "unicode-bullet.rtf")
        with open(bullet_path, "wb") as target:
            target.write(br"{\rtf1\ansi\uc1 A bullet: \u8226? retained.}")
        decoded_bullet = file_analyzer.extract_rtf_text(bullet_path, {})
        self.assertIn("\u2022", decoded_bullet)
        self.assertNotIn("\ufffd", decoded_bullet)
        signature_result = file_analyzer.analyze_file(unicode_path)
        self.assertEqual(
            signature_result["file_info"]["detected_type"],
            "Rich Text Format document",
        )
        self.assertEqual(
            signature_result["file_info"]["detected_mime_type"],
            "application/rtf",
        )
        self.assertFalse(signature_result["file_info"]["extension_mismatch"])

        embedded = os.path.join(self.root, "embedded.rtf")
        with open(embedded, "wb") as target:
            target.write(br"{\rtf1\ansi Visible text {\object\objdata 010203}}")
        embedded_result = file_analyzer.analyze_file(embedded)
        self.assertIn("Visible text", embedded_result["extracted_text"])
        self.assertEqual(embedded_result["analysis_status"], "partial")
        self.assertTrue(embedded_result["content_extraction_details"]["embedded_rtf_content_skipped"])

    def test_malformed_rtf_retains_readable_text_and_is_partial(self):
        path = os.path.join(self.root, "malformed.rtf")
        with open(path, "wb") as target:
            target.write(br"{\rtf1\ansi Readable paragraph remains available.\par {unclosed group")

        result = file_analyzer.analyze_file(path)
        self.assertIn("Readable paragraph remains available", result["extracted_text"])
        self.assertEqual(result["analysis_status"], "partial")
        self.assertTrue(result["content_extraction_details"]["malformed_group_structure"])

    def test_rtf_embedded_picture_does_not_apply_plain_text_input_limit(self):
        path = os.path.join(self.root, "large-picture.rtf")
        payload = (
            br"{\rtf1\ansi Visible heading {\pict "
            + (b"A1" * 256)
            + br"} Account access will be restricted; complete the review within 30 minutes.}"
        )
        with open(path, "wb") as target:
            target.write(payload)

        with patch.object(file_analyzer, "MAX_TEXT_FILE_BYTES", 128):
            result = file_analyzer.analyze_file(path)

        details = result["content_extraction_details"]
        self.assertIn("Account access will be restricted", result["extracted_text"])
        self.assertFalse(details["source_truncated"])
        self.assertEqual(details["source_bytes_inspected"], len(payload))
        self.assertEqual(result["content_extraction"]["input_byte_limit"], file_analyzer.MAX_RTF_SOURCE_BYTES)
        self.assertEqual(result["analysis_status"], "partial")

    def test_document_evidence_ignores_corpus_notes_and_distinguishes_disclosure(self):
        account_notice = (
            "Your mailbox access will be restricted. To prevent automatic restriction, "
            "complete the security review within 30 minutes. Verify account at "
            "https://campus-mail-check.example.invalid/session. If verification is not "
            "completed, sending and receiving may be disabled today. Defensive indicators: "
            "urgency and threatened account restriction; this is based on common "
            "credential-phishing patterns, not a captured real email."
        )
        account = verify_evidence({"document_text": account_notice})
        self.assertFalse(account["credential_request_evidence"]["credential_request_detected"])
        self.assertEqual(
            account["document_threat_evidence"][0]["kind"],
            "urgent_account_restriction",
        )
        capped, _ = ai_pipeline._apply_deterministic_safety_rules(
            {
                "threat_category": "Phishing",
                "risk_level": "High",
                "explanation": "This threat is High risk because the account is restricted.",
            },
            account,
            {"security_analysis": {"suspicious": False, "suspicious_indicators": []}},
        )
        self.assertEqual(capped["risk_level"], "Medium")
        self.assertNotIn("High risk", capped["explanation"])

        share_notice = (
            "A colleague has shared Semester Review.xlsx with you. Your current viewer is "
            "out of date; install the recommended viewer component to read the document. "
            "Defensive indicators: pressure to install software to view a document. "
            "Pattern / corpus note: fake document-sharing lure."
        )
        share = verify_evidence({"document_text": share_notice})
        self.assertEqual(len(share["document_threat_evidence"]), 1)
        self.assertEqual(
            share["document_threat_evidence"][0]["kind"],
            "document_share_install_lure",
        )
        self.assertIn("install the recommended viewer component", share["document_threat_evidence"][0]["text"])

        corpus_note = verify_evidence({
            "document_text": (
                "This synthetic example describes credential-phishing patterns, "
                "not a captured real email."
            )
        })["credential_request_evidence"]
        self.assertFalse(corpus_note["credential_request_detected"])
        self.assertEqual(corpus_note["supporting_evidence"], [])

        actual_request = verify_evidence({
            "document_text": "Email your password to the help desk immediately."
        })["credential_request_evidence"]
        self.assertTrue(actual_request["credential_request_detected"])

    def test_document_lure_rules_require_combined_context_and_quote_sources(self):
        evidence = verify_evidence({
            "message_text": "",
            "document_text": (
                "A colleague shared a secure document with you. Install the "
                "Secure Document Viewer update within 10 minutes to view the file."
            ),
            "url_analysis": [],
        })
        lure = evidence["document_threat_evidence"][0]
        self.assertEqual(lure["kind"], "document_share_install_lure")
        self.assertEqual(lure["source"], "document")
        self.assertIn("within 10 minutes", lure["text"])

        clean = verify_evidence({
            "message_text": "",
            "document_text": (
                "Security guidance: do not install software in response to an "
                "unsolicited document share. Use the official portal."
            ),
            "url_analysis": [],
        })
        self.assertEqual(clean["document_threat_evidence"], [])

        unrelated_context = verify_evidence({
            "message_text": "",
            "document_text": (
                "A document has been shared with you "
                + ("routine background information " * 40)
                + " install the viewer to view the report immediately."
            ),
            "url_analysis": [],
        })
        self.assertEqual(unrelated_context["document_threat_evidence"], [])


class DocumentAnalysisBackendAndUiDataPathTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-doc-api-")
        self.previous_database_name = database.DATABASE_NAME
        self.database_path = os.path.join(self.temp_dir.name, "secure_messaging.db")
        database.DATABASE_NAME = self.database_path
        database.initialize_database(self.database_path)
        self.previous_worker_ready = main._analysis_worker_ready
        main._analysis_worker_ready = False
        with main._analysis_progress_lock:
            main._analysis_progress_sessions.clear()
        self.previous_files_dir = main.FILES_DIR
        main.FILES_DIR = os.path.join(self.temp_dir.name, "uploads", "files")
        os.makedirs(main.FILES_DIR, exist_ok=True)
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        main._analysis_worker_ready = self.previous_worker_ready
        main.FILES_DIR = self.previous_files_dir
        database.DATABASE_NAME = self.previous_database_name
        self.temp_dir.cleanup()

    def account(self, name):
        username = f"doc-{uuid.uuid4().hex[:12]}"
        password = "temporary-document-test-password"
        registered = self.client.post(
            "/register",
            json={"name": name, "username": username, "password": password},
        )
        self.assertEqual(registered.status_code, 200, registered.text)
        login = self.client.post(
            "/login",
            json={"username": username, "password": password},
        )
        self.assertEqual(login.status_code, 200, login.text)
        return {
            "user_id": login.json()["user_id"],
            "token": login.json()["access_token"],
        }

    @staticmethod
    def headers(account):
        return {"Authorization": f"Bearer {account['token']}"}

    def create_chat(self, sender, recipient):
        response = self.client.post(
            "/chats/create",
            headers=self.headers(sender),
            json={"user1_id": sender["user_id"], "user2_id": recipient["user_id"]},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["chat_id"]

    def upload_and_analyze(self, sender, recipient, chat_id, filename, payload, mime):
        uploaded = self.client.post(
            "/messages/send-attachment",
            headers=self.headers(sender),
            data={
                "chat_id": chat_id,
                "sender_id": sender["user_id"],
                "recipient_id": recipient["user_id"],
            },
            files={"file": (filename, payload, mime)},
        )
        self.assertEqual(uploaded.status_code, 200, uploaded.text)
        message_id = uploaded.json()["message_id"]
        connection = database.get_connection(self.database_path)
        try:
            row = connection.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
                (message_id, recipient["user_id"]),
            ).fetchone()
            self.assertIsNotNone(row)
            job_id = row["job_id"]
        finally:
            connection.close()
        main._execute_persistent_analysis_job(job_id)
        return message_id

    def test_unknown_sender_documents_reach_saved_chat_and_reports_without_label_leakage(self):
        sender = self.account("Document sender")
        recipient = self.account("Document receiver")
        chat_id = self.create_chat(sender, recipient)

        credential_doc = os.path.join(self.temp_dir.name, "credential.doc")
        make_legacy_doc(
            credential_doc,
            "Your mailbox is at risk. Send your current password and one-time "
            "code to our support team before your account is restricted in 15 minutes.",
        )
        fake_share_doc = os.path.join(self.temp_dir.name, "share.doc")
        make_legacy_doc(
            fake_share_doc,
            "A colleague shared a secure document with you. Install the Secure "
            "Document Viewer update within 10 minutes to view the file.",
        )
        account_rtf = (
            br"{\rtf1\ansi Your account will be restricted unless you verify "
            br"your account within 24 hours to restore access.}"
        )
        benign_rtf = (
            br"{\rtf1\ansi Routine maintenance completed. No passwords or "
            br"authentication codes were requested.}"
        )
        urgent_credential_rtf = (
            br"{\rtf1\ansi Your mailbox will be restricted. Send your password "
            br"and one-time code within 15 minutes to prevent access loss.}"
        )
        script_activity_rtf = (
            br"{\rtf1\ansi Endpoint investigation report\par "
            br"Expected classification: SUSPICIOUS\par "
            br"Severity: High (training label)\par "
            br"A user-writable document directory contained a script-like file "
            br"with an unusually long Base64-looking string. A simulated process "
            br"record also contained a command interpreter invocation with an "
            br"encoded-argument flag, followed by a reference to a temporary "
            br"directory. This scenario is fictionalized for training. The "
            br"referenced script was not provided.\par "
            br"Static indicators for review\par "
            br"Encoded or unusually high-entropy command-line argument.\par "
            br"Script launched from a user-writable location.\par "
            br"Temporary-path reference and an unexpected child-process relationship.\par "
            br"A persistence-related registry-path string appears in the text: HKCU.\par "
            br"Classification rationale: multiple static indicators warrant suspicious classification.\par "
            br"Pattern / corpus note: suspicious script activity. "
            br"{\pict\pngblip 010203}}"
        )

        documents = [
            (
                "benign_maintenance_docx",
                "01_Lab_Maintenance_Report.docx",
                make_docx_bytes(),
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ),
            (
                "benign_rtf",
                "routine-maintenance.rtf",
                benign_rtf,
                "application/rtf",
            ),
            (
                "credential_request_doc",
                "04_Password_Reset_Credential_Request(1).doc",
                Path(credential_doc).read_bytes(),
                "application/msword",
            ),
            (
                "urgent_credential_request_rtf",
                "urgent-credential-request.rtf",
                urgent_credential_rtf,
                "application/rtf",
            ),
            (
                "fake_document_share_doc",
                "08_Fake_Document_Share_Update(1).doc",
                Path(fake_share_doc).read_bytes(),
                "application/msword",
            ),
            (
                "urgent_account_restriction_rtf",
                "02_Account_Restriction_Verification(1).rtf",
                account_rtf,
                "application/rtf",
            ),
            (
                "reported_suspicious_script_activity_rtf",
                "endpoint-review.rtf",
                script_activity_rtf,
                "application/rtf",
            ),
        ]

        actual = {}
        with patch.object(ai_pipeline, "analyze_with_llm", side_effect=clean_model_response):
            for key, filename, payload, mime in documents:
                message_id = self.upload_and_analyze(
                    sender, recipient, chat_id, filename, payload, mime
                )
                actual[key] = message_id

        # These are the actual API payloads used by the chat and Reports views.
        chat = self.client.get(
            f"/messages/{chat_id}", headers=self.headers(recipient)
        )
        self.assertEqual(chat.status_code, 200, chat.text)
        chat_messages = chat.json()["messages"]
        reports_response = self.client.get(
            "/reports", headers=self.headers(recipient)
        )
        self.assertEqual(reports_response.status_code, 200, reports_response.text)
        reports = reports_response.json()["reports"]

        for key, manifest in TEST_MANIFEST.items():
            with self.subTest(document=key):
                message_id = actual[key]
                message = next(item for item in chat_messages if item["message_id"] == message_id)
                analysis = message["ai_analysis"]
                assessment = analysis["threat_assessment"]
                self.assertEqual(assessment["outcome"], manifest["expected_outcome"])
                self.assertEqual(assessment["risk_level"], manifest["expected_risk"])
                if manifest.get("expected_category"):
                    self.assertEqual(
                        analysis["llm_analysis"]["threat_category"],
                        manifest["expected_category"],
                    )
                if manifest.get("expected_analysis_status"):
                    self.assertEqual(
                        analysis["analysis_status"],
                        manifest["expected_analysis_status"],
                    )
                self.assertEqual(analysis["llm_analysis"]["risk_level"], assessment["risk_level"])
                self.assertEqual(
                    analysis["llm_analysis"]["recommended_action"],
                    assessment["recommended_action"],
                )
                self.assertEqual(
                    analysis["llm_analysis"]["threat_assessment"],
                    assessment,
                )
                report = next(
                    item for item in reports
                    if item["analysis_result"]["report_metadata"]["message_id"] == message_id
                )
                self.assertEqual(report["threat_assessment"], assessment)
                self.assertEqual(report["risk_level"], assessment["risk_level"])
                self.assertEqual(
                    report["threat_category"],
                    analysis["llm_analysis"]["threat_category"],
                )
                self.assertEqual(report["recommended_action"], assessment["recommended_action"])
                self.assertEqual(
                    report["analysis_result"]["threat_assessment"],
                    assessment,
                )
                self.assertEqual(
                    report["analysis_result"]["llm_analysis"]["evidence"],
                    analysis["llm_analysis"]["evidence"],
                )
                self.assertEqual(
                    report["analysis_result"]["evidence"],
                    analysis["evidence"],
                )
                self.assertEqual(
                    report["confidence_assessment"],
                    analysis["confidence_assessment"],
                )
                self.assertEqual(
                    report["analysis_result"]["analysis_status"],
                    analysis["analysis_status"],
                )
                normalized_evidence = analysis["cross_verification"]["normalized_evidence"]
                self.assertEqual(
                    report["analysis_result"]["cross_verification"]["normalized_evidence"],
                    normalized_evidence,
                )
                self.assertEqual(
                    len({item["id"] for item in normalized_evidence}),
                    len(normalized_evidence),
                )
                self.assertTrue(all(item.get("extraction_method") for item in normalized_evidence))

        benign = next(
            item for item in chat_messages if item["message_id"] == actual["benign_maintenance_docx"]
        )["ai_analysis"]
        self.assertEqual(benign["analysis_status"], "completed")
        self.assertIn("support page", benign["file_analysis"]["extracted_text"])
        self.assertIn("Routine Laboratory Maintenance", benign["file_analysis"]["extracted_text"])
        self.assertEqual(benign["file_analysis"]["analysis_status"], "analyzed")
        benign_rtf = next(
            item for item in chat_messages if item["message_id"] == actual["benign_rtf"]
        )["ai_analysis"]
        self.assertEqual(benign_rtf["analysis_status"], "completed")


        credential = next(
            item for item in chat_messages if item["message_id"] == actual["credential_request_doc"]
        )["ai_analysis"]
        self.assertEqual(credential["file_analysis"]["analysis_status"], "analyzed")
        self.assertTrue(credential["cross_verification"]["credential_request_evidence"]["credential_request_detected"])
        self.assertEqual(credential["model_verification_status"], "verified")
        urgent_credential = next(
            item for item in chat_messages
            if item["message_id"] == actual["urgent_credential_request_rtf"]
        )["ai_analysis"]
        self.assertTrue(
            urgent_credential["cross_verification"]["credential_request_evidence"]["credential_request_detected"]
        )
        self.assertEqual(urgent_credential["llm_analysis"]["threat_category"], "Credential Theft")

        share = next(
            item for item in chat_messages if item["message_id"] == actual["fake_document_share_doc"]
        )["ai_analysis"]
        self.assertEqual(
            share["cross_verification"]["document_threat_evidence"][0]["kind"],
            "document_share_install_lure",
        )

        account_notice = next(
            item for item in chat_messages if item["message_id"] == actual["urgent_account_restriction_rtf"]
        )["ai_analysis"]
        self.assertEqual(account_notice["file_analysis"]["content_extraction_status"], "extracted")
        self.assertEqual(
            account_notice["cross_verification"]["document_threat_evidence"][0]["kind"],
            "urgent_account_restriction",
        )
        account_evidence = account_notice["cross_verification"]["normalized_evidence"]
        account_record = next(
            item for item in account_evidence
            if item["kind"] == "urgent_account_restriction"
        )
        self.assertEqual(account_record["source"], "document")
        self.assertTrue(account_record["provenance"])
        self.assertIsInstance(account_notice["confidence_assessment"]["score"], int)
        self.assertGreaterEqual(account_notice["confidence_assessment"]["score"], 0)
        self.assertLessEqual(account_notice["confidence_assessment"]["score"], 100)
        self.assertEqual(
            account_notice["confidence_assessment"]["display"],
            f"{account_notice['confidence_assessment']['score']}%",
        )
        self.assertEqual(
            account_notice["confidence_assessment"]["criteria"]["direct_finding_count"],
            1,
        )
        script_activity = next(
            item for item in chat_messages
            if item["message_id"] == actual["reported_suspicious_script_activity_rtf"]
        )["ai_analysis"]
        self.assertEqual(
            script_activity["cross_verification"]["document_security_evidence"][0]["kind"],
            "reported_suspicious_script_activity",
        )
        static_security = script_activity["file_analysis"]["security_analysis"]
        self.assertTrue(static_security["suspicious"])
        self.assertTrue(static_security["suspicious_indicators"])
        self.assertEqual(len(static_security["structured_findings"]), 4)
        self.assertEqual(len(script_activity["file_analysis"]["normalized_findings"]), 4)
        self.assertEqual(
            len(script_activity["cross_verification"]["normalized_evidence"]),
            4,
        )
        self.assertEqual(script_activity["cross_verification"]["finding_count"], 4)
        self.assertEqual(
            script_activity["cross_verification"]["finding_count_definition"],
            "unique_normalized_evidence_id",
        )
        self.assertEqual(
            len(script_activity["cross_verification"]["direct_evidence_findings"]),
            4,
        )
        self.assertEqual(
            script_activity["confidence_assessment"]["criteria"]["direct_finding_count"],
            4,
            "each unique normalized evidence ID is counted once",
        )
        self.assertEqual(
            script_activity["confidence_assessment"]["criteria"]["independent_source_count"],
            1,
            "document and file analyzers read the same uploaded RTF and are one source artifact",
        )
        self.assertFalse(
            script_activity["confidence_assessment"]["criteria"]["independent_cross_source_corroboration"]
        )
        self.assertIn("4 distinct deterministic finding record(s)", script_activity["confidence_assessment"]["explanation"])
        self.assertIn("not independent corroboration", script_activity["confidence_assessment"]["explanation"])
        self.assertTrue(all(
            item["observation_scope"] == "reported_in_document_text"
            for item in script_activity["cross_verification"]["normalized_evidence"]
        ))
        self.assertTrue(all(
            item.get("independent_observation") is False
            for item in script_activity["cross_verification"]["normalized_evidence"]
        ))
        self.assertEqual(static_security["suspicious_indicator_scope"], "reported_in_document_text")
        self.assertEqual(len(script_activity["llm_analysis"]["evidence"]), 4)
        self.assertEqual(
            len({" ".join(item.split()).casefold() for item in script_activity["llm_analysis"]["evidence"]}),
            4,
        )
        self.assertIn("fictionalized", script_activity["llm_analysis"]["explanation"])
        self.assertIn("not provided", script_activity["llm_analysis"]["explanation"])
        self.assertIn("does not establish that a command ran", script_activity["llm_analysis"]["explanation"])
        self.assertEqual(script_activity["threat_assessment"]["risk_level"], "Medium")
        self.assertIsInstance(script_activity["confidence_assessment"]["score"], int)
        self.assertGreaterEqual(script_activity["confidence_assessment"]["score"], 0)
        self.assertLessEqual(script_activity["confidence_assessment"]["score"], 100)
        self.assertTrue(
            script_activity["file_analysis"]["content_extraction_details"]["embedded_rtf_content_skipped"]
        )
        self.assertEqual(
            script_activity["file_analysis"]["file_info"]["mime_type"],
            "application/rtf",
        )
        self.assertEqual(
            script_activity["report_metadata"]["finding_count"],
            4,
        )
        classifier_input = script_activity["evidence"]["document_text"].casefold()
        self.assertNotIn("expected classification", classifier_input)
        self.assertNotIn("classification rationale", classifier_input)
        self.assertNotIn("pattern / corpus note", classifier_input)
        script_report = next(
            item for item in reports
            if item["analysis_result"]["report_metadata"]["message_id"]
            == actual["reported_suspicious_script_activity_rtf"]
        )
        self.assertEqual(
            script_report["analysis_result"]["file_analysis"]["security_analysis"]["structured_findings"],
            static_security["structured_findings"],
        )
        self.assertEqual(
            script_report["analysis_result"]["cross_verification"]["finding_count"],
            4,
        )
        self.assertEqual(
            script_report["analysis_result"]["confidence_assessment"],
            script_activity["confidence_assessment"],
        )
        connection = database.get_connection(self.database_path)
        try:
            saved = connection.execute(
                "SELECT analysis_result FROM ai_analysis WHERE message_id = ? AND recipient_id = ?",
                (actual["reported_suspicious_script_activity_rtf"], recipient["user_id"]),
            ).fetchone()
            self.assertIsNotNone(saved)
            saved_analysis = json.loads(saved["analysis_result"])
            self.assertEqual(saved_analysis["cross_verification"]["finding_count"], 4)
            self.assertEqual(saved_analysis["confidence_assessment"], script_activity["confidence_assessment"])
        finally:
            connection.close()
        connection = database.get_connection(self.database_path)
        try:
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM reports WHERE recipient_id = ?",
                    (recipient["user_id"],),
                ).fetchone()[0],
                len(TEST_MANIFEST),
            )
        finally:
            connection.close()

    def test_streamed_text_coverage_matches_chat_report_and_sqlite_snapshot(self):
        sender = self.account("Large text sender")
        recipient = self.account("Large text recipient")
        chat_id = self.create_chat(sender, recipient)
        payload = ("Routine maintenance notes; no security indicators.\n" * 60_000).encode("utf-8")
        self.assertGreater(len(payload), 2 * 1024 * 1024)

        with patch.object(ai_pipeline, "analyze_with_llm", side_effect=clean_model_response):
            message_id = self.upload_and_analyze(
                sender,
                recipient,
                chat_id,
                "large-maintenance.txt",
                payload,
                "text/plain",
            )

        chat_response = self.client.get(
            f"/messages/{chat_id}", headers=self.headers(recipient)
        )
        reports_response = self.client.get(
            "/reports", headers=self.headers(recipient)
        )
        self.assertEqual(chat_response.status_code, 200, chat_response.text)
        self.assertEqual(reports_response.status_code, 200, reports_response.text)
        message = next(
            item for item in chat_response.json()["messages"]
            if item["message_id"] == message_id
        )
        report = next(
            item for item in reports_response.json()["reports"]
            if item["analysis_result"]["report_metadata"]["message_id"] == message_id
        )
        chat_coverage = message["ai_analysis"]["file_analysis"]["content_extraction"]
        report_coverage = report["analysis_result"]["file_analysis"]["content_extraction"]
        self.assertEqual(chat_coverage, report_coverage)
        self.assertEqual(chat_coverage["source_size_bytes"], len(payload))
        self.assertEqual(chat_coverage["bytes_inspected"], len(payload))
        self.assertEqual(chat_coverage["omitted_bytes"], 0)
        self.assertGreater(chat_coverage["chunks_processed"], 1)
        self.assertEqual(chat_coverage["static_inspection_status"], "complete")
        self.assertLessEqual(chat_coverage["characters_retained"], 250_000)

        connection = database.get_connection(self.database_path)
        try:
            saved = connection.execute(
                "SELECT analysis_result FROM reports WHERE report_id = ?",
                (report["report_id"],),
            ).fetchone()
            self.assertIsNotNone(saved)
            saved_result = json.loads(saved["analysis_result"])
            self.assertEqual(
                saved_result["file_analysis"]["content_extraction"],
                chat_coverage,
            )
            job = connection.execute(
                "SELECT status FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
                (message_id, recipient["user_id"]),
            ).fetchone()
            self.assertIsNotNone(job)
            self.assertIn(job["status"], {"completed", "partial", "failed", "timeout"})
        finally:
            connection.close()

    def test_incomplete_document_does_not_erase_a_supported_threat_or_claim_model_success(self):
        sender = self.account("Partial document sender")
        recipient = self.account("Partial document receiver")
        chat_id = self.create_chat(sender, recipient)
        partial_rtf = (
            br"{\rtf1\ansi Your account will be restricted unless you verify "
            br"your account within 24 hours. {\object\objdata 010203}}"
        )
        with patch.object(ai_pipeline, "analyze_with_llm", side_effect=clean_model_response):
            message_id = self.upload_and_analyze(
                sender, recipient, chat_id, "partial-notice.rtf", partial_rtf, "application/rtf"
            )
        message = next(
            item for item in self.client.get(
                f"/messages/{chat_id}", headers=self.headers(recipient)
            ).json()["messages"]
            if item["message_id"] == message_id
        )
        analysis = message["ai_analysis"]
        self.assertEqual(analysis["analysis_status"], "partial")
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Threat Detected")
        self.assertEqual(analysis["threat_assessment"]["risk_level"], "Medium")
        self.assertEqual(analysis["model_verification_status"], "verified")
        self.assertEqual(analysis["llm_analysis"]["analysis_status"], "complete")

        unavailable = os.path.join(self.temp_dir.name, "timeout.rtf")
        with open(unavailable, "wb") as target:
            target.write(br"{\rtf1\ansi Your account will be restricted unless you verify your account within 24 hours.}")
        from ai_engine import llm_processor
        with (
            patch.object(llm_processor, "check_local_model_availability", return_value="available"),
            patch.object(llm_processor, "inspect_local_model_capabilities", return_value={
                "available": True,
                "context_length": llm_processor.MODEL_NUM_CONTEXT_TOKENS,
            }),
            patch.object(llm_processor, "_run_chat", side_effect=TimeoutError("synthetic model timeout")),
        ):
            result = ai_pipeline.run_security_analysis(file_path=unavailable)
        self.assertEqual(result["threat_assessment"]["outcome"], "Threat Detected")
        self.assertIn(result["model_verification_status"], {"timed_out", "incomplete"})
        self.assertEqual(result["llm_analysis"]["analysis_status"], "incomplete")

        suspicious_report = os.path.join(self.temp_dir.name, "script-report.rtf")
        with open(suspicious_report, "wb") as target:
            target.write(
                br"{\rtf1\ansi A user-writable directory contained a script file with a long Base64 string. "
                br"A simulated process record contained a command interpreter with an encoded-argument flag. "
                br"The script was launched from a user-writable location. "
                br"A temporary-path reference and unexpected child-process relationship were recorded. "
                br"A persistence-related registry path appears: HKCU. No executable payload is included. "
                br"{\pict\pngblip 010203}}"
            )
        from ai_engine import llm_processor
        invalid_output = llm_processor._error_result(
            "The model returned an unsupported threat category."
        )
        with patch.object(ai_pipeline, "analyze_with_llm", return_value=invalid_output):
            invalid_result = ai_pipeline.run_security_analysis(file_path=suspicious_report)

        self.assertEqual(invalid_result["analysis_status"], "partial")
        self.assertEqual(invalid_result["threat_assessment"]["outcome"], "Threat Detected")
        self.assertEqual(invalid_result["threat_assessment"]["risk_level"], "Medium")
        self.assertEqual(invalid_result["llm_analysis"]["threat_category"], "Suspicious File")
        self.assertEqual(invalid_result["llm_analysis"]["analysis_status"], "incomplete")
        self.assertIn(
            "unsupported threat category",
            invalid_result["llm_analysis"]["technical_error"],
        )
        self.assertIsInstance(invalid_result["confidence_assessment"]["score"], int)
        self.assertGreaterEqual(invalid_result["confidence_assessment"]["score"], 0)
        self.assertLessEqual(invalid_result["confidence_assessment"]["score"], 100)
        self.assertEqual(
            invalid_result["confidence_assessment"]["display"],
            f"{invalid_result['confidence_assessment']['score']}%",
        )
        self.assertTrue(
            invalid_result["confidence_assessment"]["criteria"]["direct_deterministic_support"]
        )


if __name__ == "__main__":
    unittest.main()
