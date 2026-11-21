"""Real archive extraction retains leaf evidence through receiver persistence.

Fixtures, uploaded bytes and database rows are temporary. Only the local model
boundary is controlled; parsers, recursion, rules, jobs and HTTP responses run.
"""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from fastapi.testclient import TestClient

from ai_engine import ai_pipeline
from backend import database, main
from backend.tests.test_archive_extraction import make_docx, rar_reader_available, write_stored_rar
from backend.tests.archive_acceptance_fixtures import (
    PASSWORD, build_rar_acceptance_scenarios, write_password_rar4, write_stored_rar5,
)


DELIVERY = ("Fictional training notice. Your parcel could not be delivered. "
            "Pay the handling fee within 24 hours to arrange delivery. "
            "Review the delivery status at https://example.com/delivery.")


def zip_bytes(members):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in members:
            archive.writestr(name, payload)
    return output.getvalue()


def model_result(complete):
    return {"analysis_status": "complete" if complete else "incomplete", "retryable": False,
            "threat_category": "No Threat Detected" if complete else "Unknown",
            "risk_level": "Low" if complete else "Unknown", "confidence": None,
            "confidence_status": "not_calibrated", "evidence": [],
            "explanation": "Controlled clean opinion." if complete else "Controlled inference timeout.",
            "technical_error": "" if complete else "Controlled inference timeout.",
            "recommended_action": "May Open" if complete else "Cannot Determine Safely"}


class ArchiveContentPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture_folder = tempfile.TemporaryDirectory(prefix="securechat-rar-acceptance-fixtures-")
        cls.addClassCleanup(cls.fixture_folder.cleanup)
        artifacts = os.getenv("SECURECHAT_ARCHIVE_ACCEPTANCE_ARTIFACT_DIR")
        manifest = Path(artifacts, "manifest.json") if artifacts else None
        cases = (json.loads(manifest.read_text(encoding="utf-8"))["scenarios"] if manifest and manifest.is_file()
                 else build_rar_acceptance_scenarios(cls.fixture_folder.name))
        cls.scenarios = {case["id"]: case for case in cases}

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-archive-content-pipeline-")
        self.root = Path(self.directory.name)
        self.previous_database = database.DATABASE_NAME
        self.previous_files = main.FILES_DIR
        self.previous_worker_ready = main._analysis_worker_ready
        self.previous_overrides = dict(main.app.dependency_overrides)
        database.DATABASE_NAME = str(self.root / "archives.db")
        database.initialize_database()
        main.FILES_DIR = str(self.root / "attachments")
        Path(main.FILES_DIR).mkdir()
        main._analysis_worker_ready = False
        self.current_user = 1
        main.app.dependency_overrides[main.get_current_user] = lambda: {"user_id": self.current_user}
        connection = database.get_connection()
        try:
            connection.executemany("INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,'unused')",
                                   [(1, "Archive sender", "archive-sender"),
                                    (2, "Archive recipient", "archive-recipient"),
                                    (3, "Unrelated recipient", "archive-other")])
            connection.execute("INSERT INTO chats(chat_id,user1_id,user2_id) VALUES(1,1,2)")
            connection.commit()
        finally:
            connection.close()
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        main.app.dependency_overrides.clear()
        main.app.dependency_overrides.update(self.previous_overrides)
        main._analysis_worker_ready = self.previous_worker_ready
        main.FILES_DIR = self.previous_files
        database.DATABASE_NAME = self.previous_database
        self.directory.cleanup()

    def archive_bytes(self, extension, members):
        source = self.root / f"fixture.{extension}"
        if extension == "rar":
            if not rar_reader_available():
                self.skipTest("RAR parser and an extraction backend are required")
            write_stored_rar(source, members)
        else:
            try:
                import py7zr
            except ImportError:
                self.skipTest("py7zr is required")
            with py7zr.SevenZipFile(source, "w") as archive:
                for name, payload in members:
                    archive.writestr(payload, name)
        return source.read_bytes()

    def analyze_upload(self, extension, members, *, complete=True, payload=None, filename=None, scenario=None, model_override=None):
        payload = self.archive_bytes(extension, members) if payload is None else payload
        filename = filename or f"evidence.{extension}"
        self.current_user = 1
        uploaded = self.client.post("/messages/send-attachment",
                                    data={"chat_id": 1, "sender_id": 1, "recipient_id": 2},
                                    files={"file": (filename, payload, "application/octet-stream")})
        self.assertEqual(uploaded.status_code, 200, uploaded.text)
        message_id = uploaded.json()["message_id"]
        connection = database.get_connection()
        try:
            job_id = connection.execute("SELECT job_id FROM analysis_jobs WHERE message_id=? AND recipient_id=2",
                                        (message_id,)).fetchone()[0]
        finally:
            connection.close()
        with patch.object(ai_pipeline, "analyze_with_llm", return_value=model_result(complete) if model_override is None else model_override) as inference:
            main._execute_persistent_analysis_job(job_id)
        inference.assert_called_once()
        self.current_user = 2
        connection = database.get_connection()
        try:
            stored = connection.execute("SELECT analysis_id,analysis_result FROM ai_analysis WHERE message_id=? AND recipient_id=2",
                                         (message_id,)).fetchone()
            self.assertIsNotNone(stored)
            analysis = json.loads(stored["analysis_result"])
            report_row = connection.execute("SELECT * FROM reports WHERE analysis_id=? AND recipient_id=2",
                                             (stored["analysis_id"],)).fetchone()
            self.assertIsNotNone(report_row)
            self.assertEqual(json.loads(report_row["analysis_result"]), analysis)
            report_id = report_row["report_id"]
            self.last_report_id = report_id
            self.last_analysis_id = stored["analysis_id"]
            terminal = connection.execute("SELECT status FROM analysis_jobs WHERE job_id=?", (job_id,)).fetchone()[0]
            self.assertIn(terminal, {"completed", "partial", "failed", "timeout", "unsupported"})
        finally:
            connection.close()
        detail_response = self.client.get(f"/reports/{report_id}")
        self.assertEqual(detail_response.status_code, 200, detail_response.text)
        detail = detail_response.json()
        page_response = self.client.get("/reports", params={"view": "summary"})
        self.assertEqual(page_response.status_code, 200, page_response.text)
        summary = next(item for item in page_response.json()["reports"] if item["report_id"] == report_id)
        if scenario and os.getenv("SECURECHAT_ARCHIVE_ACCEPTANCE_ARTIFACT_DIR"):
            destination = Path(os.environ["SECURECHAT_ARCHIVE_ACCEPTANCE_ARTIFACT_DIR"])
            destination.mkdir(parents=True, exist_ok=True)
            fixture_path = destination / filename
            if not fixture_path.exists():
                fixture_path.write_bytes(payload)
            (destination / f"{scenario}.report.json").write_text(json.dumps(detail, ensure_ascii=False, indent=2), encoding="utf-8")
            (destination / f"{scenario}.summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        messages = self.client.get("/messages/1").json()["messages"]
        message = next(item for item in messages if item["message_id"] == message_id)
        for saved in (detail["analysis_result"], message["ai_analysis"]):
            self.assertEqual(saved["cross_verification"]["normalized_evidence"], analysis["cross_verification"]["normalized_evidence"])
            self.assertEqual(saved["threat_assessment"], analysis["threat_assessment"])
        self.assertEqual(summary["threat_assessment"], detail["threat_assessment"])
        security = analysis["file_analysis"]["security_analysis"]
        compact = summary["analysis_result"]["file_analysis"]["security_analysis"]
        if analysis["file_analysis"]["category"] == "archive":
            for key in ("regular_file_members_count", "members_supported_count", "members_extracted_count",
                        "members_inspected_count", "members_incomplete_count", "total_expanded_bytes"):
                self.assertEqual(compact[key], security[key], key)
        self.assertNotIn("members_analyzed", compact)
        self.current_user = 3
        self.assertEqual(self.client.get(f"/reports/{report_id}").status_code, 404)
        self.current_user = 2
        return analysis, payload, inference.call_args.args[0]

    def assert_rar_scenario(self, name):
        case = self.scenarios[name]
        payload = Path(case["path"]).read_bytes()
        analysis, _, supplied = self.analyze_upload("rar", None, payload=payload,
                                                   filename=case["filename"], scenario=name)
        file = analysis["file_analysis"]
        security = file["security_analysis"]
        canonical = analysis["cross_verification"]["normalized_evidence"]
        self.assertEqual(file["file_info"]["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertFalse(file["execution_performed"])
        self.assertEqual(security["archive_format"], "RAR archive")
        self.assertEqual(security["member_count_known"], case.get("expected_count_known", name != "corrupt"))
        self.assertEqual(security["regular_file_members_count"], case["expected_discovered"])
        self.assertEqual(security["members_inspected_count"], case["expected_inspected"])
        self.assertEqual(security["members_extracted_count"], case["expected_extracted"])
        self.assertEqual(len({item["id"] for item in canonical}), len(canonical))
        self.assertGreaterEqual(len(canonical), case["minimum_findings"])
        self.assertEqual(analysis["cross_verification"]["finding_count"], len(canonical))
        self.assertEqual(analysis["model_verification_status"], "verified")
        self.assertEqual(analysis["llm_analysis"]["analysis_status"], "complete")
        self.assertEqual(supplied["file_analysis"]["category"], "archive")
        if case["expected_text_marker"]:
            self.assertIn(case["expected_text_marker"], file["extracted_text"])
            self.assertIn(case["expected_text_marker"], analysis["evidence"]["document_text"])
        outcome = analysis["threat_assessment"]["outcome"]
        if case["expected_threat"]:
            self.assertEqual(outcome, "Threat Detected")
        elif case["expected_partial"]:
            self.assertEqual(outcome, "Unable to Determine")
        else:
            self.assertEqual(outcome, "No Threat Detected")
        if case["expected_partial"]:
            self.assertNotEqual(analysis["analysis_status"], "completed")
            self.assertNotEqual(outcome, "No Threat Detected")
            self.assertNotEqual(analysis["threat_assessment"]["recommended_action"], "May Open")
        else:
            self.assertIn(analysis["analysis_status"], {"complete", "completed", "completed_with_warnings"})
        self.assertIsInstance(analysis["confidence_assessment"]["score"], int)
        self.assertGreaterEqual(analysis["confidence_assessment"]["score"], 0)
        self.assertLessEqual(analysis["confidence_assessment"]["score"], 100)
        self.assertEqual(Path(case["path"]).read_bytes(), payload)
        artifacts = os.getenv("SECURECHAT_ARCHIVE_ACCEPTANCE_ARTIFACT_DIR")
        if artifacts:
            checks = {"scenario": name, "passed": True, "fixture_sha256": hashlib.sha256(payload).hexdigest(),
                      "fixture_unchanged": True, "model_boundary": "controlled_clean_opinion",
                      "archive_entry_count": security["archive_entry_count"], "regular_file_members_count": security["regular_file_members_count"],
                      "members_inspected_count": security["members_inspected_count"], "members_extracted_count": security["members_extracted_count"],
                      "analysis_status": analysis["analysis_status"], "final_assessment": analysis["threat_assessment"],
                      "finding_count": len(canonical), "finding_kinds": [item.get("kind") for item in canonical],
                      "analysis_id": self.last_analysis_id, "report_id": self.last_report_id}
            Path(artifacts, f"{name}.checks.json").write_text(json.dumps(checks, ensure_ascii=False, indent=2), encoding="utf-8")
        return analysis

    def test_rar_acceptance_01_normal_pdf(self):
        analysis = self.assert_rar_scenario("normal_pdf")
        member = analysis["file_analysis"]["security_analysis"]["members_analyzed"][0]
        self.assertEqual(member["category"], "pdf")
        self.assertEqual(member["file_info"]["detected_type"], "PDF document")
        self.assertEqual(member["extraction_status"], "extracted")

    def test_rar_acceptance_02_suspicious_pdf(self):
        analysis = self.assert_rar_scenario("suspicious_pdf")
        findings = analysis["cross_verification"]["normalized_evidence"]
        self.assertTrue(any(item.get("kind") == "credential_request" for item in findings), findings)
        self.assertTrue(any("docs/request.pdf" in item.get("source_location", "") for item in findings))

    def test_rar_acceptance_03_normal_docx(self):
        analysis = self.assert_rar_scenario("normal_docx")
        member = analysis["file_analysis"]["security_analysis"]["members_analyzed"][0]
        self.assertEqual(member["category"], "document")
        self.assertEqual(member["file_info"]["extension"], ".docx")

    def test_rar_acceptance_04_mixed_types(self):
        analysis = self.assert_rar_scenario("mixed_types")
        members = analysis["file_analysis"]["security_analysis"]["members_analyzed"]
        self.assertEqual({item["category"] for item in members}, {"pdf", "document", "image"})
        self.assertTrue(all(item["extracted_text"].strip() for item in members))

    def test_rar_acceptance_05_nested_zip(self):
        analysis = self.assert_rar_scenario("nested_zip")
        nested = analysis["file_analysis"]["security_analysis"]["members_analyzed"][0]
        self.assertEqual(nested["category"], "archive")
        self.assertEqual(nested["security_analysis"]["archive_format"].lower(), "zip")
        self.assertEqual(nested["security_analysis"]["members_inspected_count"], 1)
        self.assertIn("Routine", nested["security_analysis"]["members_analyzed"][0]["extracted_text"])

    def test_rar_acceptance_06_nested_rar5(self):
        analysis = self.assert_rar_scenario("nested_rar")
        nested = analysis["file_analysis"]["security_analysis"]["members_analyzed"][0]
        self.assertEqual(nested["category"], "archive")
        self.assertEqual(nested["file_info"]["detected_type"], "RAR archive")
        self.assertEqual(nested["security_analysis"]["members_inspected_count"], 1)
        self.assertIn("Routine", nested["security_analysis"]["members_analyzed"][0]["extracted_text"])

    def test_rar_acceptance_07_password_protected(self):
        analysis = self.assert_rar_scenario("password_protected")
        security = analysis["file_analysis"]["security_analysis"]
        self.assertTrue(security["container_password_required"])
        self.assertEqual(security["members_encrypted_count"], 1)
        self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)
        self.assertTrue(any("password" in item.lower() for item in security["limitations"]))

    def test_rar_acceptance_08_corrupt(self):
        analysis = self.assert_rar_scenario("corrupt")
        security = analysis["file_analysis"]["security_analysis"]
        self.assertTrue(security["limitations"] or security.get("error"))
        self.assertEqual(security["members_analyzed"], [])

    def test_rar_acceptance_09_empty(self):
        analysis = self.assert_rar_scenario("empty")
        security = analysis["file_analysis"]["security_analysis"]
        self.assertEqual(security["content_inspection"], "structure_only_no_regular_files")
        self.assertEqual(security["members_analyzed"], [])

    def test_rar_acceptance_10_unsupported_member(self):
        analysis = self.assert_rar_scenario("unsupported_member")
        self.assertEqual(analysis["file_analysis"]["security_analysis"]["members_unsupported_count"], 1)

    def test_rar_acceptance_11_unsafe_paths(self):
        analysis = self.assert_rar_scenario("unsafe_paths")
        security = analysis["file_analysis"]["security_analysis"]
        self.assertEqual(sum(member["analysis_status"] == "skipped_unsafe_path" for member in security["members_analyzed"]), 3)
        self.assertNotIn("UNSAFE", analysis["file_analysis"]["extracted_text"])
        self.assertFalse((self.root.parent / "outside.txt").exists())

    def test_rar_acceptance_12_extraction_limit(self):
        analysis = self.assert_rar_scenario("extraction_limit")
        security = analysis["file_analysis"]["security_analysis"]
        self.assertEqual(security["members_skipped_count"], 1)
        self.assertEqual(security["recursive_archive_accounting"]["members_attempted"], 50)

    def test_genuine_password_and_rar5_fixtures_pass_independent_7zip_integrity_check(self):
        from ai_engine.archive_reader import find_rar_backend
        backend = find_rar_backend()
        if backend is None or Path(backend).stem.lower() not in {"7z", "7zz", "7za"}:
            self.skipTest("Independent fixture validation requires an installed 7-Zip CLI")
        import rarfile
        fixtures = (write_password_rar4(self.root / "password-proof.rar"),
                    write_stored_rar5(self.root / "rar5-proof.rar", [("docs/proof.txt", b"Harmless fixture proof.")]))
        for source in fixtures:
            with self.subTest(fixture=source.name):
                with rarfile.RarFile(source) as archive:
                    self.assertEqual(len(archive.infolist()), 1)
                    self.assertIsNone(archive.strerror())
                    self.assertEqual(archive.needs_password(), source.name.startswith("password"))
                checked = subprocess.run([backend, "t", "-p" + PASSWORD, str(source)], capture_output=True,
                                         timeout=20, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
                self.assertEqual(checked.returncode, 0, checked.stdout.decode(errors="replace") + checked.stderr.decode(errors="replace"))

    def test_nested_document_lure_survives_rar_and_7z_jobs_clean_opinion_and_model_failure(self):
        document = make_docx(DELIVERY)
        nested = zip_bytes([("docs/delivery.docx", document)])
        for extension in ("rar", "7z"):
            for complete in (True, False):
                with self.subTest(format=extension, model_complete=complete):
                    analysis, payload, supplied = self.analyze_upload(extension, [("nested/content.zip", nested)], complete=complete)
                    canonical = analysis["cross_verification"]["normalized_evidence"]
                    lures = [item for item in canonical if item.get("kind") == "delivery_payment_lure"]
                    self.assertTrue(lures, canonical)
                    self.assertEqual(len({item["id"] for item in canonical}), len(canonical))
                    for finding in lures:
                        self.assertEqual(finding["rule_id"], "document.delivery_payment_lure")
                        self.assertIn("nested/content.zip!/docs/delivery.docx", finding["source_location"])
                        for provenance in finding["provenance"]:
                            self.assertEqual(provenance["file_sha256"], hashlib.sha256(document).hexdigest())
                            self.assertEqual(provenance["container_sha256"], hashlib.sha256(payload).hexdigest())
                            self.assertEqual(provenance["archive_member"], "nested/content.zip!/docs/delivery.docx")
                    leaf = analysis["file_analysis"]["security_analysis"]["members_analyzed"][0]["security_analysis"]["members_analyzed"][0]
                    self.assertEqual({item["id"] for item in leaf["normalized_findings"]}, {item["id"] for item in canonical})
                    self.assertEqual(analysis["threat_assessment"]["outcome"], "Threat Detected")
                    self.assertEqual(analysis["threat_assessment"]["risk_level"], "Medium")
                    self.assertEqual(analysis["threat_assessment"]["attachment_safety"], "not_assessed")
                    self.assertFalse(analysis["threat_assessment"]["compromise_confirmed"])
                    self.assertEqual(analysis["confidence_assessment"]["criteria"]["independent_source_count"], 1)
                    self.assertIsInstance(analysis["confidence_assessment"]["score"], int)
                    self.assertGreaterEqual(analysis["confidence_assessment"]["score"], 0)
                    self.assertLessEqual(analysis["confidence_assessment"]["score"], 100)
                    self.assertIn("handling fee", supplied["document_text"])

    def test_repeated_document_preserves_distinct_locations_without_duplicate_findings(self):
        document = make_docx(DELIVERY)
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                analysis, _, _ = self.analyze_upload(extension, [("first.docx", document),
                                                               ("nested.zip", zip_bytes([("second.docx", document)]))])
                lures = [item for item in analysis["cross_verification"]["normalized_evidence"]
                         if item.get("kind") == "delivery_payment_lure"]
                self.assertEqual(len(lures), 1, lures)
                self.assertEqual({item["archive_member"] for item in lures[0]["provenance"]},
                                 {"first.docx", "nested.zip!/second.docx"})
                self.assertEqual(analysis["confidence_assessment"]["criteria"]["independent_source_count"], 1)

    def test_extracted_routine_text_with_unsupported_member_stays_partial_and_undetermined(self):
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                analysis, _, _ = self.analyze_upload(extension, [("routine.txt", b"Routine meeting minutes."),
                                                               ("opaque.unknownext", b"\x00\x01\xff\x02\x00")])
                self.assertEqual(analysis["analysis_status"], "partial")
                self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
                self.assertNotEqual(analysis["threat_assessment"]["recommended_action"], "May Open")
                security = analysis["file_analysis"]["security_analysis"]
                self.assertGreater(security["members_extracted_count"], security["members_inspected_count"])
                self.assertEqual(security["members_unsupported_count"], 1)
                self.assertEqual(analysis["cross_verification"]["normalized_evidence"], [])
                self.assertEqual(self.client.get("/reports", params={"view": "summary", "filter": "safe"}).json()["count"], 0)


if __name__ == "__main__":
    unittest.main()
