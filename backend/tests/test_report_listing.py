"""Report paging/search tests use temporary databases and never invoke a model."""

import json
import base64
import copy
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import database, main
from backend.report_summary import REPORT_SUMMARY_POLICY_VERSION
from backend.tests.confidence_fixtures import insert_security_fixture, update_security_fixture


class ReportListingTests(unittest.TestCase):
    def setUp(self):
        self.previous_path = database.DATABASE_NAME
        self.folder = tempfile.TemporaryDirectory(prefix="securechat-report-list-")
        database.DATABASE_NAME = os.path.join(self.folder.name, "reports.db")
        database.initialize_database()
        connection = database.get_connection()
        connection.executemany("INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,'unused')",
            [(1, "Reader", "reader"), (2, "Other", "other"), (3, "Sender", "sender")])
        connection.commit()
        connection.close()
        main.app.dependency_overrides[main.get_current_user] = lambda: {"user_id": 1}
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        main.app.dependency_overrides.pop(main.get_current_user, None)
        database.DATABASE_NAME = self.previous_path
        self.folder.cleanup()

    def add(self, report_id, *, owner=1, number=None, date="2026-10-24", time="09:00:00", outcome="No Threat Detected",
            risk="Low", status="completed", saved_extra=None, content="Full saved content", expires="2099-01-01 00:00:00"):
        saved = {"analysis_status": status, "threat_assessment": {"outcome": outcome, "risk_level": risk, "recommended_action": "May Open"},
            "llm_analysis": {"analysis_status": "complete"}, "report_metadata": {"filename": "saved-document.txt"},
            "file_analysis": {"analysis_status": "completed", "content_extraction": {"status": "success", "text": "extracted fallback"}}}
        saved.update(saved_extra or {})
        connection = database.get_connection()
        insert_security_fixture(connection, "reports", {
            "report_id": report_id, "report_number": number if number is not None else report_id,
            "analysis_id": report_id, "sender_id": 3, "recipient_id": owner, "sender_status": "unknown_sender",
            "analysis_date": date, "analysis_time": time, "content_analyzed": content, "threat_category": "Phishing",
            "risk_level": risk, "evidence": "{}", "explanation": "Persisted explanation.", "expires_at": expires,
            "analysis_result": saved, "created_at": date + " " + time,
        })
        connection.commit()
        connection.close()
        return saved

    def page(self, **params):
        response = self.client.get("/reports", params={"view": "summary", **params})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def scoped_document(self):
        note = "Configured text/OCR inspection does not decode QR codes or interpret non-text visual content."
        details = {"status": "extracted", "text_extraction_status": "extracted", "ocr_status": "completed",
            "configured_inspection_complete": True, "character_truncated": False,
            "inspection_scope": "document_text_and_embedded_image_ocr", "coverage_notes": [note]}
        return {"analysis_status": "completed_with_warnings", "model_verification_status": "verified",
            "deterministic_analysis_status": "completed", "processing_warnings": [note],
            "analysis_limitations": [], "processing_errors": [], "consistency_check": {"is_consistent": True, "warnings": []},
            "threat_assessment": {"outcome": "No Threat Detected", "risk_level": "Low",
                "analysis_status": "completed_with_warnings", "scope": "inspected_document_content",
                "inspection_scope": details["inspection_scope"], "attachment_safety": "not_assessed",
                "recommended_action": "Review Inspected Scope"},
            "llm_analysis": {"analysis_status": "complete", "model_verification_status": "verified",
                "threat_category": "No Threat Detected", "risk_level": "Low"},
            "cross_verification": {"normalized_evidence": []},
            "report_metadata": {"filename": "meeting.odt"},
            "file_analysis": {"category": "document", "analysis_status": "analyzed", "content_extraction_status": "extracted",
                "content_extraction_details": details, "content_extraction": {**details, "details": details},
                "extracted_text": "Private academic meeting minutes."}}

    def test_completed_document_scope_notes_match_list_detail_and_filters(self):
        saved = self.scoped_document()
        saved = self.add(1, status="completed_with_warnings", saved_extra=saved)
        for filter in ("all", "safe", "low-risk", "complete"):
            with self.subTest(filter=filter):
                self.assertEqual(self.page(filter=filter)["count"], 1)
        self.assertEqual(self.page(filter="partial")["count"], 0)
        self.assertEqual(self.page(filter="undetermined")["count"], 0)
        summary = self.page()["reports"][0]
        detail = self.client.get("/reports/1").json()
        full = self.client.get("/reports").json()["reports"][0]
        for report in (summary, detail, full):
            self.assertEqual(report["analysis_status"], "completed_with_warnings")
            self.assertEqual(report["threat_assessment"], saved["threat_assessment"])
            self.assertEqual(report["risk_level"], "Low")
            self.assertIsInstance(report["confidence_assessment"]["score"], int)
            self.assertEqual(report["confidence_assessment"]["score"], saved["confidence_score"])
            self.assertEqual(report["processing_warnings"], saved["processing_warnings"])
        compact = summary["analysis_result"]
        self.assertEqual(compact["file_analysis"]["content_extraction_details"], saved["file_analysis"]["content_extraction_details"])
        self.assertEqual(compact["model_verification_status"], "verified")
        self.assertEqual(compact["llm_analysis"]["analysis_status"], "complete")
        self.assertEqual(compact["deterministic_analysis_status"], "completed")
        self.assertNotIn("Private academic", json.dumps(summary))
        connection = database.get_connection()
        self.assertEqual(json.loads(connection.execute("SELECT analysis_result FROM reports WHERE report_id=1").fetchone()[0]), saved)
        self.assertEqual(connection.execute("SELECT incomplete FROM report_list_index WHERE report_id=1").fetchone()[0], 0)
        connection.close()

    def test_document_scope_notes_cannot_override_actual_failures(self):
        mutations = (
            ("processing_errors", ["OCR failed"]),
            ("analysis_limitations", ["Text was omitted"]),
            ("processing_warnings", ["An unsupported embedded object was skipped"]),
            ("model_verification_status", "unavailable"),
            ("consistency_check", {"is_consistent": False, "warnings": []}),
        )
        cases = []
        for key, value in mutations:
            saved = self.scoped_document()
            saved[key] = value
            cases.append((key, saved))
        for key, value in (("configured_inspection_complete", False), ("status", "partial"), ("character_truncated", True)):
            saved = self.scoped_document()
            saved["file_analysis"]["content_extraction_details"][key] = value
            cases.append((key, saved))
        saved = self.scoped_document()
        saved["llm_analysis"]["analysis_status"] = "incomplete"
        cases.append(("model_incomplete", saved))
        saved = self.scoped_document()
        saved["file_analysis"]["analysis_status"] = "partial"
        cases.append(("file_partial", saved))
        for report_id, (name, saved) in enumerate(cases, 1):
            self.add(report_id, status="completed_with_warnings", saved_extra=saved)
            with self.subTest(failure=name):
                report = next(item for item in self.page()["reports"] if item["report_id"] == report_id)
                self.assertEqual(report["threat_assessment"]["outcome"], "Unable to Determine")
                self.assertEqual(report["risk_level"], "Undetermined")
        self.assertEqual(self.page(filter="safe")["count"], 0)
        self.assertEqual(self.page(filter="complete")["count"], 0)
        self.assertEqual(self.page(filter="partial")["count"], len(cases))

    def test_supported_document_threat_scope_notes_are_completed_but_failed_ocr_is_partial(self):
        saved = self.scoped_document()
        finding = {"id": "document-delivery-proof", "source": "document", "kind": "delivery_payment_lure",
            "rule_id": "document.delivery_payment_lure", "severity": "Medium", "risk_level": "Medium",
            "matched_evidence": "Pay the parcel delivery fee today.", "source_location": "DOCUMENT PARAGRAPH 1"}
        saved["threat_assessment"].update({"scope": "observed_document_content", "outcome": "Threat Detected",
            "risk_level": "Medium", "recommended_action": "Do Not Open Until Verified",
            "reason_code": "supported_document_lure", "evidence_ids": [finding["id"]]})
        saved["llm_analysis"].update({"threat_category": "Phishing", "risk_level": "Medium"})
        saved["cross_verification"]["normalized_evidence"] = [finding]
        self.add(1, status="completed_with_warnings", outcome="Threat Detected", risk="Medium", saved_extra=saved)
        self.assertEqual(self.page(filter="complete")["count"], 1)
        self.assertEqual(self.page(filter="partial")["count"], 0)
        for report in (self.page()["reports"][0], self.client.get("/reports/1").json()):
            self.assertEqual(report["analysis_status"], "completed_with_warnings")
            self.assertEqual(report["threat_assessment"]["outcome"], "Threat Detected")
            self.assertEqual(report["risk_level"], "Medium")
            self.assertEqual(report["processing_warnings"], saved["processing_warnings"])

        partial = copy.deepcopy(saved)
        partial["analysis_status"] = "partial"
        partial["threat_assessment"]["analysis_status"] = "partial"
        partial["file_analysis"]["analysis_status"] = "partial"
        partial["file_analysis"]["content_extraction_details"].update({"status": "partial", "ocr_status": "partial",
            "configured_inspection_complete": False, "limitation": "Embedded image OCR timed out."})
        partial["analysis_limitations"] = ["Embedded image OCR timed out."]
        self.add(2, status="partial", outcome="Threat Detected", risk="Medium", saved_extra=partial)
        self.assertEqual([item["report_id"] for item in self.page(filter="complete")["reports"]], [1])
        self.assertEqual([item["report_id"] for item in self.page(filter="partial")["reports"]], [2])
        self.assertEqual(self.page(filter="threats")["count"], 2)
        self.assertEqual(self.page(filter="safe")["count"], 0)

    def test_scoped_completed_doc_and_docx_need_no_odt_specific_flag(self):
        for report_id, extension in enumerate(("doc", "docx"), 1):
            saved = self.scoped_document()
            saved["analysis_status"] = "completed"
            saved["threat_assessment"]["analysis_status"] = "completed"
            saved["processing_warnings"] = []
            saved["report_metadata"]["filename"] = "meeting." + extension
            details = saved["file_analysis"]["content_extraction_details"]
            details.pop("configured_inspection_complete")
            details["coverage_notes"] = []
            saved["file_analysis"]["content_extraction"] = copy.deepcopy(details)
            self.add(report_id, saved_extra=saved)
        self.assertEqual(self.page(filter="safe")["count"], 2)
        self.assertEqual(self.page(filter="complete")["count"], 2)

    def test_page_count_and_order_use_timestamps_and_stable_id_not_display_number(self):
        self.add(101, number=900, date="2026-10-23")
        self.add(202, number=2)
        self.add(303, number=1)
        self.add(404, owner=2)
        self.add(505, expires="2000-01-01 00:00:00")
        result = self.page(limit=2)
        self.assertEqual((result["count"], result["total_count"]), (3, 3))
        self.assertEqual([item["report_id"] for item in result["reports"]], [303, 202])
        self.assertEqual(result["next_offset"], 2)
        self.assertTrue(result["next_cursor"])
        self.assertEqual([item["report_id"] for item in self.client.get("/reports").json()["reports"]], [303, 202, 101])

    def test_cursor_does_not_repeat_or_skip_after_new_arrival_and_deletion(self):
        for report_id in range(1, 7):
            self.add(report_id)
        first = self.page(limit=2)
        self.add(7, time="10:00:00")
        self.assertEqual(self.client.delete("/reports/6").status_code, 200)
        second = self.page(limit=2, offset=first["next_offset"], cursor=first["next_cursor"])
        self.assertEqual(second["next_offset"], 4)
        third = self.page(limit=2, offset=second["next_offset"], cursor=second["next_cursor"])
        self.assertEqual([item["report_id"] for item in second["reports"] + third["reports"]], [4, 3, 2, 1])
        self.assertIsNone(third["next_cursor"])
        self.assertEqual(second["count"], 6)

    def test_filters_use_final_assessment_and_incomplete_results_cannot_clear(self):
        self.add(1)
        self.add(2, outcome="Threat Detected", risk="High")
        self.add(3, outcome="Threat Detected", risk="Medium", status="partial")
        self.add(4, status="failed")
        self.add(5, saved_extra={"processing_warnings": ["Skipped embedded content"]})
        self.add(6, saved_extra={"file_analysis": {"analysis_status": "completed", "content_extraction": {"status": "partial", "limitation": "Truncated text"}}})
        expectations = {"all": 6, "safe": 1, "threats": 2, "undetermined": 3, "high-risk": 1,
            "medium-risk": 1, "low-risk": 1, "complete": 2, "partial": 3}
        for filter, expected in expectations.items():
            with self.subTest(filter=filter):
                page = self.page(filter=filter)
                self.assertEqual(page["count"], expected)
                self.assertEqual(page["total_count"], 6)
        partial_file = next(item for item in self.page()["reports"] if item["report_id"] == 6)
        self.assertEqual(partial_file["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertIn("Truncated text", partial_file["processing_warnings"])

    def test_search_covers_full_content_fallback_filename_and_literal_wildcards(self):
        self.add(19, content="Prefix " + "long body " * 2000 + "UNIQUE NEEDLE suffix")
        self.add(20, content="", saved_extra={"report_metadata": {}, "file_analysis": {"analysis_status": "completed", "file_info": {"filename": "archived-name.rtf"}, "content_extraction": {"status": "success", "text": "fallback words %_ literal"}}})
        for search, ids in [("unique needle", [19]), ("ARCHIVED-NAME", [20]), ("fallback words", [20]), ("%_", [20]), ("not present", [])]:
            self.assertEqual([item["report_id"] for item in self.page(search=search)["reports"]], ids)

    def test_summary_omits_source_payload_but_detail_preserves_it(self):
        self.add(1, content="sensitive source " * 10000, saved_extra={"cross_verification": {"normalized_evidence": [{"id": "proof", "matched_evidence": "Saved canonical proof"}]}})
        summary = self.page()["reports"][0]
        self.assertEqual(summary["content_analyzed"], "")
        self.assertEqual(summary["evidence"], [])
        self.assertNotIn("cross_verification", summary["analysis_result"])
        detail = self.client.get("/reports/1").json()
        self.assertEqual(detail["content_analyzed"], "sensitive source " * 10000)
        self.assertEqual(detail["analysis_result"]["cross_verification"]["normalized_evidence"][0]["id"], "proof")
        self.assertIsInstance(detail["confidence_assessment"]["score"], int)
        self.assertEqual(detail["confidence_assessment"], summary["confidence_assessment"])

    def test_detail_and_id_feed_enforce_owner_expiry_and_authentication(self):
        self.add(11)
        self.add(22, owner=2)
        self.add(33, expires="2000-01-01 00:00:00")
        self.assertEqual(self.client.get("/reports/ids").json(), {"report_ids": [11]})
        for report_id in [22, 33, 999]:
            self.assertEqual(self.client.get(f"/reports/{report_id}").status_code, 404)
        main.app.dependency_overrides.pop(main.get_current_user)
        for route in ["/reports?view=summary", "/reports/ids", "/reports/11"]:
            self.assertEqual(self.client.get(route).status_code, 401)

    def test_repeat_reads_do_not_create_reports_or_run_inference_or_cleanup_writes(self):
        self.add(1)
        with patch.object(main, "run_security_analysis", side_effect=AssertionError("read triggered inference")), patch.object(main, "cleanup_expired_reports", side_effect=AssertionError("read acquired cleanup write")):
            for _ in range(3):
                self.assertEqual(self.page()["count"], 1)
                self.assertEqual(self.client.get("/reports/ids").json()["report_ids"], [1])
                self.assertEqual(self.client.get("/reports/1").status_code, 200)
        connection = database.get_connection()
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 1)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM ai_analysis").fetchone()[0], 0)
        connection.close()

    def test_backfill_and_invalidation_preserve_snapshot_and_follow_saved_updates(self):
        saved = self.add(1)
        self.page()
        connection = database.get_connection()
        original = connection.execute("SELECT analysis_result FROM reports WHERE report_id=1").fetchone()[0]
        connection.close()
        database.initialize_database()
        connection = database.get_connection()
        self.assertEqual(connection.execute("SELECT analysis_result FROM reports WHERE report_id=1").fetchone()[0], original)
        saved["analysis_status"] = "partial"
        update_security_fixture(connection, "reports", 1, saved)
        connection.commit()
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM report_list_index").fetchone()[0], 0)
        connection.close()
        self.assertEqual(self.page(filter="safe")["count"], 0)
        self.assertEqual(self.page(filter="partial")["count"], 1)

    def test_deletion_cascades_only_derived_index_and_expiry_cleanup_still_runs(self):
        self.add(1)
        self.add(2, owner=2)
        self.add(3, expires="2000-01-01 00:00:00")
        self.page()
        # The authenticated read already applied retention for this recipient.
        self.assertEqual(main.cleanup_expired_reports(), 0)
        self.assertEqual(self.client.delete("/reports").json()["deleted_count"], 1)
        connection = database.get_connection()
        self.assertEqual([row[0] for row in connection.execute("SELECT report_id FROM reports")], [2])
        self.assertEqual([row[0] for row in connection.execute("SELECT report_id FROM report_list_index")], [])
        connection.close()

    def test_invalid_parameters_and_malformed_historical_json_are_safe(self):
        self.add(1)
        connection = database.get_connection()
        # Simulate corruption imported from a pre-enforcement database. Normal
        # writes are covered by test_confidence_persistence and must reject it.
        connection.execute("DROP TRIGGER enforce_reports_confidence_update")
        connection.execute("UPDATE reports SET analysis_result='malformed' WHERE report_id=1")
        connection.commit()
        connection.close()
        result = self.page()["reports"][0]
        self.assertEqual(result["analysis_status"], "failed")
        self.assertEqual(result["threat_assessment"]["outcome"], "Unable to Determine")
        oversized_cursor = base64.urlsafe_b64encode(json.dumps(["2026-10-24", 10 ** 100]).encode()).decode()
        for params in [{"limit": 0}, {"limit": 201}, {"offset": -1}, {"offset": 10 ** 100}, {"filter": "invalid"}, {"cursor": "garbage"}, {"cursor": "e30"}, {"cursor": oversized_cursor}]:
            self.assertEqual(self.client.get("/reports", params={"view": "summary", **params}).status_code, 422)
        self.assertEqual(self.client.get(f"/reports/{10 ** 100}").status_code, 422)

    def test_legacy_category_fallback_is_identical_for_search_and_card(self):
        self.add(1, outcome="Threat Detected", risk="High", saved_extra={"llm_analysis": {"analysis_status": "complete", "threat_category": "Phishing"}})
        connection = database.get_connection()
        connection.execute("UPDATE reports SET threat_category='' WHERE report_id=1")
        connection.commit()
        connection.close()
        report = self.page(search="Phishing")["reports"][0]
        self.assertEqual(report["threat_category"], "Phishing")

    def test_explicit_null_archive_counts_fall_back_to_accounting(self):
        fixtures = [
            {"members_encrypted_count": None, "archive_accounting": {"encrypted": 1}},
            {"members_unsupported_count": None, "archive_accounting": {"unsupported": 1}},
            {"members_failed_count": None, "archive_accounting": {"failed": 1}},
            {"members_skipped_count": 1, "archive_accounting": {"skipped": None}},
            {"members_incomplete_count": 1, "archive_accounting": {}},
        ]
        for report_id, security in enumerate(fixtures, 1):
            self.add(report_id, saved_extra={"file_analysis": {"analysis_status": "completed", "security_analysis": security}})
        self.assertEqual(self.page(filter="safe")["count"], 0)
        self.assertEqual(self.page(filter="partial")["count"], len(fixtures))

    def test_7z_container_encryption_and_unknown_member_count_survive_summary(self):
        security = {
            "archive_format": "7-Zip archive", "container_password_required": True,
            "member_encryption_status_known": False, "members_encrypted_count": None,
            "archive_accounting": {"encrypted": None, "unsupported": 1},
            "message": "The archive requires a password; encrypted-member count unknown.",
        }
        self.add(1, status="partial", outcome="Unable to Determine", risk="Undetermined",
                 saved_extra={"file_analysis": {"category": "archive", "analysis_status": "partial",
                                                "security_analysis": security}})
        self.assertEqual(self.page(filter="safe")["count"], 0)
        summary = self.page(filter="partial")["reports"][0]["analysis_result"]
        compact_security = summary["file_analysis"]["security_analysis"]
        self.assertTrue(compact_security["container_password_required"])
        self.assertFalse(compact_security["member_encryption_status_known"])
        self.assertIsNone(compact_security["members_encrypted_count"])
        self.assertIsNone(compact_security["archive_accounting"]["encrypted"])
        self.assertEqual(compact_security["message"], security["message"])

    def test_archive_extraction_measurements_survive_summary_without_implying_complete_inspection(self):
        security = {
            "archive_format": "7z", "regular_file_members_count": 3,
            "members_supported_count": 2, "members_extracted_count": 2,
            "members_inspected_count": 1, "members_incomplete_count": 2,
            "members_unsupported_count": 1, "total_expanded_bytes": 1250,
            "total_uncompressed_bytes_inspected": 1250, "total_uncompressed_bytes_available": 1500,
            "members_analyzed": [{"filename": "private.txt", "extraction_status": "extracted"}],
        }
        self.add(1, saved_extra={"file_analysis": {"category": "archive", "analysis_status": "partial",
                                                 "security_analysis": security}})
        summary = self.page()["reports"][0]
        compact = summary["analysis_result"]["file_analysis"]["security_analysis"]
        for key in ("members_supported_count", "members_extracted_count", "total_expanded_bytes"):
            self.assertEqual(compact[key], security[key])
        self.assertNotIn("members_analyzed", compact)
        self.assertEqual(summary["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(self.page(filter="safe")["count"], 0)
        self.assertEqual(self.page(filter="partial")["count"], 1)
        detail = self.client.get("/reports/1").json()
        self.assertEqual(detail["analysis_result"]["file_analysis"]["security_analysis"]["members_analyzed"],
                         security["members_analyzed"])

    def test_archive_parser_status_prevents_clearance_despite_complete_root_and_counts(self):
        cases = [(field, status) for field in ("status", "analysis_status")
                 for status in ("partial", "failed", "encrypted", "unsupported", "timeout", "incomplete", "unknown", "warning")]
        for report_id, (field, status) in enumerate(cases, 1):
            security = {"archive_format": "RAR archive", "regular_file_members_count": 1,
                        "members_extracted_count": 1, "members_inspected_count": 1, field: status}
            self.add(report_id, saved_extra={"file_analysis": {"category": "archive", "analysis_status": "analyzed",
                                                              "security_analysis": security}})
            report = next(row for row in self.page()["reports"] if row["report_id"] == report_id)
            with self.subTest(field=field, parser_status=status):
                self.assertEqual(report["threat_assessment"]["outcome"], "Unable to Determine")
                self.assertEqual(report["risk_level"], "Undetermined")
                self.assertEqual(report["analysis_result"]["file_analysis"]["security_analysis"][field], status)
        self.assertEqual(self.page(filter="safe")["count"], 0)
        self.assertEqual(self.page(filter="partial")["count"], len(cases))

    def test_analysis_refresh_does_not_change_creation_order(self):
        self.add(1, date="2026-10-23")
        self.add(2, date="2026-10-24")
        connection = database.get_connection()
        connection.execute("UPDATE reports SET analysis_date='2099-01-01',analysis_time='23:59:59' WHERE report_id=1")
        connection.commit()
        connection.close()
        self.assertEqual([row["report_id"] for row in self.page()["reports"]], [2, 1])

    def test_policy_version_rebuilds_derived_projection_without_rewriting_history(self):
        self.add(1)
        self.page()
        connection = database.get_connection()
        original = dict(connection.execute("SELECT * FROM reports WHERE report_id=1").fetchone())
        connection.execute("UPDATE report_list_index_metadata SET value='obsolete' WHERE key='policy_version'")
        connection.execute("UPDATE report_list_index SET outcome='bad projection', summary_json='{}'")
        connection.commit()
        connection.close()
        database.initialize_database()
        connection = database.get_connection()
        self.assertEqual(dict(connection.execute("SELECT * FROM reports WHERE report_id=1").fetchone()), original)
        self.assertEqual(connection.execute("SELECT outcome FROM report_list_index WHERE report_id=1").fetchone()[0], "No Threat Detected")
        connection.close()

    def test_pre_extraction_summary_cache_is_rebuilt_without_rewriting_archive_history(self):
        security = {"archive_format": "7-Zip archive", "regular_file_members_count": 2,
                    "members_supported_count": 2, "members_extracted_count": 2,
                    "members_inspected_count": 1, "total_expanded_bytes": 1500}
        self.add(1, saved_extra={"file_analysis": {"category": "archive", "analysis_status": "analyzed",
                                                  "security_analysis": security}})
        self.page()
        connection = database.get_connection()
        original = dict(connection.execute("SELECT * FROM reports WHERE report_id=1").fetchone())
        connection.execute("UPDATE report_list_index_metadata SET value='3' WHERE key='policy_version'")
        connection.execute("UPDATE report_list_index SET outcome='No Threat Detected', incomplete=0, summary_json='{}'")
        connection.commit()
        connection.close()

        database.initialize_database()
        summary = self.page()["reports"][0]
        compact = summary["analysis_result"]["file_analysis"]["security_analysis"]
        for key, value in security.items():
            self.assertEqual(compact[key], value)
        self.assertEqual(summary["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(self.page(filter="safe")["count"], 0)
        connection = database.get_connection()
        self.assertEqual(dict(connection.execute("SELECT * FROM reports WHERE report_id=1").fetchone()), original)
        self.assertEqual(connection.execute("SELECT value FROM report_list_index_metadata WHERE key='policy_version'").fetchone()[0], REPORT_SUMMARY_POLICY_VERSION)
        connection.close()

    def test_123_saved_numbers_survive_paging_search_filter_detail_and_refresh(self):
        expected = {}
        for number in range(1, 124):
            report_id = 17 + number * 2
            expected[report_id] = number
            self.add(report_id, number=number,
                outcome="Threat Detected" if number % 2 == 0 else "No Threat Detected",
                risk="High" if number % 2 == 0 else "Low",
                content=f"Report marker {number}.",
                saved_extra={"evidence": {"message_text": f"Recorded evidence {number}."}})
        self.add(800, owner=2, number=1)

        connection = database.get_connection()
        before = [dict(row) for row in connection.execute("SELECT * FROM reports ORDER BY report_id")]
        connection.close()

        full = self.client.get("/reports").json()
        self.assertEqual(full["count"], 123)
        self.assertEqual([report["report_number"] for report in full["reports"]], list(range(123, 0, -1)))
        self.assertEqual((full["reports"][0]["report_id"], full["reports"][-1]["report_id"]), (263, 19))

        pages, cursor, offset = [], None, 0
        revision = None
        while True:
            page = self.page(limit=17, offset=offset, **({"cursor": cursor} if cursor else {}))
            self.assertEqual((page["count"], page["total_count"]), (123, 123))
            revision = revision or page["numbering_revision"]
            self.assertEqual(page["numbering_revision"], revision)
            pages.extend(page["reports"])
            cursor, offset = page["next_cursor"], page["next_offset"]
            if cursor is None:
                break
        self.assertEqual({report["report_id"]: report["report_number"] for report in pages}, expected)
        self.assertEqual(len(pages), 123)

        for number in (1, 47, 123):
            page = self.page(search=f"Report marker {number}.")
            self.assertEqual(page["total_count"], 123)
            self.assertEqual(page["numbering_revision"], revision)
            self.assertEqual([report["report_number"] for report in page["reports"]], [number])
            report_id = 17 + number * 2
            detail = self.client.get(f"/reports/{report_id}").json()
            self.assertEqual((detail["report_id"], detail["report_number"]), (report_id, number))
            self.assertEqual(detail["analysis_result"]["evidence"]["message_text"], f"Recorded evidence {number}.")
        threats = self.page(filter="threats", limit=200)
        self.assertEqual(threats["numbering_revision"], revision)
        self.assertEqual([report["report_number"] for report in threats["reports"]], list(range(122, 0, -2)))
        self.assertEqual(self.page()["numbering_revision"], revision)

        connection = database.get_connection()
        after = [dict(row) for row in connection.execute("SELECT * FROM reports ORDER BY report_id")]
        connection.close()
        self.assertEqual(after, before)

    def test_delete_and_arrival_change_revision_without_replacing_ids_or_evidence(self):
        self.add(101, number=1, content="First saved snapshot")
        self.add(202, number=2, content="Middle saved snapshot")
        self.add(303, number=3, content="Latest saved snapshot")
        self.add(404, owner=2, number=1, content="Other recipient snapshot")
        first = self.page()
        self.assertEqual(first["numbering_revision"], "3:303")

        # The API deletes the stable primary key, not display number 2.
        self.assertEqual(self.client.delete("/reports/2").status_code, 404)
        self.assertEqual(self.client.delete("/reports/202").status_code, 200)
        remaining = self.page()
        self.assertEqual(remaining["numbering_revision"], "2:303")
        self.assertEqual([(row["report_id"], row["report_number"]) for row in remaining["reports"]], [(303, 2), (101, 1)])
        self.assertEqual(self.client.get("/reports/202").status_code, 404)
        self.assertEqual(self.client.get("/reports/303").json()["content_analyzed"], "Latest saved snapshot")

        self.add(505, number=3, time="10:00:00", content="Later saved snapshot")
        arrived = self.page()
        self.assertEqual(arrived["numbering_revision"], "3:505")
        self.assertEqual([(row["report_id"], row["report_number"]) for row in arrived["reports"]], [(505, 3), (303, 2), (101, 1)])
        connection = database.get_connection()
        self.assertEqual(connection.execute("SELECT report_number,content_analyzed FROM reports WHERE report_id=404").fetchone()[:], (1, "Other recipient snapshot"))
        connection.close()

    def test_expiry_before_scheduled_cleanup_compacts_only_authenticated_collection(self):
        self.add(101, number=1, expires="2000-01-01 00:00:00")
        self.add(202, number=2, content="Retained evidence")
        self.add(303, number=3)
        self.add(404, owner=2, number=1, expires="2000-01-01 00:00:00")
        self.add(505, owner=2, number=2)
        connection = database.get_connection()
        retained = dict(connection.execute("SELECT * FROM reports WHERE report_id=202").fetchone())
        other = [dict(row) for row in connection.execute("SELECT * FROM reports WHERE recipient_id=2 ORDER BY report_id")]
        connection.close()

        # Detail reads must agree with the next card list even before a sweep.
        detail = self.client.get("/reports/202").json()
        self.assertEqual(detail["report_number"], 1)
        page = self.page()
        self.assertEqual((page["count"], page["total_count"], page["numbering_revision"]), (2, 2, "2:303"))
        self.assertEqual([(row["report_id"], row["report_number"]) for row in page["reports"]], [(303, 2), (202, 1)])
        self.assertEqual(self.client.get("/reports/101").status_code, 404)
        self.assertEqual(self.client.get("/reports/505").status_code, 404)

        connection = database.get_connection()
        retained["report_number"] = 1
        self.assertEqual(dict(connection.execute("SELECT * FROM reports WHERE report_id=202").fetchone()), retained)
        self.assertEqual([dict(row) for row in connection.execute("SELECT * FROM reports WHERE recipient_id=2 ORDER BY report_id")], other)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM reports WHERE report_id=101").fetchone()[0], 0)
        connection.close()

    def test_unexpired_reads_do_not_acquire_write_transaction_or_compact(self):
        self.add(101, number=1)
        with patch("backend.deletion_service._begin_immediate", side_effect=AssertionError("read acquired write transaction")), \
             patch("backend.deletion_service.renumber_reports_for_user", side_effect=AssertionError("read compacted unchanged reports")):
            self.assertEqual(self.page()["numbering_revision"], "1:101")
            self.assertEqual(self.client.get("/reports").json()["count"], 1)
            self.assertEqual(self.client.get("/reports/101").json()["report_number"], 1)


if __name__ == "__main__":
    unittest.main()
