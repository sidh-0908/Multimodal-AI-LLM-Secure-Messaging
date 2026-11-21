"""Real log upload, pipeline and report persistence with mocked local inference.

All databases and uploads are temporary. Set SECURECHAT_VPN_LOG_FIXTURE to run
the optional original-file regression without bundling a user's log in git.
"""

import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

from ai_engine import ai_pipeline, llm_processor as llm
from ai_engine.consistency_checker import validate_consistency
from backend import database, main


def event(name, *, second=0, message="VPN event recorded", severity="INFO"):
    return (
        f'2026-01-01T00:00:{second:02d}Z vpn_gateway=vpn-gw-01 '
        f'event={name} severity={severity} user=alice source_ip=10.20.0.5 '
        'source_country=GB protocol=SSL-VPN session_id=sess-001 '
        f'destination=10.0.0.8 message="{message}" action=ALLOW\n'
    )


SUSPICIOUS_LOG = event(
    "IMPOSSIBLE_TRAVEL", severity="HIGH",
    message="Geographically impossible login sequence detected",
)
BENIGN_LOG = (
    event("AUTH_SUCCESS", message="Successful VPN authentication")
    + event("KEEPALIVE", second=1, message="Routine keepalive")
    + event("SESSION_TERMINATED", second=2, message="User disconnected normally")
    + event("AUTH_FAILURE", second=3, severity="WARN", message="One mistyped password")
    + event("CONFIG_CHANGE", second=4, message="Scheduled configuration update")
)
THREAT_RULES = {
    "vpn.recorded_dns_tunneling_alert", "vpn.recorded_mfa_bypass_alert",
    "vpn.recorded_network_scan_alert", "vpn.recorded_brute_force_alert",
    "vpn.recorded_lateral_movement_alert", "vpn.recorded_data_exfiltration_alert",
    "vpn.recorded_session_hijack_alert", "vpn.recorded_unauthorized_access_alert",
}
THREAT_LOG = "".join(event(name, second=index, severity=severity) for index, (name, severity) in enumerate([
    ("DNS_TUNNELING", "HIGH"), ("MFA_BYPASS_ATTEMPT", "CRITICAL"),
    ("NETWORK_SCAN", "HIGH"), ("BRUTE_FORCE", "HIGH"),
    ("LATERAL_MOVEMENT", "CRITICAL"), ("DATA_EXFILTRATION", "CRITICAL"),
    ("SESSION_HIJACK", "CRITICAL"), ("UNAUTHORIZED_ACCESS", "HIGH"),
]))


def model_result(*, status="incomplete", reason="Local model request timed out"):
    """A log model interprets supplied signals without granting file clearance."""
    return {
        "analysis_status": status,
        "threat_category": "Unknown",
        "risk_level": "Unknown",
        "confidence": None,
        "confidence_status": "not_calibrated",
        "evidence": [],
        "explanation": reason,
        "technical_error": reason if status != "complete" else "",
        "recommended_action": "Cannot Determine Safely",
        "retryable": False,
        "llm_content_coverage": {
            "analysis_mode": "deterministic_log_summary",
            "source_extracted_chars": 0,
            "llm_inspected_chars": 0,
            "llm_omitted_chars": 0,
            "model_requests": 1,
        },
    }


class LogAnalysisEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-log-e2e-")
        self.previous_database = database.DATABASE_NAME
        self.previous_files = main.FILES_DIR
        self.previous_worker_ready = main._analysis_worker_ready
        self.previous_overrides = dict(main.app.dependency_overrides)
        database.DATABASE_NAME = os.path.join(self.directory.name, "logs.db")
        database.initialize_database()
        main.FILES_DIR = os.path.join(self.directory.name, "attachments")
        Path(main.FILES_DIR).mkdir()
        main._analysis_worker_ready = False
        self.current_user = 1
        main.app.dependency_overrides[main.get_current_user] = lambda: {"user_id": self.current_user}
        connection = database.get_connection()
        try:
            connection.executemany(
                "INSERT INTO users(user_id,name,username,password_hash) VALUES(?,?,?,'unused')",
                [(1, "Sender", "log-sender"), (2, "Reader", "log-reader"), (3, "Other", "log-other")],
            )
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

    def upload(self, payload, *, caption=""):
        self.current_user = 1
        response = self.client.post(
            "/messages/send-attachment",
            data={"chat_id": 1, "sender_id": 1, "recipient_id": 2, "message_text": caption},
            files={"file": ("vpn_access.log", payload, "application/octet-stream")},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["message_id"]

    def analyze_uploaded(self, payload, *, model=None, caption="", use_summary_adapter=False):
        message_id = self.upload(payload, caption=caption)
        connection = database.get_connection()
        try:
            job = connection.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id=? AND recipient_id=2", (message_id,),
            ).fetchone()
            self.assertIsNotNone(job)
            job_id = job["job_id"]
        finally:
            connection.close()
        inference_options = (
            {"wraps": llm.analyze_with_llm} if use_summary_adapter
            else {"return_value": copy.deepcopy(model or model_result())}
        )
        with patch.object(ai_pipeline, "analyze_with_llm", **inference_options) as inference:
            main._execute_persistent_analysis_job(job_id)
        inference.assert_called_once()
        connection = database.get_connection()
        try:
            row = connection.execute(
                "SELECT analysis_id,analysis_result FROM ai_analysis WHERE message_id=? AND recipient_id=2",
                (message_id,),
            ).fetchone()
            self.assertIsNotNone(row)
            analysis = json.loads(row["analysis_result"])
            report = connection.execute(
                "SELECT report_id FROM reports WHERE analysis_id=? AND recipient_id=2", (row["analysis_id"],),
            ).fetchone()
            self.assertIsNotNone(report)
            job_row = dict(connection.execute("SELECT * FROM analysis_jobs WHERE job_id=?", (job_id,)).fetchone())
        finally:
            connection.close()
        self.current_user = 2
        detail = self.client.get(f"/reports/{report['report_id']}")
        self.assertEqual(detail.status_code, 200, detail.text)
        return analysis, detail.json(), job_row, inference.call_args.args[0]

    def assert_saved_log_findings(self, analysis, report, *, expected_positive=True):
        log = analysis["file_analysis"]["log_analysis"]
        self.assertEqual(analysis["deterministic_analysis_status"], log["status"])
        self.assertEqual(
            analysis["preliminary_assessment"]["status"],
            "review_required" if expected_positive else "no_rule_matches",
        )
        canonical = analysis["cross_verification"]["normalized_evidence"]
        log_records = [item for item in canonical if item.get("extraction_method") == "security_log_rules_v1"]
        self.assertEqual(bool(log_records), expected_positive)
        self.assertEqual(len(log_records), log["finding_count"])
        self.assertEqual(len({item["id"] for item in canonical}), len(canonical))
        self.assertEqual(analysis["cross_verification"]["finding_count"], len(canonical))
        for finding in log_records:
            self.assertTrue(finding["rule_id"])
            self.assertTrue(finding["severity"])
            self.assertTrue(finding["source_lines"])
            self.assertTrue(finding["source_events"])
            self.assertTrue(finding["explanation"])
            self.assertTrue(finding["recorded_severity"])
            self.assertEqual(finding["observation_scope"], "reported_security_log_signal")
            self.assertFalse(finding["independent_observation"])
        saved = report["analysis_result"]
        self.assertEqual(saved["cross_verification"]["normalized_evidence"], canonical)
        self.assertEqual(saved["file_analysis"]["log_analysis"], log)
        self.assertEqual(saved["report_metadata"]["finding_count"], len(canonical))
        self.assertIsInstance(analysis["confidence_assessment"]["score"], int)
        self.assertGreaterEqual(analysis["confidence_assessment"]["score"], 0)
        self.assertLessEqual(analysis["confidence_assessment"]["score"], 100)
        self.assertIsInstance(report["confidence_assessment"]["score"], int)
        self.assertGreaterEqual(report["confidence_assessment"]["score"], 0)
        self.assertLessEqual(report["confidence_assessment"]["score"], 100)
        return log, log_records

    def assert_supported_log_assessment(self, analysis, report, *, expected_count):
        assessment = analysis["threat_assessment"]
        self.assertEqual(assessment["outcome"], "Threat Detected")
        self.assertEqual(assessment["risk_level"], "Critical")
        self.assertEqual(assessment["threat_category"], "Suspicious Log Activity")
        self.assertEqual(analysis["llm_analysis"]["threat_category"], "Suspicious Log Activity")
        self.assertEqual(analysis["llm_analysis"]["model_threat_category"], "Unknown")
        self.assertEqual(analysis["llm_analysis"]["model_risk_level"], "Unknown")
        self.assertEqual(analysis["report_metadata"]["threat_category_scope"], "final_assessment")
        self.assertEqual(analysis["report_metadata"]["model_threat_category"], "Unknown")
        self.assertEqual(assessment["scope"], "reported_log_activity")
        self.assertFalse(assessment["compromise_confirmed"])
        self.assertEqual(assessment["recommended_action"], "Do Not Open; Quarantine if supported")
        eligible = {
            item["id"] for item in analysis["cross_verification"]["normalized_evidence"]
            if item.get("rule_id") in THREAT_RULES
        }
        self.assertEqual(len(eligible), expected_count)
        self.assertEqual(set(assessment["evidence_ids"]), eligible)
        self.assertEqual(len(assessment["evidence_ids"]), expected_count)
        self.assertTrue(assessment["explanation"].strip())
        self.assertRegex(assessment["explanation"].lower(), r"investigat|verify|review")
        self.assertRegex(assessment["explanation"].lower(), r"not.*(compromise|independent)|unverified")
        criteria = analysis["confidence_assessment"]["criteria"]
        self.assertEqual(criteria["threat_supporting_finding_count"], expected_count)
        self.assertTrue(criteria["threat_assessment_supported"])
        self.assertEqual(criteria["highest_supported_severity"], "Critical")
        self.assertEqual(criteria["highest_observed_severity"], "Critical")
        self.assertFalse(criteria["independent_cross_source_corroboration"])
        self.assertIsInstance(analysis["confidence_assessment"]["score"], int)
        self.assertGreaterEqual(analysis["confidence_assessment"]["score"], 0)
        self.assertLessEqual(analysis["confidence_assessment"]["score"], 100)
        self.assertEqual(report["threat_assessment"], assessment)
        self.assertEqual(report["analysis_result"]["threat_assessment"], assessment)
        self.assertEqual(report["threat_category"], "Suspicious Log Activity")
        self.assertEqual(report["risk_level"], "Critical")

    def test_supported_alerts_produce_persisted_assessment_despite_optional_model_timeout(self):
        analysis, report, job, _ = self.analyze_uploaded(THREAT_LOG.encode())
        self.assert_saved_log_findings(analysis, report)
        self.assert_supported_log_assessment(analysis, report, expected_count=8)
        self.assertEqual(analysis["analysis_status"], "partial")
        self.assertEqual(analysis["model_verification_status"], "timed_out")
        self.assertEqual(job["status"], "timeout")
        self.assertEqual(self.client.get("/messages/1").json()["messages"][0]["ai_analysis"]["threat_assessment"],
                         analysis["threat_assessment"])

    def test_legitimate_high_labels_do_not_create_threat_support(self):
        payload = (event("AUTH_SUCCESS", severity="CRITICAL")
                   + event("KEEPALIVE", second=1, severity="HIGH")
                   + event("CONFIG_CHANGE", second=2, severity="CRITICAL")).encode()
        analysis, report, _, _ = self.analyze_uploaded(payload, model=model_result(status="complete"))
        self.assert_saved_log_findings(analysis, report, expected_positive=False)
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(analysis["confidence_assessment"]["criteria"]["threat_supporting_finding_count"], 0)
        self.assertTrue(analysis["threat_assessment"]["explanation"].strip())
        self.assertRegex(analysis["threat_assessment"]["explanation"].lower(), r"review|verify|confirm")

    def test_geographic_alert_alone_explains_review_without_claiming_compromise(self):
        analysis, report, _, _ = self.analyze_uploaded(SUSPICIOUS_LOG.encode(), model=model_result(status="complete"))
        self.assert_saved_log_findings(analysis, report)
        assessment = analysis["threat_assessment"]
        self.assertEqual(assessment["outcome"], "Unable to Determine")
        self.assertEqual(analysis["confidence_assessment"]["criteria"]["threat_supporting_finding_count"], 0)
        self.assertRegex(assessment["explanation"].lower(), r"geograph|travel|geolocation")
        self.assertRegex(assessment["explanation"].lower(), r"review|verify|confirm|check")

    def test_account_lockout_is_persisted_without_inflating_threat_support(self):
        lockout = event("ACCOUNT_LOCKOUT", severity="HIGH")
        analysis, report, _, _ = self.analyze_uploaded(lockout.encode(), model=model_result(status="complete"))
        log, records = self.assert_saved_log_findings(analysis, report)
        self.assertEqual(log["finding_count"], 1)
        self.assertEqual(records[0]["rule_id"], "vpn.recorded_account_lockout_alert")
        self.assertEqual(records[0]["recorded_severity"], ["HIGH"])
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(analysis["threat_assessment"]["evidence_ids"], [])
        self.assertEqual(analysis["confidence_assessment"]["criteria"]["threat_supporting_finding_count"], 0)

        combined, combined_report, _, _ = self.analyze_uploaded((THREAT_LOG + lockout).encode())
        combined_log, _ = self.assert_saved_log_findings(combined, combined_report)
        self.assertEqual(combined_log["finding_count"], 9)
        self.assert_supported_log_assessment(combined, combined_report, expected_count=8)

    def test_missing_context_or_invalid_time_retains_observation_with_actionable_reason(self):
        issues = {
            "source": "missing or invalid source address",
            "timestamp": "missing or invalid timestamp",
            "timezone": "timestamp missing timezone",
            "context": "missing account/session/destination context",
        }
        cases = [
            (event("DATA_EXFILTRATION", severity="CRITICAL").replace("source_ip=10.20.0.5 ", ""), "source"),
            (event("DATA_EXFILTRATION", severity="CRITICAL").replace("source_ip=10.20.0.5", "source_ip=not-an-address"), "source"),
            (event("DATA_EXFILTRATION", severity="CRITICAL").replace("2026-01-01T00:00:00Z", "timestamp=not-a-time"), "timestamp"),
            (event("DATA_EXFILTRATION", severity="CRITICAL").replace("2026-01-01T00:00:00Z", "2026-01-01T00:00:00"), "timezone"),
            (event("DATA_EXFILTRATION", severity="CRITICAL").replace("user=alice ", "")
             .replace("session_id=sess-001 ", "").replace("destination=10.0.0.8 ", ""), "context"),
        ]
        for text, reason in cases:
            with self.subTest(reason=reason):
                analysis, report, _, _ = self.analyze_uploaded(text.encode(), model=model_result(status="complete"))
                self.assert_saved_log_findings(analysis, report)
                assessment = analysis["threat_assessment"]
                self.assertEqual(assessment["outcome"], "Unable to Determine")
                explanation = assessment["explanation"].lower()
                self.assertIn(issues[reason], explanation)
                for unrelated_issue in set(issues.values()) - {issues[reason]}:
                    self.assertNotIn(unrelated_issue, explanation)
                self.assertRegex(assessment["explanation"].lower(), r"review|verify|supply|check|export")
                self.assertEqual(assessment["scope"], "reported_log_activity")
                self.assertFalse(assessment["compromise_confirmed"])
                self.assertEqual(report["analysis_result"]["llm_analysis"]["threat_category"], "Unknown")
                self.assertEqual(analysis["confidence_assessment"]["criteria"]["threat_supporting_finding_count"], 0)

    def test_middle_event_context_survives_bounded_samples_in_saved_report_and_chat(self):
        for total in (7, 101):
            with self.subTest(events=total):
                middle = total // 2
                payload = "".join(
                    event("DATA_EXFILTRATION", severity="CRITICAL" if index == middle else "INFO")
                    .replace("source_ip=10.20.0.5", "source_ip=10.20.0.5" if index == middle else "source_ip=unknown")
                    for index in range(total)
                ).encode()
                analysis, report, _, _ = self.analyze_uploaded(payload)
                log, records = self.assert_saved_log_findings(analysis, report)
                self.assertEqual(log["parsed_event_count"], total)
                self.assertEqual(len(records), 1)
                self.assertLessEqual(len(records[0]["source_events"]), 6)
                self.assertLessEqual(len(records[0]["source_lines"]), 100)
                self.assertIn(middle + 1, records[0]["source_lines"])
                self.assert_supported_log_assessment(analysis, report, expected_count=1)
                messages = self.client.get("/messages/1").json()["messages"]
                saved_message = next(item for item in messages if item["message_id"] == analysis["report_metadata"]["message_id"])
                self.assertEqual(saved_message["ai_analysis"]["threat_assessment"], analysis["threat_assessment"])

    def test_supported_log_refresh_preserves_report_identity_expiry_and_raw_snapshot(self):
        analysis, report, _, _ = self.analyze_uploaded(THREAT_LOG.encode())
        self.assert_supported_log_assessment(analysis, report, expected_count=8)
        message_id = analysis["report_metadata"]["message_id"]
        evidence_ids = set(analysis["threat_assessment"]["evidence_ids"])
        for _ in range(2):
            with patch.object(ai_pipeline, "analyze_with_llm", return_value=model_result(status="complete")):
                response = self.client.post(f"/messages/{message_id}/analysis/refresh")
            self.assertEqual(response.status_code, 200, response.text)
            refreshed = response.json()["ai_analysis"]
            detail = self.client.get(f"/reports/{report['report_id']}").json()
            self.assert_supported_log_assessment(refreshed, detail, expected_count=8)
            self.assertEqual(refreshed["report_id"], report["report_id"])
            self.assertEqual(refreshed["analysis_id"], report["analysis_id"])
            self.assertEqual(set(refreshed["threat_assessment"]["evidence_ids"]), evidence_ids)
            self.assertEqual(detail["expires_at"], report["expires_at"])
            snapshot = self.client.get("/messages/1").json()["messages"][0]["ai_analysis"]
            self.assertEqual(snapshot["threat_assessment"], refreshed["threat_assessment"])
            connection = database.get_connection()
            try:
                stored_report = connection.execute(
                    "SELECT analysis_result,threat_category,risk_level FROM reports WHERE report_id=?", (report["report_id"],),
                ).fetchone()
                stored_analysis = connection.execute(
                    "SELECT analysis_result,threat_category,risk_level FROM ai_analysis WHERE analysis_id=?", (report["analysis_id"],),
                ).fetchone()
                self.assertEqual(json.loads(stored_report["analysis_result"]), detail["analysis_result"])
                self.assertEqual(json.loads(stored_analysis["analysis_result"]), detail["analysis_result"])
                for stored in [stored_report, stored_analysis]:
                    self.assertEqual(stored["threat_category"], "Suspicious Log Activity")
                    self.assertEqual(stored["risk_level"], "Critical")
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 1)
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM ai_analysis").fetchone()[0], 1)
            finally:
                connection.close()

    def test_octet_stream_log_timeout_keeps_deterministic_evidence_in_report_and_chat(self):
        analysis, report, job, supplied = self.analyze_uploaded(SUSPICIOUS_LOG.encode())
        log, _ = self.assert_saved_log_findings(analysis, report)
        self.assertEqual(log["status"], "completed")
        self.assertTrue(log["coverage"]["scan_complete"])
        self.assertEqual(analysis["analysis_status"], "partial")
        self.assertEqual(analysis["model_verification_status"], "timed_out")
        self.assertEqual(report["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(job["status"], "timeout")
        self.assertEqual(supplied["security_log_analysis"]["finding_count"], log["finding_count"])
        self.assertFalse(supplied.get("document_text"))
        stages = {item["id"]: item["status"] for item in analysis["processing_stages"]}
        self.assertEqual(stages["file_inspection"], "completed")
        self.assertEqual(stages["local_llm_analysis"], "failed")
        self.assertEqual(stages["report_persistence"], "completed")
        snapshot = self.client.get("/messages/1")
        self.assertEqual(snapshot.status_code, 200, snapshot.text)
        saved_chat = snapshot.json()["messages"][0]["ai_analysis"]
        self.assertEqual(saved_chat["cross_verification"], analysis["cross_verification"])
        page = self.client.get("/reports", params={"view": "summary"})
        self.assertEqual(page.status_code, 200, page.text)
        self.assertEqual(page.json()["total_count"], 1)
        self.assertEqual(page.json()["reports"][0]["analysis_status"], "partial")
        self.current_user = 3
        self.assertEqual(self.client.get(f"/reports/{report['report_id']}").status_code, 404)

    def test_successful_log_interpretation_does_not_reclassify_recorded_alert_as_malicious_file(self):
        result = model_result(status="complete", reason="Recorded signals warrant operator review; compromise is unverified.")
        analysis, report, job, _ = self.analyze_uploaded(SUSPICIOUS_LOG.encode(), model=result)
        self.assert_saved_log_findings(analysis, report)
        self.assertEqual(analysis["llm_analysis"]["analysis_status"], "complete")
        self.assertEqual(analysis["model_verification_status"], "verified")
        self.assertIn(analysis["analysis_status"], {"completed", "completed_with_warnings"})
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(job["status"], "completed")
        self.assertNotIn(analysis["llm_analysis"]["threat_category"], {"Suspicious File", "Phishing"})

    def test_real_summary_adapter_timeout_is_persisted_and_recovered_as_timeout(self):
        with patch.object(llm, "check_local_model_availability", return_value="available"), \
             patch.object(llm, "MODEL_CLIENT", Mock()), \
             patch.object(llm, "_run_log_chat", side_effect=TimeoutError("synthetic inference read timed out")) as chat:
            analysis, report, job, _ = self.analyze_uploaded(
                SUSPICIOUS_LOG.encode(), use_summary_adapter=True,
            )
        chat.assert_called_once()
        self.assert_saved_log_findings(analysis, report)
        self.assertEqual(analysis["model_verification_status"], "timed_out")
        self.assertNotIn("timed out", analysis["llm_analysis"]["explanation"].lower())
        self.assertEqual(job["status"], "timeout")

        connection = database.get_connection()
        try:
            connection.execute(
                "UPDATE analysis_jobs SET status='queued', worker_token=NULL WHERE job_id=?",
                (job["job_id"],),
            )
            connection.commit()
        finally:
            connection.close()
        with patch.object(main, "_analysis_retry_is_due", return_value=False), \
             patch.object(main, "_run_receiver_analysis") as rerun:
            main._execute_persistent_analysis_job(job["job_id"])
        rerun.assert_not_called()
        connection = database.get_connection()
        try:
            recovered = connection.execute(
                "SELECT status FROM analysis_jobs WHERE job_id=?", (job["job_id"],),
            ).fetchone()
            self.assertEqual(recovered["status"], "timeout")
        finally:
            connection.close()

    def test_benign_log_records_explicit_zero_findings_without_false_clearance(self):
        result = model_result(status="complete", reason="No configured log rules matched; file safety was not assessed.")
        analysis, report, _, _ = self.analyze_uploaded(BENIGN_LOG.encode(), model=result)
        log, records = self.assert_saved_log_findings(analysis, report, expected_positive=False)
        self.assertEqual(log["finding_count"], 0)
        self.assertEqual(records, [])
        self.assertEqual(log["parsed_event_count"], 5)
        self.assertTrue(log["coverage"]["scan_complete"])
        self.assertEqual(analysis["threat_assessment"]["outcome"], "Unable to Determine")

    def test_large_log_scans_final_event_past_model_excerpt_and_retains_it_after_timeout(self):
        heartbeat = event("KEEPALIVE", message="Routine VPN keepalive")
        text = heartbeat * (126_156 // len(heartbeat) + 1) + SUSPICIOUS_LOG
        payload = text.encode()
        self.assertGreaterEqual(len(payload), 126_156)
        analysis, report, _, _ = self.analyze_uploaded(payload)
        log, findings = self.assert_saved_log_findings(analysis, report)
        self.assertEqual(log["coverage"]["bytes_inspected"], len(payload))
        self.assertEqual(log["coverage"]["characters_inspected"], len(text))
        self.assertEqual(log["parsed_event_count"], len(text.splitlines()))
        self.assertTrue(log["coverage"]["scan_complete"])
        self.assertTrue(any(len(text.splitlines()) in item["source_lines"] for item in findings))
        self.assertEqual(analysis["analysis_status"], "partial")

    def test_missing_model_and_malformed_response_preserve_same_source_linked_evidence(self):
        failures = [
            ("The configured local model is not installed", "unavailable"),
            ("The local model returned malformed structured output", "incomplete"),
        ]
        expected_ids = None
        for reason, verification in failures:
            with self.subTest(reason=reason):
                analysis, report, _, _ = self.analyze_uploaded(
                    SUSPICIOUS_LOG.encode(), model=model_result(reason=reason),
                )
                _, findings = self.assert_saved_log_findings(analysis, report)
                ids = [item["id"] for item in findings]
                expected_ids = ids if expected_ids is None else expected_ids
                self.assertEqual(ids, expected_ids)
                self.assertEqual(analysis["model_verification_status"], verification)
                self.assertEqual(analysis["analysis_status"], "partial")
                self.assertEqual(report["threat_assessment"]["outcome"], "Unable to Determine")

    def test_explicit_caption_credential_request_keeps_existing_evidence_gated_verdict(self):
        analysis, report, _, _ = self.analyze_uploaded(
            SUSPICIOUS_LOG.encode(),
            caption="Your account will be suspended. Send your current password and one-time code within 15 minutes.",
        )
        self.assert_saved_log_findings(analysis, report)
        self.assertEqual(analysis["analysis_status"], "partial")
        self.assertEqual(report["threat_assessment"]["outcome"], "Threat Detected")
        self.assertEqual(analysis["llm_analysis"]["threat_category"], "Credential Theft")

    def test_caption_credential_threat_takes_precedence_over_supported_log_assessment(self):
        analysis, report, _, _ = self.analyze_uploaded(
            THREAT_LOG.encode(),
            caption="Your account will be suspended. Send your current password and one-time code within 15 minutes.",
        )
        self.assert_saved_log_findings(analysis, report)
        self.assertEqual(report["threat_assessment"]["outcome"], "Threat Detected")
        self.assertEqual(analysis["llm_analysis"]["threat_category"], "Credential Theft")
        self.assertEqual(analysis["threat_assessment"]["risk_level"], "High")

    def test_saved_contact_attachment_does_not_queue_or_run_log_analysis(self):
        connection = database.get_connection()
        try:
            connection.execute("INSERT INTO contacts(user_id,contact_user_id) VALUES(2,1)")
            connection.commit()
        finally:
            connection.close()
        with patch.object(ai_pipeline, "analyze_with_llm") as inference:
            message_id = self.upload(SUSPICIOUS_LOG.encode())
        inference.assert_not_called()
        connection = database.get_connection()
        try:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM analysis_jobs WHERE message_id=?", (message_id,)).fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM ai_analysis").fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 0)
        finally:
            connection.close()

    def test_real_summary_retry_updates_same_report_without_duplicate_evidence_or_expiry(self):
        analysis, report, _, _ = self.analyze_uploaded(SUSPICIOUS_LOG.encode())
        message_id = analysis["report_metadata"]["message_id"]
        evidence = analysis["cross_verification"]["normalized_evidence"]
        expiry = report["expires_at"]
        response = {"message": {"content": json.dumps({
            "interpretation": "Recorded gateway signals require investigation.",
            "reviewed_finding_ids": ["F1"], "unverified_claims": ["Unverified compromise claim"],
        })}, "done_reason": "stop"}
        for _ in range(2):
            with patch.object(llm, "check_local_model_availability", return_value="available"), \
                 patch.object(llm, "MODEL_CLIENT", Mock()), \
                 patch.object(llm, "_run_log_chat", return_value=response):
                refreshed = self.client.post(f"/messages/{message_id}/analysis/refresh")
            self.assertEqual(refreshed.status_code, 200, refreshed.text)
            saved = refreshed.json()["ai_analysis"]
            self.assertEqual(saved["report_id"], report["report_id"])
            self.assertEqual(saved["analysis_id"], report["analysis_id"])
            self.assertEqual(saved["cross_verification"]["normalized_evidence"], evidence)
            self.assertEqual(saved["llm_analysis"]["analysis_status"], "complete")
            self.assertEqual(saved["threat_assessment"]["outcome"], "Unable to Determine")
            self.assertTrue(saved["confidence_assessment"]["criteria"]["direct_deterministic_support"])
            self.assertFalse(saved["confidence_assessment"]["criteria"]["threat_assessment_supported"])
        detail = self.client.get(f"/reports/{report['report_id']}").json()
        self.assertEqual(detail["expires_at"], expiry)
        self.assertEqual(detail["analysis_result"]["cross_verification"]["normalized_evidence"], evidence)
        connection = database.get_connection()
        try:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM ai_analysis").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 1)
        finally:
            connection.close()

    def test_unexpected_retry_exception_preserves_saved_findings_and_completed_chunks(self):
        analysis, report, _, _ = self.analyze_uploaded(
            SUSPICIOUS_LOG.encode(), model=model_result(status="complete", reason="Recorded events need review."),
        )
        message_id = analysis["report_metadata"]["message_id"]
        before = self.client.get(f"/reports/{report['report_id']}").json()
        request_id = str(uuid.uuid4())
        with patch.object(main, "run_security_analysis", side_effect=RuntimeError("sensitive C:/private/path")):
            failed = self.client.post(f"/messages/{message_id}/analysis/refresh", headers={"X-Analysis-Request-ID": request_id})
        self.assertEqual(failed.status_code, 200, failed.text)
        saved = failed.json()["ai_analysis"]
        self.assertEqual(saved["refresh_attempt"]["status"], "failed")
        self.assertTrue(saved["refresh_attempt"]["preserved_previous_result"])
        self.assertNotIn("private", json.dumps(saved))
        self.assertEqual(saved["cross_verification"], analysis["cross_verification"])
        self.assertEqual(saved["llm_analysis"], analysis["llm_analysis"])
        after = self.client.get(f"/reports/{report['report_id']}").json()
        self.assertEqual(after["analysis_result"], before["analysis_result"])
        self.assertEqual(after["expires_at"], before["expires_at"])
        progress = self.client.get(f"/analysis-progress/{request_id}").json()
        self.assertEqual(progress["status"], "failed")

    @unittest.skipUnless(os.getenv("SECURECHAT_VPN_LOG_FIXTURE"), "Original VPN log is an optional local fixture")
    def test_original_vpn_log_full_scan_and_timeout_persistence(self):
        payload = Path(os.environ["SECURECHAT_VPN_LOG_FIXTURE"]).read_bytes()
        analysis, report, _, _ = self.analyze_uploaded(payload)
        log, _ = self.assert_saved_log_findings(analysis, report)
        self.assertEqual(log["coverage"]["bytes_inspected"], len(payload))
        self.assertEqual(log["lines_total"], len(payload.decode("utf-8-sig").splitlines()))
        self.assertTrue(log["coverage"]["scan_complete"])
        self.assertEqual(analysis["model_verification_status"], "timed_out")
        self.assertEqual(log["parsed_event_count"], 389)
        self.assertEqual(log["finding_count"], 36)
        severe_lines = {
            event["source_line"] for finding in log["findings"] for event in finding["source_events"]
            if event.get("severity") in {"HIGH", "CRITICAL"}
        }
        self.assertEqual(len(severe_lines), 14)
        self.assertTrue(any(item["rule_id"] == "vpn.recorded_account_lockout_alert" for item in log["findings"]))
        self.assert_supported_log_assessment(analysis, report, expected_count=9)

    @unittest.skipUnless(os.getenv("SECURECHAT_VPN_LOG_FIXTURE"), "Original VPN log is an optional local fixture")
    def test_original_vpn_log_successful_interpretation_keeps_same_deterministic_verdict(self):
        payload = Path(os.environ["SECURECHAT_VPN_LOG_FIXTURE"]).read_bytes()
        analysis, report, job, _ = self.analyze_uploaded(payload, model=model_result(status="complete"))
        log, _ = self.assert_saved_log_findings(analysis, report)
        self.assertEqual(log["parsed_event_count"], 389)
        self.assertEqual(log["finding_count"], 36)
        self.assert_supported_log_assessment(analysis, report, expected_count=9)
        self.assertEqual(analysis["model_verification_status"], "verified")
        self.assertEqual(job["status"], "completed")

    @unittest.skipUnless(os.getenv("SECURECHAT_RUN_LIVE_LOG_MODEL") == "1" and os.getenv("SECURECHAT_VPN_LOG_FIXTURE"),
                         "Live local-model integration is explicitly enabled with an original log fixture")
    def test_live_local_model_log_upload_and_persistence(self):
        payload = Path(os.environ["SECURECHAT_VPN_LOG_FIXTURE"]).read_bytes()
        analysis, report, job, _ = self.analyze_uploaded(payload, use_summary_adapter=True)
        log, findings = self.assert_saved_log_findings(analysis, report)
        self.assertEqual(log["coverage"]["bytes_inspected"], len(payload))
        self.assertEqual(analysis["model_verification_status"], "verified", analysis.get("processing_errors"))
        self.assertEqual(analysis["llm_analysis"]["llm_content_coverage"]["summary_chunks_total"], 1)
        self.assertEqual(analysis["llm_analysis"]["llm_content_coverage"]["summary_chunks_analyzed"], 1)
        self.assertEqual(job["status"], "completed")
        self.assert_supported_log_assessment(analysis, report, expected_count=9)
        self.assertEqual(len(findings), log["finding_count"])


class LogSummaryConsistencyTests(unittest.TestCase):
    def test_job_failure_status_prefers_structured_state_and_retains_legacy_fallback(self):
        cases = [
            ({"model_verification_status": "timed_out", "explanation": "Summary incomplete"}, "timeout"),
            ({"model_verification_status": "incomplete", "model_failure_reason": "analysis_deadline"}, "timeout"),
            ({"model_verification_status": "unavailable", "explanation": "A previous request timed out"}, "failed"),
            ({"model_verification_status": "incomplete", "explanation": "The local model timed out"}, "timeout"),
            ({"explanation": "The local model timed out"}, "timeout"),
            ({"explanation": "The local model returned malformed output"}, "failed"),
        ]
        for result, expected in cases:
            with self.subTest(result=result):
                self.assertEqual(main._incomplete_model_job_status(result), expected)

    def test_completed_unknown_pair_is_valid_only_for_explicit_log_summary_interpretation(self):
        interpreted = model_result(status="complete", reason="Recorded log signals require verification.")
        self.assertTrue(validate_consistency(interpreted)["is_consistent"])
        generic = copy.deepcopy(interpreted)
        generic.pop("llm_content_coverage")
        self.assertFalse(validate_consistency(generic)["is_consistent"])
        wrong_mode = copy.deepcopy(interpreted)
        wrong_mode["llm_content_coverage"]["analysis_mode"] = "raw_attachment"
        self.assertFalse(validate_consistency(wrong_mode)["is_consistent"])


if __name__ == "__main__":
    unittest.main()
