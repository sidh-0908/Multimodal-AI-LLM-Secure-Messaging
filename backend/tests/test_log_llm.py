"""Log-summary inference is bounded and never replaces deterministic evidence."""

import copy
import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ai_engine import llm_processor as llm


def log_fixture(count=2):
    findings = [{
        "id": f"log-evidence-{index}", "rule_id": "VPN_REPEATED_AUTH_FAILURE",
        "severity": "Medium", "recorded_severity": "WARN", "source_lines": [index + 1],
        "matched_evidence": f"AUTH_FAILURE user=test-user-{index}",
        "explanation": "Repeated authentication failures require review; compromise is not established.",
    } for index in range(count)]
    return {
        "status": "completed", "parser": "vpn_key_value_v1", "lines_total": 350,
        "parsed_event_count": 350, "unparsed_line_count": 0,
        "event_counts": {"AUTH_FAILURE": 20, "AUTH_SUCCESS": 330},
        "finding_count": count, "findings": findings,
        "coverage": {"source_size_bytes": 126156, "bytes_inspected": 126156,
            "characters_inspected": 126156, "scan_complete": True, "parser_complete": True},
        "model_summary": {"rule_counts": {"VPN_REPEATED_AUTH_FAILURE": count}, "findings": findings},
    }


def response(ids=("log-evidence-0", "log-evidence-1")):
    return {"message": {"content": json.dumps({
        "interpretation": "The recorded repeated failures warrant checking gateway policy and legitimate user activity.",
        "reviewed_finding_ids": list(ids), "unverified_claims": ["Compromise is not established by recorded events."],
    })}, "done_reason": "stop"}


class LogLLMTests(unittest.TestCase):
    def setUp(self):
        self.availability = patch.object(llm, "check_local_model_availability", return_value="available")
        self.availability.start()
        self.addCleanup(self.availability.stop)
        self.client = patch.object(llm, "MODEL_CLIENT", Mock())
        self.client.start()
        self.addCleanup(self.client.stop)

    def analyze(self, log=None, **kwargs):
        return llm.analyze_with_llm({"security_log_analysis": log if log is not None else log_fixture()}, **kwargs)

    def test_summary_uses_aggregates_and_short_findings_not_full_raw_log(self):
        raw = "RUNTIME_RAW_LOG_SENTINEL " * 10000
        saved = log_fixture()
        with patch.object(llm, "_run_log_chat", return_value=response()) as chat:
            result = llm.analyze_with_llm({"security_log_analysis": saved,
                "document_text": raw, "file_analysis": {"extracted_text": raw}})
        self.assertEqual(chat.call_count, 1)
        messages, tokens, _ = chat.call_args.args
        prompt = "\n".join(message["content"] for message in messages)
        self.assertNotIn("RUNTIME_RAW_LOG_SENTINEL", prompt)
        self.assertIn("VPN_REPEATED_AUTH_FAILURE", prompt)
        self.assertIn("AUTH_FAILURE", prompt)
        self.assertLess(len(prompt), 6000)
        self.assertLess(tokens, llm.MODEL_MAX_PREDICT_TOKENS)
        self.assertLess(llm._estimate_token_count(prompt) + tokens + llm.MODEL_CONTEXT_SAFETY_TOKENS,
            llm.MODEL_NUM_CONTEXT_TOKENS)
        self.assertEqual(result["analysis_status"], "complete")
        self.assertEqual(result["model_verification_status"], "verified")
        self.assertEqual(result["threat_category"], "Unknown")
        self.assertIsNone(result["confidence"])
        coverage = result["llm_content_coverage"]
        self.assertEqual(coverage["analysis_mode"], "deterministic_log_summary")
        self.assertEqual(coverage["source_extracted_chars"], 126156)
        self.assertEqual(coverage["llm_inspected_chars"], 0)
        self.assertEqual(coverage["llm_omitted_chars"], 126156)
        self.assertFalse(coverage["raw_log_reviewed"])
        self.assertIn("full raw log was not supplied", result["explanation"])

    def test_file_log_analysis_fallback_uses_same_summary_path(self):
        with patch.object(llm, "_run_log_chat", return_value=response()) as chat:
            result = llm.analyze_with_llm({"file_analysis": {"log_analysis": log_fixture()}})
        self.assertEqual(chat.call_count, 1)
        self.assertEqual(result["llm_content_coverage"]["analysis_mode"], "deterministic_log_summary")

    def test_parser_samples_preserve_canonical_severity_and_represent_later_rule_types(self):
        saved = log_fixture(30)
        for finding in saved["findings"]:
            finding["recorded_severity"] = ["WARN", "HIGH"]
        saved["findings"][-1]["rule_id"] = "vpn.recorded_dns_tunneling_alert"
        saved["model_summary"].pop("findings")
        saved["model_summary"]["sample_findings"] = [
            {key: finding[key] for key in ("id", "rule_id", "severity", "source_lines", "explanation")}
            for finding in saved["findings"][:8]
        ]
        before = copy.deepcopy(saved)
        with patch.object(llm, "LOG_MODEL_FINDINGS_PER_CHUNK", 4), \
             patch.object(llm, "LOG_MODEL_MAX_CHUNKS", 2):
            chunks = llm._log_summary_chunks(saved)
        representatives = [item for chunk in chunks for item in chunk["representative_findings"]]
        self.assertEqual(len(representatives), 8)
        self.assertIn("log-evidence-29", [item["id"] for item in representatives])
        self.assertEqual(representatives[0]["recorded_severity"], ["WARN", "HIGH"])
        self.assertIn("matched_evidence", representatives[0])
        self.assertEqual(chunks[0]["representative_finding_count"], len(representatives))
        self.assertEqual(chunks[0]["omitted_finding_count"], 30 - len(representatives))
        self.assertEqual(saved, before)

    def test_summary_accepts_parser_sample_findings_without_canonical_list(self):
        saved = log_fixture(1)
        saved["model_summary"]["sample_findings"] = saved.pop("findings")
        saved["model_summary"].pop("findings")
        chunks = llm._log_summary_chunks(saved)
        self.assertEqual(chunks[0]["representative_findings"][0]["id"], "log-evidence-0")

    def test_timeout_preserves_deterministic_findings_and_does_not_repeat_exhausted_read(self):
        saved = log_fixture()
        before = copy.deepcopy(saved)
        with patch.object(llm, "_run_log_chat", side_effect=TimeoutError("synthetic read timed out")) as chat:
            result = self.analyze(saved)
        self.assertEqual(chat.call_count, 1)
        self.assertEqual(saved, before)
        self.assertEqual(result["analysis_status"], "incomplete")
        self.assertEqual(result["model_verification_status"], "timed_out")
        self.assertEqual(result["llm_chunk_results"][0]["status"], "timed_out")
        self.assertEqual(result["llm_content_coverage"]["summary_chunks_analyzed"], 0)
        self.assertEqual(result["llm_content_coverage"]["model_requests"], 1)
        self.assertEqual(result["threat_category"], "Unknown")
        self.assertIsNone(result["confidence"])

    def test_service_unavailable_and_model_missing_skip_all_inference(self):
        for status in ("unavailable", "model_missing"):
            with self.subTest(status=status), \
                 patch.object(llm, "check_local_model_availability", return_value=status), \
                 patch.object(llm, "_run_log_chat") as chat:
                result = self.analyze()
            chat.assert_not_called()
            self.assertEqual(result["model_verification_status"], "unavailable")
            self.assertEqual(result["model_failure_reason"], status)
            self.assertEqual(result["llm_chunk_results"][0]["status"], "skipped")
            self.assertEqual(result["llm_content_coverage"]["model_requests"], 0)
            self.assertEqual(result["analysis_status"], "incomplete")

    def test_exhausted_shared_deadline_is_reported_as_model_timeout(self):
        with patch.object(llm, "_run_log_chat", side_effect=llm.AnalysisBudgetExceeded("Shared deadline reached")) as chat:
            result = self.analyze()
        chat.assert_called_once()
        self.assertEqual(result["model_failure_reason"], "analysis_deadline")
        self.assertEqual(result["model_verification_status"], "timed_out")

    def test_transient_transport_failure_retries_once_with_same_deadline(self):
        with patch.object(llm, "_run_log_chat", side_effect=[ConnectionResetError("connection reset"), response()]) as chat:
            result = self.analyze()
        self.assertEqual(chat.call_count, 2)
        self.assertEqual(chat.call_args_list[0].args[2], chat.call_args_list[1].args[2])
        self.assertEqual(result["model_verification_status"], "verified")
        self.assertEqual(result["llm_chunk_results"][0]["attempts"], 2)

    def test_repeated_transport_failure_never_exceeds_retry_limit(self):
        with patch.object(llm, "_run_log_chat", side_effect=ConnectionError("connection refused")) as chat:
            result = self.analyze()
        self.assertEqual(chat.call_count, 2)
        self.assertEqual(result["model_verification_status"], "unavailable")
        self.assertEqual(result["llm_content_coverage"]["summary_chunks_failed"], 1)

    def test_model_not_found_response_is_not_retried(self):
        class MissingModelError(Exception):
            status_code = 404
        with patch.object(llm, "_run_log_chat", side_effect=MissingModelError("model not found")) as chat:
            result = self.analyze()
        self.assertEqual(chat.call_count, 1)
        self.assertEqual(result["model_failure_reason"], "model_missing")
        self.assertEqual(result["model_verification_status"], "unavailable")

    def test_malformed_response_and_fabricated_ids_do_not_receive_format_retries(self):
        invalid = [{"message": {"content": "not JSON"}},
            {"message": {"content": json.dumps({"interpretation": "unsupported", "reviewed_finding_ids": ["invented-id"], "unverified_claims": []})}}]
        for model_response in invalid:
            with self.subTest(response=model_response), \
                 patch.object(llm, "_run_log_chat", return_value=model_response) as chat:
                result = self.analyze()
            self.assertEqual(chat.call_count, 1)
            self.assertEqual(result["model_failure_reason"], "malformed_response")
            self.assertEqual(result["analysis_status"], "incomplete")
            self.assertEqual(result["model_interpretations"], [])

    def test_successful_chunk_interpretation_is_retained_after_second_chunk_times_out(self):
        saved = log_fixture()
        with patch.object(llm, "LOG_MODEL_FINDINGS_PER_CHUNK", 1), \
             patch.object(llm, "LOG_MODEL_MAX_CHUNKS", 2), \
             patch.object(llm, "_run_log_chat", side_effect=[response(["log-evidence-0"]), TimeoutError("timed out")]) as chat:
            result = self.analyze(saved)
        self.assertEqual(chat.call_count, 2)
        self.assertEqual([item["status"] for item in result["llm_chunk_results"]], ["completed", "timed_out"])
        self.assertEqual(result["model_interpretations"][0]["reviewed_finding_ids"], ["log-evidence-0"])
        self.assertEqual(result["llm_content_coverage"]["reviewed_finding_ids"], ["log-evidence-0"])
        self.assertEqual(result["llm_content_coverage"]["summary_chunks_analyzed"], 1)
        self.assertEqual(result["llm_content_coverage"]["summary_chunks_failed"], 1)
        self.assertEqual(result["model_failure_reason"], "partial_chunk_failure")
        self.assertEqual(result["analysis_status"], "incomplete")
        self.assertEqual(len(saved["findings"]), 2)
        self.assertIn("1/2 summary chunks completed", result["explanation"])

    def test_zero_findings_stays_explicit_and_does_not_grant_clearance(self):
        with patch.object(llm, "_run_log_chat", return_value=response([])) as chat:
            result = self.analyze(log_fixture(0))
        self.assertEqual(chat.call_count, 1)
        self.assertEqual(result["evidence"], [])
        self.assertEqual(result["threat_category"], "Unknown")
        self.assertEqual(result["risk_level"], "Unknown")
        self.assertEqual(result["model_interpretations"][0]["reviewed_finding_ids"], [])

    def test_output_token_exhaustion_is_not_a_completed_summary(self):
        model_response = response()
        model_response["done_reason"] = "length"
        with patch.object(llm, "_run_log_chat", return_value=model_response) as chat:
            result = self.analyze()
        self.assertEqual(chat.call_count, 1)
        self.assertEqual(result["model_failure_reason"], "malformed_response")
        self.assertEqual(result["model_interpretations"], [])

    def test_insufficient_context_budget_skips_request_instead_of_overflowing(self):
        with patch.object(llm, "MODEL_NUM_CONTEXT_TOKENS", 512), \
             patch.object(llm, "_run_log_chat") as chat:
            result = self.analyze()
        chat.assert_not_called()
        self.assertEqual(result["llm_content_coverage"]["summary_chunks_skipped"], 1)
        self.assertEqual(result["llm_chunk_results"][0]["reason"], "context_budget")
        self.assertEqual(result["analysis_status"], "incomplete")

    def test_real_sdk_adapter_uses_explicit_socket_timeouts_and_disables_thinking(self):
        clients = []
        class Client:
            def __init__(self, **kwargs):
                self.kwargs, self.chat = kwargs, Mock(return_value=response())
                self.closed = False
                clients.append(self)
            def close(self):
                self.closed = True
        original = Client()
        with patch.object(llm, "ollama", SimpleNamespace(Client=Client)), \
             patch.object(llm, "MODEL_CLIENT", original):
            llm._run_log_chat([], 128, time.monotonic() + 10)
        scoped = clients[-1]
        timeout = scoped.kwargs["timeout"]
        self.assertLessEqual(timeout.connect, llm.MODEL_CONNECT_TIMEOUT_SECONDS)
        self.assertGreater(timeout.read, 0)
        self.assertLessEqual(timeout.read, 10)
        request = scoped.chat.call_args.kwargs
        self.assertFalse(request["think"])
        self.assertFalse(request["stream"])
        self.assertEqual(request["options"]["num_predict"], 128)
        self.assertEqual(request["model"], llm.MODEL_NAME)
        self.assertTrue(scoped.closed)

    def test_many_findings_use_one_bounded_summary_and_short_references(self):
        saved = log_fixture(35)
        def chat(messages, tokens, deadline):
            prompt = "\n".join(item["content"] for item in messages)
            self.assertNotIn("log-evidence-", prompt)
            self.assertLessEqual(len(messages[-1]["content"]), llm.LOG_MODEL_MAX_SUMMARY_CHARS + 13)
            self.assertLessEqual(tokens, 192)
            return response(["F1", "F2"])
        with patch.object(llm, "_run_log_chat", side_effect=chat) as inference:
            result = self.analyze(saved)
        inference.assert_called_once()
        self.assertEqual(result["llm_content_coverage"]["summary_chunks_total"], 1)
        self.assertEqual(result["llm_content_coverage"]["reviewed_finding_ids"], ["log-evidence-0", "log-evidence-1"])
        self.assertEqual(result["model_interpretations"][0]["claims_status"], "unverified_model_interpretation")

    def test_timeout_diagnostics_are_specific_and_do_not_leak_exception_text(self):
        class ReadTimeout(Exception):
            pass
        with patch.object(llm, "_run_log_chat", side_effect=ReadTimeout("secret path C:/private/customer.log")):
            result = self.analyze()
        self.assertEqual(result["model_diagnostics"]["timeout_stage"], "read_timeout")
        attempt = result["llm_chunk_results"][0]["request_attempts"][0]
        self.assertEqual(attempt["error_type"], "ReadTimeout")
        self.assertGreaterEqual(attempt["elapsed_seconds"], 0)
        self.assertNotIn("private", json.dumps(result))

    def test_late_timeout_takes_precedence_over_earlier_malformed_chunk(self):
        with patch.object(llm, "LOG_MODEL_FINDINGS_PER_CHUNK", 1), \
             patch.object(llm, "LOG_MODEL_MAX_CHUNKS", 2), \
             patch.object(llm, "_run_log_chat", side_effect=[response(["invented"]), TimeoutError("timed out")]):
            result = self.analyze()
        self.assertEqual(result["model_verification_status"], "timed_out")


if __name__ == "__main__":
    unittest.main()
