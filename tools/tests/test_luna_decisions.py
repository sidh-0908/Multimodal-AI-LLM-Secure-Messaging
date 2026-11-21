"""Offline contract checks for the native Decisions helper; no real API calls."""

import contextlib
import copy
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.request


HELPER_PATH = Path(__file__).resolve().parents[1] / "luna_decisions.py"
SPEC = importlib.util.spec_from_file_location("luna_decisions_under_test", HELPER_PATH)
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)


def request_fixture():
    return {
        "model": "gpt-6-luna-decisions",
        "input": "Diff: reject missing credentials before HTTP. Tests: 8 passed.",
        "questions": [
            {"type": "predicate", "instructions": "Is the change adequately tested?"},
            {
                "type": "choice",
                "instructions": "Choose the next review step.",
                "choices": [
                    {"value": "review", "description": "Ask a person to review the diff."},
                    {"value": "revise", "description": "Revise the implementation first."},
                ],
            },
            {
                "name": "risk",
                "type": "score",
                "instructions": "Rate the implementation risk.",
                "levels": [
                    {"label": "low", "description": "Small and bounded change."},
                    {"label": "high", "description": "Significant unresolved concerns."},
                ],
            },
        ],
    }


def response_fixture():
    return {
        "model": "gpt-6-luna-decisions",
        "answers": [
            {"type": "predicate", "probability": 0.83},
            {
                "type": "choice",
                "choice": "review",
                "confidence": 0.74,
                "probabilities": [
                    {"value": "review", "probability": 0.74},
                    {"value": "revise", "probability": 0.26},
                ],
            },
            {
                "name": "risk",
                "type": "score",
                "score": 0.25,
                "confidence": 0.75,
                "probabilities": [
                    {"label": "low", "value": 0, "probability": 0.75},
                    {"label": "high", "value": 1, "probability": 0.25},
                ],
            },
        ],
        "usage": {"input_tokens": 123, "output_tokens": 17, "gateway_detail": {"units": 2}},
    }


class FakeResponse:
    def __init__(self, payload, status=200):
        self.status = status
        self.payload = json.dumps(payload).encode("utf-8")
        self.headers = {"Content-Type": "application/json"}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def getcode(self):
        return self.status

    def read(self, *_):
        return self.payload


class DecisionsHelperTests(unittest.TestCase):
    def setUp(self):
        # Isolate the tests from real credentials and every ambient proxy setting.
        self.environment = patch.dict(os.environ, {"EXPERIENTIAL_API_KEY": "test-only-key"}, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.opener = Mock()
        self.opener.open.return_value = FakeResponse(response_fixture())
        self.build_opener = patch.object(helper.urllib.request, "build_opener", return_value=self.opener)
        self.mock_build_opener = self.build_opener.start()
        self.addCleanup(self.build_opener.stop)

    def decide(self, payload=None, review_index=1, timeout=12):
        return helper.decide(payload or request_fixture(), review_index=review_index, timeout=timeout)

    def test_post_uses_fixed_gateway_model_and_only_environment_key(self):
        report = self.decide()
        self.opener.open.assert_called_once()
        args, kwargs = self.opener.open.call_args
        request = args[0]
        self.assertEqual(request.full_url, "https://api.experientiallabs.ai/v1/decisions")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(json.loads(request.data), request_fixture())
        self.assertEqual(request.get_header("Authorization"), "Bearer test-only-key")
        self.assertEqual(kwargs["timeout"], 12)
        self.assertFalse(any(name.lower() == "idempotency-key" for name, _ in request.header_items()))
        self.assertEqual(report["model"], "gpt-6-luna-decisions")

    def test_opener_disables_proxy_inheritance_and_redirects(self):
        self.decide()
        handlers = self.mock_build_opener.call_args.args
        proxy_handlers = [handler for handler in handlers if isinstance(handler, urllib.request.ProxyHandler)]
        self.assertTrue(proxy_handlers)
        self.assertEqual(proxy_handlers[0].proxies, {})
        redirect_handlers = [handler for handler in handlers if isinstance(handler, urllib.request.HTTPRedirectHandler)]
        self.assertTrue(redirect_handlers)
        request = urllib.request.Request(helper.ENDPOINT, data=b"{}", method="POST")
        with self.assertRaises((helper.DecisionError, urllib.error.HTTPError)):
            result = redirect_handlers[0].redirect_request(request, None, 307, "redirect", {}, "https://elsewhere.invalid/")
            if result is None:
                raise urllib.error.HTTPError(request.full_url, 307, "redirect rejected", {}, None)
            self.fail("A redirect must never produce a follow-up request")

    def test_review_answer_is_selected_by_position_and_unnamed_stays_unnamed(self):
        report = self.decide(review_index=1)
        self.assertEqual(report["review_index"], 1)
        self.assertEqual(report["decision"], response_fixture()["answers"][1])
        self.assertNotIn("name", report["decision"])
        self.assertEqual(report["usage"], response_fixture()["usage"])
        self.assertTrue(report["advisory"])

    def test_refusal_is_reported_without_executing_a_choice(self):
        response = response_fixture()
        response["answers"][1] = {"type": "refusal"}
        self.opener.open.return_value = FakeResponse(response)
        report = self.decide()
        self.assertEqual(report["decision"], {"type": "refusal"})
        self.assertEqual(report["usage"], response["usage"])

    def test_null_name_and_missing_optional_confidence_are_accepted(self):
        response = response_fixture()
        response["answers"][1] = {"type": "choice", "choice": "review", "name": None}
        self.opener.open.return_value = FakeResponse(response)
        self.assertIsNone(self.decide()["decision"]["name"])

    def test_all_supported_answer_types_and_boolean_choice_are_preserved(self):
        for index in (0, 2):
            with self.subTest(index=index):
                self.assertEqual(self.decide(review_index=index)["decision"], response_fixture()["answers"][index])
        request = request_fixture()
        request["questions"][1]["choices"] = [
            {"value": True, "description": "Recommend review."},
            {"value": False, "description": "Recommend revision."},
        ]
        response = response_fixture()
        response["answers"][1] = {"type": "choice", "choice": False}
        self.opener.open.return_value = FakeResponse(response)
        self.assertIs(self.decide(request)["decision"]["choice"], False)

    def test_missing_or_blank_gateway_key_stops_before_http_without_other_key_fallback(self):
        for key in (None, "", "   "):
            with self.subTest(key=key):
                environment = {"OPENAI_API_KEY": "never-use-this-key"}
                if key is not None:
                    environment["EXPERIENTIAL_API_KEY"] = key
                with patch.dict(os.environ, environment, clear=True):
                    with self.assertRaises(helper.MissingAPIKeyError) as raised:
                        self.decide()
                self.assertIn("EXPERIENTIAL_API_KEY", str(raised.exception))
                self.assertNotIn("never-use-this-key", str(raised.exception))
        self.mock_build_opener.assert_not_called()

    def test_question_and_option_admission_boundaries(self):
        for count in (1, 32):
            request = request_fixture()
            request["questions"] = [{"type": "predicate", "instructions": "Is review needed?"} for _ in range(count)]
            helper.validate_request(request)
        for count in (0, 33):
            request = request_fixture()
            request["questions"] = [{"type": "predicate", "instructions": "Is review needed?"} for _ in range(count)]
            with self.subTest(questions=count), self.assertRaises(helper.DecisionError):
                helper.validate_request(request)
        for field, kind, bounds in (("choices", "choice", (2, 64)), ("levels", "score", (2, 10))):
            for count in (bounds[0] - 1, bounds[0], bounds[1], bounds[1] + 1):
                question = {"type": kind, "instructions": "Assess this diff."}
                item_key = "value" if kind == "choice" else "label"
                question[field] = [{item_key: str(index), "description": "Description."} for index in range(count)]
                request = request_fixture()
                request["questions"] = [question]
                with self.subTest(field=field, count=count):
                    if bounds[0] <= count <= bounds[1]:
                        helper.validate_request(request)
                    else:
                        with self.assertRaises(helper.DecisionError):
                            helper.validate_request(request)

    def test_invalid_request_metadata_and_question_shapes_fail_offline(self):
        invalid = []
        for field, value in (("model", "gpt-6-luna"), ("input", ""), ("stream", True)):
            request = request_fixture()
            request[field] = value
            invalid.append(request)
        request = request_fixture()
        request["questions"][0]["name"] = "same"
        request["questions"][1]["name"] = "same"
        invalid.append(request)
        for field, value in (("type", "chat"), ("instructions", "  "), ("name", 1)):
            request = request_fixture()
            request["questions"][0][field] = value
            invalid.append(request)
        for request in invalid:
            with self.subTest(request=request), self.assertRaises(helper.DecisionError):
                self.decide(request)
        self.mock_build_opener.assert_not_called()

    def test_message_input_allows_only_supported_inline_image_parts(self):
        request = request_fixture()
        request["input"] = [
            {"role": "developer", "content": [{"type": "input_text", "text": "Assess only this diff."}]},
            {"role": "user", "content": [
                {"type": "input_text", "text": "Diff and test summary."},
                {"type": "input_image", "image_url": "data:image/png;base64,aGVsbG8="},
            ]},
        ]
        helper.validate_request(request)
        invalid_inputs = [
            [{"role": "assistant", "content": [{"type": "input_text", "text": "Prior response."}]}],
            [{"role": "developer", "content": [{"type": "input_image", "image_url": "data:image/png;base64,aGVsbG8="}]}],
            [{"role": "user", "content": [{"type": "input_image", "image_url": "https://images.invalid/one.png"}]}],
            [{"role": "user", "content": [{"type": "input_image", "image_url": "data:image/svg+xml;base64,aGVsbG8="}]}],
            [{"role": "user", "content": [{"type": "input_image", "image_url": "data:image/png;base64,%%%"}]}],
        ]
        for value in invalid_inputs:
            request["input"] = value
            with self.subTest(input=value), self.assertRaises(helper.DecisionError):
                helper.validate_request(request)

    def test_invalid_timeout_and_review_index_stop_before_http(self):
        for timeout in (0, -1, 121, math.inf, math.nan, True):
            with self.subTest(timeout=timeout), self.assertRaises(helper.DecisionError):
                self.decide(timeout=timeout)
        for review_index in (-1, 3, True, 0.5):
            with self.subTest(review_index=review_index), self.assertRaises(helper.DecisionError):
                self.decide(review_index=review_index)
        self.mock_build_opener.assert_not_called()

    def test_malformed_responses_are_rejected_even_outside_selected_position(self):
        responses = []
        response = response_fixture()
        response["answers"].pop()
        responses.append(response)
        for index, field, value in ((0, "probability", -0.1), (0, "probability", 1.1),
                                     (0, "probability", math.nan), (0, "probability", True),
                                     (1, "choice", "merge"), (1, "confidence", 2),
                                     (2, "score", 1.1), (2, "score", math.inf),
                                     (2, "name", "wrong"), (0, "name", "invented")):
            response = response_fixture()
            response["answers"][index][field] = value
            responses.append(response)
        response = response_fixture()
        response["answers"][0]["type"] = "score"
        responses.append(response)
        response = response_fixture()
        response["usage"] = None
        responses.append(response)
        for response in responses:
            with self.subTest(response=response), self.assertRaises(helper.DecisionError):
                self.opener.open.return_value = FakeResponse(response)
                self.decide()

    def test_http_and_transport_failures_have_one_attempt_and_do_not_echo_secrets(self):
        failures = [
            urllib.error.HTTPError(helper.ENDPOINT, code, "test-only-key", {}, io.BytesIO(b"test-only-key"))
            for code in (302, 307, 400, 401, 429, 500)
        ] + [urllib.error.URLError("test-only-key"), socket.timeout("test-only-key")]
        for failure in failures:
            with self.subTest(failure=type(failure).__name__, code=getattr(failure, "code", None)):
                self.opener.open.reset_mock()
                self.opener.open.side_effect = failure
                with self.assertRaises(helper.DecisionError) as raised:
                    self.decide()
                self.opener.open.assert_called_once()
                message = str(raised.exception)
                self.assertNotIn("test-only-key", message)
                self.assertTrue("unknown" in message.lower() or "charged" in message.lower())
                if isinstance(failure, urllib.error.HTTPError):
                    self.assertIn(str(failure.code), message)

    def test_non_success_status_and_invalid_json_fail_without_retry(self):
        self.opener.open.return_value = FakeResponse({"error": "test-only-key"}, status=503)
        with self.assertRaises(helper.DecisionError):
            self.decide()
        self.opener.open.assert_called_once()
        self.opener.open.reset_mock()
        malformed = FakeResponse({})
        malformed.payload = b"not JSON test-only-key"
        self.opener.open.return_value = malformed
        with self.assertRaises(helper.DecisionError) as raised:
            self.decide()
        self.assertNotIn("test-only-key", str(raised.exception))
        self.opener.open.assert_called_once()

    def test_cli_defaults_to_offline_validation_and_live_is_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            request_path = Path(directory) / "review.json"
            request_path.write_text(json.dumps(request_fixture()), encoding="utf-8")
            arguments = ["--request", str(request_path), "--review-index", "1"]
            with patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(helper.main(arguments), 0)
            self.assertIn("valid", output.getvalue().lower())
            self.mock_build_opener.assert_not_called()
            report = {"model": helper.MODEL, "review_index": 1, "decision": {"type": "refusal"},
                      "usage": {"input_tokens": 7}, "advisory": "Human review remains required."}
            with patch.object(helper, "decide", return_value=report) as decide, contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(helper.main(arguments + ["--live"]), 0)
            decide.assert_called_once()
            self.assertEqual(decide.call_args.kwargs["review_index"], 1)
            self.assertEqual(decide.call_args.kwargs["timeout"], 30.0)
            self.assertIn("refusal", output.getvalue())
            self.assertIn("input_tokens", output.getvalue())


if __name__ == "__main__":
    unittest.main()
