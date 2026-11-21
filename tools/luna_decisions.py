"""Native HTTP decision tool; never changes the coding agent's chat model."""

import argparse
import base64
import binascii
import json
import math
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request


ENDPOINT = "https://api.experientiallabs.ai/v1/decisions"
MODEL = "gpt-6-luna-decisions"
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 8 * 1024 * 1024  # Local helper budget, including inline images.
ADVISORY = (
    "Advisory only. Probabilities and confidence are not guarantees of correctness. "
    "Do not execute a choice, merge changes, or bypass human review automatically."
)
UNKNOWN_OUTCOME = (
    "The outcome may be unknown and the request may already be charged. "
    "No automatic retry was performed; obtain approval before another live attempt."
)


class DecisionError(RuntimeError):
    """An error safe to display without request bodies or authentication data."""


class MissingAPIKeyError(DecisionError):
    pass


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _require(condition, message):
    if not condition:
        raise DecisionError(message)


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _probability(value):
    return _number(value) and 0 <= value <= 1


def _typed_value(value):
    return type(value), value


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "JSON contains a duplicate object key.")
        result[key] = value
    return result


def _load_json(data):
    def reject_constant(_value):
        raise DecisionError("JSON contains a non-finite number.")

    try:
        return json.loads(data, object_pairs_hook=_json_object, parse_constant=reject_constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DecisionError("Expected valid UTF-8 JSON.") from None


def _validate_input(value):
    if isinstance(value, str):
        _require(_text(value), "Input text must not be empty.")
        return
    _require(isinstance(value, list) and bool(value), "Input must be text or a nonempty message list.")
    for message in value:
        _require(isinstance(message, dict) and set(message) <= {"role", "content", "type"}, "Invalid input message.")
        _require(message.get("role") in {"user", "developer", "system"}, "Unsupported input message role.")
        _require(message.get("type", "message") == "message", "Only message input items are supported.")
        parts = message.get("content")
        _require(isinstance(parts, list) and bool(parts), "Message content must be a nonempty list of input parts.")
        for part in parts:
            _require(isinstance(part, dict), "Invalid input content part.")
            if part.get("type") == "input_text":
                _require(set(part) == {"type", "text"} and _text(part.get("text")), "Invalid input_text part.")
            else:
                _require(part.get("type") == "input_image" and message["role"] == "user", "Only user input_text and inline input_image parts are supported.")
                _require(set(part) <= {"type", "image_url", "detail"}, "Invalid input_image fields.")
                url = part.get("image_url")
                match = re.fullmatch(r"data:image/(?:png|jpeg|webp|gif);base64,([A-Za-z0-9+/]+={0,2})", url) if isinstance(url, str) else None
                _require(match is not None, "Images must be inline base64 PNG, JPEG, WebP or GIF data URLs.")
                try:
                    _require(bool(base64.b64decode(match.group(1), validate=True)), "Image data must not be empty.")
                except (ValueError, binascii.Error):
                    raise DecisionError("Invalid inline base64 image data.") from None
                _require(part.get("detail", "auto") in {"auto", "low", "high", "original"}, "Invalid image detail.")


def validate_request(payload):
    """Validate the gateway admission bounds, not OpenAI provider limits."""
    _require(isinstance(payload, dict) and set(payload) == {"model", "input", "questions"}, "Request must contain only model, input and questions.")
    _require(payload["model"] == MODEL, "Model must be gpt-6-luna-decisions exactly.")
    _validate_input(payload["input"])
    questions = payload["questions"]
    _require(isinstance(questions, list) and 1 <= len(questions) <= 32, "Gateway admits 1-32 questions per request.")
    names = set()
    for question in questions:
        _require(isinstance(question, dict), "Each question must be an object.")
        kind = question.get("type")
        _require(kind in {"predicate", "choice", "score"}, "Question type must be predicate, choice or score.")
        fields = {"instructions", "type", "name"} | ({"choices"} if kind == "choice" else {"levels"} if kind == "score" else set())
        _require(set(question) <= fields and _text(question.get("instructions")), "Each question needs text instructions and supported fields.")
        if "name" in question:
            name = question["name"]
            _require(_text(name) and name not in names, "Provided question names must be nonempty and unique.")
            names.add(name)
        if kind != "predicate":
            field, minimum, maximum = ("choices", 2, 64) if kind == "choice" else ("levels", 2, 10)
            options = question.get(field)
            _require(isinstance(options, list) and minimum <= len(options) <= maximum, f"{field} requires {minimum}-{maximum} entries under the gateway admission bounds.")
            seen = set()
            for option in options:
                key = "value" if kind == "choice" else "label"
                _require(isinstance(option, dict) and set(option) == {key, "description"}, f"Each {field} entry needs {key} and description.")
                value = option[key]
                valid = type(value) in (str, bool) if kind == "choice" else _text(value)
                _require(valid and _text(option["description"]), f"Invalid {field} value or description.")
                _require(_typed_value(value) not in seen, f"{field} entries must be unique.")
                seen.add(_typed_value(value))
    try:
        size = len(json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise DecisionError("Request cannot be encoded as JSON.") from None
    _require(size <= MAX_REQUEST_BYTES, "Request exceeds this helper's local 8 MiB budget. Use a concise diff and test summary.")
    return payload


def _review_response(response, questions, review_index):
    _require(isinstance(response, dict), "Gateway returned an invalid decision object.")
    answers = response.get("answers")
    _require(isinstance(answers, list) and len(answers) == len(questions), "Gateway answer count does not match question order.")
    _require(_text(response.get("model")), "Gateway omitted its reported model.")
    _require(isinstance(response.get("usage"), dict), "Gateway omitted its reported usage.")
    for question, answer in zip(questions, answers):
        _require(isinstance(answer, dict), "Gateway returned an invalid answer.")
        _require(answer.get("name") == question.get("name"), "Gateway answer name does not match its question position.")
        kind = answer.get("type")
        if kind == "refusal":
            continue  # A refusal is a declined question, never an approved choice.
        _require(kind == question["type"], "Gateway answer type does not match its question position.")
        if kind == "predicate":
            _require(_probability(answer.get("probability")), "Invalid predicate probability.")
        elif kind == "choice":
            allowed = {_typed_value(option["value"]) for option in question["choices"]}
            chosen = answer.get("choice")
            _require(type(chosen) in (str, bool) and _typed_value(chosen) in allowed, "Gateway returned a choice outside the supplied values.")
        else:
            _require(_number(answer.get("score")) and 0 <= answer["score"] <= len(question["levels"]) - 1, "Invalid score for the supplied ordered levels.")
        if "confidence" in answer:
            _require(_probability(answer["confidence"]), "Invalid reported confidence.")
        if "probabilities" in answer:
            distribution = answer["probabilities"]
            _require(isinstance(distribution, list) and all(isinstance(item, dict) and _probability(item.get("probability")) for item in distribution), "Invalid reported probability distribution.")
    return {
        "requested_model": MODEL,
        "model": response["model"],
        "review_index": review_index,
        "decision": answers[review_index],  # Positional even for unnamed questions.
        "usage": response["usage"],  # Report raw usage; do not invent cost or tokens.
        "advisory": ADVISORY,
    }


def decide(payload, *, review_index, timeout=30.0):
    """One potentially charged POST. The caller must obtain user approval first."""
    validate_request(payload)
    _require(type(review_index) is int and 0 <= review_index < len(payload["questions"]), "Review index must select a question by its zero-based position.")
    _require(_number(timeout) and 0 < timeout <= 120, "Timeout must be greater than zero and at most 120 seconds.")
    api_key = os.environ.get("EXPERIENTIAL_API_KEY", "").strip()
    if not api_key:
        raise MissingAPIKeyError("Set EXPERIENTIAL_API_KEY locally before a live call. Never paste the key in chat or logs.")
    _require("\n" not in api_key and "\r" not in api_key, "EXPERIENTIAL_API_KEY is not a valid local Bearer credential.")
    request = urllib.request.Request(
        ENDPOINT,
        data=json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8"),
        headers={"Authorization": "Bearer " + api_key, "Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    # Explicitly disable environment proxy routing and HTTP redirects.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirects())
    try:
        with opener.open(request, timeout=timeout) as response:
            _require(response.status == 200, f"Gateway returned HTTP {response.status}. {UNKNOWN_OUTCOME}")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        status = exc.code
        exc.close()
        raise DecisionError(f"Gateway returned HTTP {status}. {UNKNOWN_OUTCOME}") from None
    except (urllib.error.URLError, OSError, ValueError):
        # Underlying messages or response bodies can echo credentials or input.
        raise DecisionError(f"Gateway transport failed or timed out. {UNKNOWN_OUTCOME}") from None
    _require(len(raw) <= MAX_RESPONSE_BYTES, f"Gateway response exceeded the local 1 MiB budget. {UNKNOWN_OUTCOME}")
    _require(api_key.encode("utf-8") not in raw, f"Gateway response contained authentication material; output withheld. {UNKNOWN_OUTCOME}")
    try:
        return _review_response(_load_json(raw), payload["questions"], review_index)
    except DecisionError as exc:
        raise DecisionError(f"{exc} {UNKNOWN_OUTCOME}") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description="GPT-6 Luna Decisions advisory tool. Defaults to offline validation; --live requires prior user approval.")
    parser.add_argument("--request", type=Path, required=True, help="JSON file containing model, concise input and typed questions")
    parser.add_argument("--review-index", type=int, required=True, help="Zero-based position of the review question")
    parser.add_argument("--timeout", type=float, default=30.0, help="HTTP timeout in seconds (default 30, maximum 120)")
    parser.add_argument("--live", action="store_true", help="Make one potentially charged request; use only after explicit user approval")
    args = parser.parse_args(argv)
    try:
        with args.request.open("rb") as stream:
            raw = stream.read(MAX_REQUEST_BYTES + 1)
        _require(len(raw) <= MAX_REQUEST_BYTES, "Request file exceeds the local 8 MiB budget.")
        payload = validate_request(_load_json(raw))
        _require(0 <= args.review_index < len(payload["questions"]), "Review index must select a question by its zero-based position.")
        _require(_number(args.timeout) and 0 < args.timeout <= 120, "Timeout must be greater than zero and at most 120 seconds.")
        if args.live:
            report = decide(payload, review_index=args.review_index, timeout=args.timeout)
        else:
            report = {"live_call_made": False, "endpoint": ENDPOINT, "model": MODEL, "questions": len(payload["questions"]), "review_index": args.review_index, "status": "Validated locally. Ask the user before a potentially charged live call."}
        print(json.dumps(report, ensure_ascii=False, allow_nan=False, indent=2))
        return 0
    except (OSError, DecisionError):
        error = sys.exception()
        print(str(error) if isinstance(error, DecisionError) else "Could not read the local request file.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
