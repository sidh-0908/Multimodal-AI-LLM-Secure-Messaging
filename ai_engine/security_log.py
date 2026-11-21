"""Bounded, source-linked rules for recorded security events; never executes input.

These rules establish what the uploaded log records, not whether the gateway is
trusted, an account was compromised, or the attachment is malicious.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping
from datetime import datetime
import hashlib
import ipaddress
import os
import re

from ai_engine.analysis_policy import AnalysisBudgetExceeded, check_analysis_budget


def _limit(name: str, default: int, maximum: int) -> int:
    try:
        return max(1, min(int(os.getenv(name, default)), maximum))
    except (TypeError, ValueError):
        return default


MAX_LOG_EVENTS = _limit("SECURECHAT_MAX_LOG_EVENTS", 100_000, 250_000)
MAX_LOG_FINDINGS = _limit("SECURECHAT_MAX_LOG_FINDINGS", 500, 5000)
MAX_LOG_LINE_CHARS = _limit("SECURECHAT_MAX_LOG_LINE_CHARS", 65_536, 262_144)
RULE_VERSION = "security_log_rules_v1"
_KV = re.compile(r'(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?:"(?P<quoted>(?:\\.|[^"\\])*)"|(?P<plain>[^\s]+))')
_TIMESTAMP = re.compile(r"^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+")
_ALERT_EVENTS = {
    "IMPOSSIBLE_TRAVEL": "impossible_travel_alert",
    "GEO_ANOMALY": "geographic_anomaly_alert",
    "MFA_BYPASS_ATTEMPT": "mfa_bypass_alert",
    "DNS_TUNNELING": "dns_tunneling_alert",
    "NETWORK_SCAN": "network_scan_alert",
    "LATERAL_MOVEMENT": "lateral_movement_alert",
    "BRUTE_FORCE": "brute_force_alert",
    "DATA_EXFILTRATION": "data_exfiltration_alert",
    "SESSION_HIJACK": "session_hijack_alert",
    "UNUSUAL_ACCESS": "unusual_access_alert",
    "UNAUTHORIZED_ACCESS": "unauthorized_access_alert",
    "ACCESS_ANOMALY": "unusual_access_alert",
    "ACCOUNT_LOCKOUT": "account_lockout_alert",
}
# Rule severity describes the recorded activity, not the trustworthiness of
# the upload or proof that the activity succeeded. Never derive it from a
# gateway severity label alone (e.g. a CRITICAL keepalive is not exfiltration).
_THREAT_ALERT_SEVERITIES = {
    "MFA_BYPASS_ATTEMPT": "High", "DNS_TUNNELING": "High",
    "NETWORK_SCAN": "Medium", "LATERAL_MOVEMENT": "High",
    "BRUTE_FORCE": "Medium", "DATA_EXFILTRATION": "Critical",
    "SESSION_HIJACK": "Critical", "UNAUTHORIZED_ACCESS": "High",
}
_SEVERITY_ORDER = {"Info": 0, "Low": 1, "Warning": 2, "Medium": 3,
                   "High": 4, "Critical": 5}


def normalize_event_type(value: object) -> str:
    return re.sub(r"[\s-]+", "_", str(value or "").strip()).upper()


def highest_log_severity(values) -> str | None:
    aliases = {"WARN": "Warning", "WARNING": "Warning", "INFO": "Info",
               "INFORMATIONAL": "Info"}
    normalized = [aliases.get(str(value).strip().upper(), str(value).strip().title())
                  for value in values]
    return max((value for value in normalized if value in _SEVERITY_ORDER),
               key=_SEVERITY_ORDER.get, default=None)


def log_finding_supports_threat(finding: Mapping) -> bool:
    """Validate support for *reported* attack activity, never confirmed compromise.

    A recognized attack rule must match a timestamped source-event snapshot
    with an origin and account/session/destination context. Neither a severity
    label nor an imported support flag can satisfy this check by itself.
    """
    return not log_finding_support_issues(finding)


def log_finding_support_issues(finding: Mapping) -> list[str]:
    if not isinstance(finding, Mapping) or not finding.get("matched_evidence"):
        return ["missing source-linked evidence"]
    names = {name for name in _THREAT_ALERT_SEVERITIES
             if finding.get("rule_id") == "vpn.recorded_" + _ALERT_EVENTS[name]}
    events = finding.get("source_events")
    if not names or not isinstance(events, list):
        return ["no configured attack-alert rule with source-event snapshots"]
    issues = set()
    matched = False
    for event in events:
        if not isinstance(event, Mapping) or normalize_event_type(event.get("event")) not in names:
            continue
        matched = True
        current = []
        try:
            ipaddress.ip_address(str(event.get("source_ip") or "").strip())
        except ValueError:
            current.append("missing or invalid source address")
        if not any(
            str(event.get(key) or "").strip().casefold() not in {
                "", "-", "unknown", "n/a", "none", "null", "unspecified",
            } for key in ("user", "destination", "session_id")
        ):
            current.append("missing account/session/destination context")
        try:
            observed = datetime.fromisoformat(str(event.get("timestamp") or "").replace("Z", "+00:00"))
            if observed.tzinfo is None:
                current.append("timestamp missing timezone")
        except (ValueError, OverflowError):
            current.append("missing or invalid timestamp")
        if not current:
            return []
        issues.update(current)
    return sorted(issues) if matched else ["source event does not match the configured attack-alert rule"]


def log_finding_rule_severity(finding: Mapping) -> str | None:
    return next((severity for name, severity in _THREAT_ALERT_SEVERITIES.items()
                 if finding.get("rule_id") == "vpn.recorded_" + _ALERT_EVENTS[name]), None)
_SUCCESS_ACTIONS = {"", "ALLOW", "ACCEPT", "ACCEPTED", "SUCCESS", "PERMIT"}
_FIELDS = ("timestamp", "event", "severity", "user", "source_ip", "source_country",
           "destination", "protocol", "session_id", "message", "action", "rule_id", "vpn_gateway", "client")


def _parse_event(line: str, line_number: int) -> dict | None:
    fields = {}
    for match in _KV.finditer(line):
        value = match.group("quoted") if match.group("quoted") is not None else match.group("plain")
        fields[match.group("key").lower()] = re.sub(r'\\(["\\])', r'\1', value)
    timestamp = _TIMESTAMP.match(line)
    if timestamp:
        fields["timestamp"] = timestamp.group(1)
    elif "time" in fields and "timestamp" not in fields:
        fields["timestamp"] = fields["time"]
    if not fields.get("event") or not fields.get("timestamp"):
        return None
    if any(len(fields.get(key, "")) > 256 for key in ("event", "user", "source_ip", "source_country", "session_id", "destination", "severity")):
        return None
    event = {key: value for key, value in fields.items() if key in _FIELDS}
    event["event"] = normalize_event_type(event["event"])
    if "severity" in event:
        event["severity"] = event["severity"].strip().upper()
    event["source_line"] = line_number
    event["raw"] = line[:1200]
    try:
        observed = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        # Naive times cannot support a cross-event time-window conclusion.
        event["_time"] = observed.timestamp() if observed.tzinfo is not None else None
        if observed.tzinfo is None:
            event["_time_issue"] = "missing_timezone"
    except (ValueError, OverflowError):
        event["_time"] = None
        event["_time_issue"] = "invalid_timestamp"
    return event


def looks_like_security_log(text: str) -> bool:
    """Recognize structured text by its content, independent of its MIME label."""
    return any(_parse_event(line.lstrip("\ufeff"), index) is not None
               for index, line in enumerate(text.splitlines()[:30], 1)
               if len(line) <= MAX_LOG_LINE_CHARS)


def _densest_window(events: list[dict], seconds: int = 300) -> list[dict]:
    ordered = sorted((event for event in events if event.get("_time") is not None),
                     key=lambda event: (event["_time"], event["source_line"]))
    left = 0
    best_start, best_end = 0, 0
    for right, event in enumerate(ordered):
        while event["_time"] - ordered[left]["_time"] > seconds:
            left += 1
        if right - left + 1 > best_end - best_start:
            best_start, best_end = left, right + 1
    return ordered[best_start:best_end]


class SecurityLogScanner:
    """Consume the existing decoded stream once and retain bounded parsed data."""

    def __init__(self, file_info: dict | None = None):
        self.file_info = file_info or {}
        self.events: list[dict] = []
        self.lines_total = 0
        self.unparsed_line_count = 0
        self.ignored_line_count = 0
        self.parsed_event_count = 0
        self.invalid_timestamp_count = 0
        self.missing_timezone_count = 0
        self.characters_inspected = 0
        self.event_counts: Counter = Counter()
        self.severity_counts: Counter = Counter()
        self.limitations: list[str] = []
        self._pending = ""
        self._oversized = False
        self._finished = False
        self._findings: list[dict] = []

    def feed(self, decoded: str) -> None:
        if self._finished:
            raise ValueError("Cannot add text after the log scan finished")
        self.characters_inspected += len(decoded)
        pieces = (self._pending + decoded).split("\n")
        self._pending = pieces.pop()
        for piece in pieces:
            self._line(piece, oversized=self._oversized)
            self._oversized = False
        if len(self._pending) > MAX_LOG_LINE_CHARS:
            self._pending = ""
            self._oversized = True

    def _line(self, line: str, *, oversized: bool = False) -> None:
        self.lines_total += 1
        if oversized or len(line) > MAX_LOG_LINE_CHARS:
            self.unparsed_line_count += 1
            self._note("One or more log lines exceeded the configured line-length limit and were not parsed.")
            return
        line = line.rstrip("\r").lstrip("\ufeff") if self.lines_total == 1 else line.rstrip("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            self.ignored_line_count += 1
            return
        event = _parse_event(line, self.lines_total)
        if event is None:
            self.unparsed_line_count += 1
            return
        self.parsed_event_count += 1
        if event.get("_time_issue") == "invalid_timestamp":
            self.invalid_timestamp_count += 1
        elif event.get("_time_issue") == "missing_timezone":
            self.missing_timezone_count += 1
        self.event_counts[event["event"]] += 1
        self.severity_counts[event.get("severity", "UNSPECIFIED").upper()] += 1
        if len(self.events) >= MAX_LOG_EVENTS:
            self._note("The configured parsed-event limit was reached; further events were counted but their correlation rules were not evaluated.")
            return
        self.events.append(event)

    def _note(self, message: str) -> None:
        if message not in self.limitations:
            self.limitations.append(message)

    def _finding(self, rule: str, events: list[dict], explanation: str, severity: str = "Medium") -> None:
        if len(self._findings) >= MAX_LOG_FINDINGS:
            self._note("The configured log-finding retention limit was reached; additional matching findings were not retained.")
            return
        ordered = sorted(events, key=lambda event: event["source_line"])
        lines = [event["source_line"] for event in ordered]
        refs = lines if len(lines) <= 100 else lines[:50] + lines[-50:]
        snapshots = ordered if len(ordered) <= 6 else ordered[:3] + ordered[-3:]
        if len(ordered) > 6:
            candidate = {"rule_id": rule, "matched_evidence": True, "source_events": snapshots}
            if log_finding_rule_severity(candidate) and not log_finding_supports_threat(candidate):
                # Display sampling must not discard the group's only usable
                # attack context. Keep one supporting event within both bounded
                # samples; identities still use every original event below.
                for event in ordered[3:-3]:
                    check_analysis_budget()
                    candidate["source_events"] = [event]
                    if log_finding_supports_threat(candidate):
                        snapshots = sorted([*snapshots[:3], event, *snapshots[-2:]],
                                           key=lambda item: item["source_line"])
                        if event["source_line"] not in refs:
                            refs = sorted([*refs[:50], event["source_line"], *refs[-49:]])
                        break
        stable_source = "\0".join(f"{event['source_line']}:{event['raw']}" for event in ordered)
        identity = f"{RULE_VERSION}\0{rule}\0{self.file_info.get('sha256', '')}\0{stable_source}"
        record_id = "ev_log_" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
        source_events = [{key: value for key, value in event.items() if not key.startswith("_") and key != "raw"}
                         for event in snapshots]
        excerpt = "\n".join(f"Line {event['source_line']}: {event['raw'][:420]}" for event in snapshots[:2])
        if len(ordered) > 2:
            excerpt += f"\n{len(ordered)} matching events; source lines {lines[0]}–{lines[-1]}."
        provenance = {"source": "file", "extraction_method": RULE_VERSION, "rule_id": rule,
                      "source_line_start": lines[0], "source_line_end": lines[-1], "source_lines": refs,
                      "severity": severity}
        if self.file_info.get("sha256"):
            provenance["file_sha256"] = self.file_info["sha256"]
        if self.file_info.get("filename"):
            provenance["file_name"] = self.file_info["filename"]
        finding = {
            "id": record_id, "kind": "security_log_indicator", "source": "file",
            "extraction_method": RULE_VERSION, "rule_id": rule, "severity": severity,
            "recorded_severity": sorted({event.get("severity", "UNSPECIFIED") for event in ordered}),
            "source_line_start": lines[0], "source_line_end": lines[-1], "source_lines": refs,
            "source_events": source_events, "occurrences": len(ordered),
            "matched_evidence": excerpt[:1000], "explanation": explanation,
            "observation_scope": "reported_security_log_signal", "independent_observation": False,
            "classification": "suspicious_activity", "confidence_basis": "deterministic_rule",
            "provenance": [provenance],
        }
        finding["threat_support"] = log_finding_supports_threat(finding)
        finding["threat_support_scope"] = (
            "reported_log_activity" if finding["threat_support"] else "recorded_log_observation"
        )
        self._findings.append(finding)

    def _rules(self) -> None:
        groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for event in self.events:
            name = event["event"]
            user = event.get("user", "")
            if name in _ALERT_EVENTS:
                groups[("recorded:" + name, user)].append(event)
            for field in ("user", "source_ip"):
                identity = event.get(field)
                if identity and name in {"AUTH_FAILURE", "MFA_FAILURE"}:
                    groups[(name + ":" + field, identity)].append(event)
            if user and name not in {"AUTH_FAILURE", "MFA_FAILURE"}:
                groups[(name + ":user", user)].append(event)
                if name in {"AUTH_SUCCESS", "LOGIN_SUCCESS", "SESSION_START"} and event.get("action", "").upper() in _SUCCESS_ACTIONS:
                    groups[("successful_login", user)].append(event)

        for (group, identity), events in sorted(groups.items()):
            check_analysis_budget()
            if group.startswith("recorded:"):
                name = group.split(":", 1)[1]
                self._finding("vpn.recorded_" + _ALERT_EVENTS[name], events,
                    f"The log records {len(events)} {name} alert(s) for {identity or 'an unspecified user'}. "
                    "This establishes a recorded alert, not independently verified compromise. Check gateway context and legitimate explanations before escalation.",
                    _THREAT_ALERT_SEVERITIES.get(name, "Medium"))
            elif group.startswith("AUTH_FAILURE:") or group.startswith("MFA_FAILURE:"):
                window = _densest_window(events)
                threshold = 3 if group.startswith("MFA_FAILURE:") else 5
                if len(window) >= threshold:
                    event_name, field = group.split(":", 1)
                    self._finding("vpn.repeated_" + event_name.lower() + "_by_" + field, window,
                        f"{len(window)} {event_name} events share {field}={identity} within five minutes "
                        f"(configured threshold: {threshold}). This can indicate repeated access attempts; password mistakes, expired credentials and client retries remain plausible.")
            elif group == "NEW_COUNTRY_LOGIN:user":
                self._finding("vpn.recorded_new_country_login", events,
                    f"The log records {len(events)} previously-unseen-country login alert(s) for {identity}. "
                    "Travel, VPN egress, proxies and inaccurate geolocation can explain this; the alert alone does not establish unauthorized access.", "Low")
            elif group == "CONCURRENT_SESSION:user":
                self._finding("vpn.recorded_concurrent_sessions", events,
                    f"The gateway records {len(events)} concurrent-session alert(s) for {identity}. "
                    "Multiple devices, reconnects and shared accounts can be legitimate; independent session overlap or hijacking is not established.")
            elif group in {"CONFIG_CHANGE:user", "SESSION_TERMINATED:user"}:
                window = _densest_window(events)
                threshold = 4 if group.startswith("CONFIG_CHANGE") else 5
                if len(window) >= threshold:
                    is_config = group.startswith("CONFIG_CHANGE")
                    self._finding("vpn.repeated_config_changes" if is_config else "vpn.repeated_session_terminations", window,
                        f"{len(window)} {'configuration changes' if is_config else 'session terminations'} for {identity} occur within five minutes "
                        f"(configured threshold: {threshold}). Review {'change authorization and maintenance activity' if is_config else 'network instability, idle timeout and policy enforcement'}; this pattern does not prove compromise.",
                        "Medium" if is_config else "Low")
            elif group == "successful_login":
                ordered = sorted((event for event in events if event.get("_time") is not None and event.get("source_country")),
                                 key=lambda event: (event["_time"], event["source_line"]))
                changed = {}
                for first, second in zip(ordered, ordered[1:]):
                    if second["_time"] - first["_time"] <= 1800 and first["source_country"] != second["source_country"]:
                        changed[first["source_line"]] = first
                        changed[second["source_line"]] = second
                if changed:
                    self._finding("vpn.successful_login_country_change", list(changed.values()),
                        f"Successful/allowed login records for {identity} change their reported country within 30 minutes. "
                        "Country labels are log metadata, not measured travel distance; private IPs, proxy egress and geolocation errors prevent an independent impossible-travel conclusion.")

    def finish(self, *, bytes_inspected: int, source_size_bytes: int,
               scan_complete: bool, decoding_complete: bool = True) -> dict:
        if not self._finished:
            if self._pending or self._oversized:
                self._line(self._pending, oversized=self._oversized)
            try:
                self._rules()
            except AnalysisBudgetExceeded:
                self._note("The shared analysis deadline stopped remaining correlation rules; completed findings were retained.")
            self._finished = True
        if self.unparsed_line_count:
            self._note(f"{self.unparsed_line_count} nonempty log line(s) did not match the supported timestamped key=value event format.")
        if self.invalid_timestamp_count:
            self._note(
                f"{self.invalid_timestamp_count} recorded event(s) had invalid timestamps and were excluded from time-window correlations; recorded alerts were retained."
            )
        if self.missing_timezone_count:
            self._note(
                f"{self.missing_timezone_count} recorded event(s) lacked timezone information and were excluded from time-window correlations; recorded alerts were retained."
            )
        if not decoding_complete:
            self._note("Malformed character sequences were replaced during decoding; affected text cannot be treated as fully verified.")
        if not scan_complete:
            self._note("The input byte or analysis-time limit prevented complete security-log scanning.")
        parser_complete = not self.unparsed_line_count and not self.limitations
        findings = self._findings
        rule_counts = dict(Counter(finding["rule_id"] for finding in findings))
        return {
            "status": "completed" if scan_complete and decoding_complete and parser_complete else "partial",
            "parser": "security_log_kv_v1", "rule_version": RULE_VERSION,
            "lines_total": self.lines_total, "parsed_event_count": self.parsed_event_count,
            "unparsed_line_count": self.unparsed_line_count, "ignored_line_count": self.ignored_line_count,
            "event_counts": dict(sorted(self.event_counts.items())),
            "severity_counts": dict(sorted(self.severity_counts.items())),
            "finding_count": len(findings), "findings": findings, "limitations": list(self.limitations),
            "highest_observed_severity": highest_log_severity(
                severity for finding in findings for severity in finding["recorded_severity"]
            ),
            "highest_rule_severity": highest_log_severity(finding["severity"] for finding in findings),
            "coverage": {"bytes_inspected": bytes_inspected, "source_size_bytes": source_size_bytes,
                         "characters_inspected": self.characters_inspected, "scan_complete": scan_complete,
                         "parser_complete": parser_complete, "decoding_complete": decoding_complete,
                         "time_correlation_complete": parser_complete,
                         "invalid_timestamp_count": self.invalid_timestamp_count,
                         "missing_timezone_count": self.missing_timezone_count,
                         "events_evaluated": len(self.events), "event_limit": MAX_LOG_EVENTS,
                         "finding_limit": MAX_LOG_FINDINGS},
            "model_summary": {
                "scope": "Recorded log observations; alerts and correlations are not verified compromise or malicious attachment behavior.",
                "parsed_event_count": self.parsed_event_count, "event_counts": dict(self.event_counts.most_common(30)),
                "finding_count": len(findings), "rule_counts": rule_counts,
                "coverage_complete": scan_complete and decoding_complete and parser_complete,
                "sample_findings": [{key: finding[key] for key in ("id", "rule_id", "severity", "source_lines", "explanation")}
                                    for finding in findings[:8]],
                "limitations": list(self.limitations),
            },
        }


def analyze_security_log_text(text: str, file_info: dict | None = None) -> dict:
    """Convenience entry point for bounded already-extracted text and tests."""
    scanner = SecurityLogScanner(file_info)
    scanner.feed(text)
    size = len(text.encode("utf-8"))
    return scanner.finish(bytes_inspected=size, source_size_bytes=size, scan_complete=True,
                          decoding_complete="\ufffd" not in text)
