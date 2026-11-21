import unittest

from ai_engine.confidence import calculate_confidence_assessment


class ConfidenceAssessmentTests(unittest.TestCase):
    def assertValidConfidence(self, value):
        from ai_engine.confidence import validate_confidence_assessment
        validate_confidence_assessment(value)
        self.assertIs(type(value["score"]), int)
        self.assertGreaterEqual(value["score"], 0)
        self.assertLessEqual(value["score"], 100)
        self.assertEqual(value["calibration_status"], "provisional_methodology_based")

    @staticmethod
    def log_finding(event, rule, severity, *, identifier="log-alert", recorded="CRITICAL"):
        return {
            "id": identifier, "kind": "security_log_indicator", "source": "file",
            "extraction_method": "security_log_rules_v1", "severity": severity,
            "rule_id": "vpn.recorded_" + rule,
            "recorded_severity": [recorded],
            "matched_evidence": "Line 1: timestamped VPN alert with source context",
            "source_lines": [1], "occurrences": 1,
            "observation_scope": "reported_security_log_signal",
            "independent_observation": False,
            "source_events": [{
                "event": event, "timestamp": "2026-01-01T00:00:00Z",
                "severity": recorded, "source_line": 1,
                "source_ip": "10.0.0.5", "user": "fixture-user",
                "destination": "10.0.0.8", "session_id": "fixture-session",
            }],
            "provenance": [{"source": "file", "file_sha256": "f" * 64}],
        }

    def test_contextual_attack_alerts_support_reported_threat_even_before_final_outcome(self):
        cases = [
            ("DATA_EXFILTRATION", "data_exfiltration_alert", "Critical"),
            ("SESSION_HIJACK", "session_hijack_alert", "Critical"),
            ("LATERAL_MOVEMENT", "lateral_movement_alert", "High"),
            ("MFA_BYPASS_ATTEMPT", "mfa_bypass_alert", "High"),
            ("DNS_TUNNELING", "dns_tunneling_alert", "High"),
            ("NETWORK_SCAN", "network_scan_alert", "Medium"),
            ("BRUTE_FORCE", "brute_force_alert", "Medium"),
            ("UNAUTHORIZED_ACCESS", "unauthorized_access_alert", "High"),
        ]
        for event, rule, severity in cases:
            for outcome in ["Unable to Determine", "Threat Detected"]:
                with self.subTest(event=event, outcome=outcome):
                    finding = self.log_finding(event, rule, severity)
                    result = calculate_confidence_assessment({"outcome": outcome}, [], {
                        "normalized_evidence": [finding, finding],
                        "cross_evidence_matches": ["Same event repeated by another parser"],
                    })
                    criteria = result["criteria"]
                    self.assertEqual(criteria["direct_finding_count"], 1)
                    self.assertEqual(criteria["threat_supporting_finding_count"], 1)
                    self.assertTrue(criteria["threat_assessment_supported"])
                    self.assertEqual(criteria["highest_supported_severity"], severity)
                    self.assertEqual(criteria["highest_observed_severity"], "Critical")
                    self.assertEqual(criteria["independent_source_count"], 1)
                    self.assertFalse(criteria["independent_cross_source_corroboration"])
                    self.assertEqual(criteria["cross_source_match_count"], 0)
                    self.assertValidConfidence(result)

    def test_severity_label_or_explicit_flag_cannot_create_log_threat_support(self):
        geo = self.log_finding("IMPOSSIBLE_TRAVEL", "impossible_travel_alert", "Medium")
        geo["threat_support"] = True
        unsupported = self.log_finding("KEEPALIVE", "invented_alert", "Critical", identifier="invented")
        unsupported["threat_support"] = True
        result = calculate_confidence_assessment({"outcome": "Threat Detected"}, [], {
            "normalized_evidence": [geo, unsupported],
        })
        self.assertEqual(result["criteria"]["direct_finding_count"], 2)
        self.assertEqual(result["criteria"]["threat_supporting_finding_count"], 0)
        self.assertFalse(result["criteria"]["threat_assessment_supported"])
        self.assertEqual(result["criteria"]["highest_observed_severity"], "Critical")
        self.assertValidConfidence(result)

    def test_attack_rule_requires_matching_event_and_usable_context(self):
        for change in [
            {"event": "KEEPALIVE"},
            {"timestamp": "invalid"},
            {"timestamp": "2026-01-01T00:00:00"},
            {"source_ip": ""},
            {"source_ip": "not-an-address"},
            {"source_ip": "unknown"},
            {"source_ip": "-"},
            {"user": "", "destination": "", "session_id": ""},
            {"user": "-", "destination": "unknown", "session_id": "N/A"},
        ]:
            with self.subTest(change=change):
                finding = self.log_finding("DATA_EXFILTRATION", "data_exfiltration_alert", "Critical")
                finding["source_events"][0].update(change)
                finding["threat_support"] = True
                result = calculate_confidence_assessment({"outcome": "Threat Detected"}, [], {
                    "normalized_evidence": [finding],
                })
                self.assertEqual(result["criteria"]["direct_finding_count"], 1)
                self.assertEqual(result["criteria"]["threat_supporting_finding_count"], 0)
                self.assertFalse(result["criteria"]["threat_assessment_supported"])

    def test_model_record_cannot_inflate_valid_log_alert_support_or_observed_severity(self):
        finding = self.log_finding("DNS_TUNNELING", "dns_tunneling_alert", "High", recorded="HIGH")
        model_claim = {**finding, "id": "model-claim", "source": "llm", "recorded_severity": ["CRITICAL"]}
        result = calculate_confidence_assessment({"outcome": "Threat Detected"}, [], {
            "normalized_evidence": [finding, model_claim],
        })
        self.assertEqual(result["criteria"]["direct_finding_count"], 1)
        self.assertEqual(result["criteria"]["threat_supporting_finding_count"], 1)
        self.assertEqual(result["criteria"]["highest_supported_severity"], "High")
        self.assertEqual(result["criteria"]["highest_observed_severity"], "High")
        self.assertValidConfidence(result)

    def test_valid_ipv6_origin_and_single_usable_context_field_are_sufficient(self):
        for context in ["user", "destination", "session_id"]:
            with self.subTest(context=context):
                finding = self.log_finding("DNS_TUNNELING", "dns_tunneling_alert", "High", recorded="HIGH")
                finding["source_events"][0].update(source_ip="2001:db8::5", user="-", destination="unknown", session_id="N/A")
                finding["source_events"][0][context] = "10.0.0.8" if context == "destination" else "fixture-value"
                result = calculate_confidence_assessment({"outcome": "Threat Detected"}, [], {
                    "normalized_evidence": [finding],
                })
                self.assertEqual(result["criteria"]["threat_supporting_finding_count"], 1)
                self.assertTrue(result["criteria"]["threat_assessment_supported"])
                self.assertValidConfidence(result)

    def test_observed_severity_aliases_remain_separate_from_rule_supported_risk(self):
        for observed, expected in [(" warn ", "Warning"), ("WARNING", "Warning"), (" info ", "Info"), ("high", "High")]:
            with self.subTest(observed=observed):
                finding = self.log_finding("IMPOSSIBLE_TRAVEL", "impossible_travel_alert", "Medium", recorded=observed)
                result = calculate_confidence_assessment({"outcome": "Unable to Determine"}, [], {
                    "normalized_evidence": [finding],
                })
                self.assertEqual(result["criteria"]["highest_observed_severity"], expected)
                self.assertEqual(result["criteria"]["highest_supported_severity"], "Medium")
                self.assertEqual(result["criteria"]["threat_supporting_finding_count"], 0)
                self.assertValidConfidence(result)

    def test_recorded_log_support_survives_timeout_without_becoming_confirmed_threat(self):
        records = [{
            "id": f"log-{index}", "kind": "security_log_indicator", "source": "file",
            "extraction_method": "security_log_rules_v1", "severity": "Medium",
            "recorded_severity": ["CRITICAL"], "observation_scope": "reported_security_log_signal",
            "independent_observation": False, "provenance": [{"source": "file", "file_sha256": "f" * 64}],
        } for index in range(35)]
        for outcome in ["Unable to Determine", "Threat Detected"]:
            result = calculate_confidence_assessment({"outcome": outcome}, [], {
                "normalized_evidence": records + [records[0]],
                "cross_evidence_matches": ["Two parsers repeated the same file observation."],
            })
            criteria = result["criteria"]
            self.assertTrue(criteria["direct_deterministic_support"])
            self.assertEqual(criteria["direct_finding_count"], 35)
            self.assertEqual(criteria["independent_source_count"], 1)
            self.assertEqual(criteria["deterministic_support_scope"], "recorded_log_activity")
            self.assertEqual(criteria["highest_supported_severity"], "Medium")
            self.assertFalse(criteria["threat_assessment_supported"])
            self.assertFalse(criteria["independent_cross_source_corroboration"])
            self.assertEqual(criteria["cross_source_match_count"], 0)
            self.assertValidConfidence(result)

    def test_model_claims_cannot_create_deterministic_support(self):
        for records in [[], [{"id": "claim", "source": "llm", "kind": "model_claim"}]]:
            result = calculate_confidence_assessment({"outcome": "Threat Detected"}, ["Model says malware"], {
                "normalized_evidence": records, "cross_evidence_matches": [],
            })
            self.assertEqual(result["criteria"]["direct_finding_count"], 0)
            self.assertFalse(result["criteria"]["direct_deterministic_support"])

    def test_direct_deterministic_finding_does_not_become_arbitrary_50_percent(self):
        result = calculate_confidence_assessment(
            {"outcome": "Threat Detected", "risk_level": "High"},
            ["A deterministic rule found an explicit credential request."],
            {"evidence_sources": ["message"], "cross_evidence_matches": []},
        )

        self.assertValidConfidence(result)
        self.assertEqual(result["display"], f'{result["score"]}%')
        self.assertEqual(result["status"], "scored")
        self.assertTrue(result["criteria"]["direct_deterministic_support"])
        self.assertFalse(result["criteria"]["independent_cross_source_corroboration"])
        self.assertIn("No independent cross-source corroboration was recorded", result["explanation"])
        self.assertNotEqual(result["score"], 50)
        self.assertNotIn("evidence-support rubric", result["explanation"])

    def test_independent_source_match_adds_corroboration_without_arbitrary_100_percent(self):
        result = calculate_confidence_assessment(
            {"outcome": "Threat Detected", "risk_level": "Medium"},
            ["Static checks found a suspicious indicator."],
            {
                "evidence_sources": ["message", "file"],
                "cross_evidence_matches": ["Message and attachment correlate."],
            },
        )

        self.assertValidConfidence(result)
        self.assertEqual(result["display"], f'{result["score"]}%')
        self.assertTrue(result["criteria"]["independent_cross_source_corroboration"])
        self.assertIn("Cross-source corroboration was recorded across 2 evidence sources", result["explanation"])
        self.assertLess(result["score"], 100)

    def test_match_without_two_sources_does_not_add_points(self):
        result = calculate_confidence_assessment(
            {"outcome": "Threat Detected"},
            ["Static indicator."],
            {"evidence_sources": ["message"], "cross_evidence_matches": ["Match"]},
        )

        self.assertValidConfidence(result)
        self.assertEqual(result["criteria"]["independent_source_count"], 1)

    def test_operational_notes_do_not_count_as_direct_threat_evidence(self):
        result = calculate_confidence_assessment(
            {"outcome": "Threat Detected", "risk_level": "Medium"},
            [
                "The model's Suspicious File classification had no supporting static indicators.",
                "High or Critical model severity was capped because no strong evidence supported it.",
            ],
            {
                "evidence_sources": ["document", "file"],
                "cross_evidence_matches": [],
                "direct_evidence_findings": [],
            },
        )

        self.assertValidConfidence(result)
        self.assertEqual(result["display"], f'{result["score"]}%')
        self.assertFalse(result["criteria"]["direct_deterministic_support"])
        self.assertEqual(result["criteria"]["direct_finding_count"], 0)

    def test_structured_evidence_count_excludes_pipeline_correction_notes(self):
        result = calculate_confidence_assessment(
            {"outcome": "Threat Detected", "risk_level": "Medium"},
            [
                "A direct account-restriction finding supports phishing.",
                "High or Critical model severity was capped.",
            ],
            {
                "evidence_sources": ["document", "url", "file"],
                "cross_evidence_matches": [],
                "direct_evidence_findings": ["document: account restriction within 30 minutes"],
            },
        )

        self.assertValidConfidence(result)
        self.assertEqual(result["criteria"]["direct_finding_count"], 1)
        self.assertFalse(result["criteria"]["independent_cross_source_corroboration"])

    def test_normalized_ids_count_distinct_findings_but_same_file_is_one_source(self):
        from ai_engine.evidence_schema import merge_evidence_records, normalize_evidence_records

        file_info = {"sha256": "f" * 64, "filename": "reported-alert.rtf"}
        indicators = [
            {"kind": "encoded_command_with_interpreter", "text": "Interpreter and encoded command."},
            {"kind": "script_in_user_writable_location", "text": "Script described in a writable path."},
            {"kind": "temporary_path_child_process_relationship", "text": "Temporary child process described."},
            {"kind": "persistence_related_registry_reference", "text": "Registry path described."},
        ]
        document_records = normalize_evidence_records(
            indicators,
            source="document",
            file_info=file_info,
        )
        repeated_file_records = normalize_evidence_records(
            [indicators[0]],
            source="file",
            extraction_method="static_file_analyzer",
            file_info=file_info,
        )
        normalized = merge_evidence_records(document_records, repeated_file_records)

        result = calculate_confidence_assessment(
            {"outcome": "Threat Detected", "risk_level": "Medium"},
            ["pipeline severity note must not count"],
            {
                "evidence_sources": ["document", "file"],
                "cross_evidence_matches": ["same excerpt matched by two analyzers"],
                "normalized_evidence": normalized,
            },
        )

        self.assertEqual(len(normalized), 4)
        self.assertEqual(result["criteria"]["direct_finding_count"], 4)
        self.assertEqual(result["criteria"]["independent_source_count"], 1)
        self.assertFalse(result["criteria"]["independent_cross_source_corroboration"])
        self.assertIn("unique normalized evidence ID", result["explanation"])
        self.assertIn("not independent corroboration", result["explanation"])

    def test_no_threat_without_measured_inspection_has_zero_confidence(self):
        result = calculate_confidence_assessment(
            {"outcome": "No Threat Detected", "risk_level": "Low"},
            [],
            {"evidence_sources": ["message", "file"], "cross_evidence_matches": []},
        )

        self.assertValidConfidence(result)
        self.assertEqual(result["display"], f'{result["score"]}%')
        self.assertIn("missed-threat rates", result["explanation"])
        self.assertEqual(result["score"], 0)
        self.assertNotIn("Insufficient evidence evidence-support rubric", result["explanation"])

    def test_model_only_threat_and_undetermined_results_have_conservative_scores(self):
        model_only = calculate_confidence_assessment(
            {"outcome": "Threat Detected"},
            [],
            {"evidence_sources": ["message", "url"], "cross_evidence_matches": ["Match"]},
        )
        undetermined = calculate_confidence_assessment(
            {"outcome": "Unable to Determine"},
            ["A signal exists but no final threat assessment is available."],
            {},
        )

        self.assertValidConfidence(model_only)
        self.assertIn("model's judgment alone", model_only["explanation"])
        self.assertValidConfidence(undetermined)

    def test_risk_label_alone_does_not_change_confidence(self):
        supporting_finding = ["Deterministic credential-request indicator."]
        cross = {"evidence_sources": ["message"], "cross_evidence_matches": []}
        medium = calculate_confidence_assessment(
            {"outcome": "Threat Detected", "risk_level": "Medium"},
            supporting_finding,
            cross,
        )
        critical = calculate_confidence_assessment(
            {"outcome": "Threat Detected", "risk_level": "Critical"},
            supporting_finding,
            cross,
        )

        self.assertEqual(medium, critical)
        self.assertValidConfidence(medium)


class ConfidencePolicyIntegrityTests(unittest.TestCase):
    @staticmethod
    def context():
        return {
            "analysis_status": "completed",
            "file_analysis": {"analysis_status": "completed", "category": "document",
                              "file_info": {"sha256": "a" * 64}, "extracted_text": "Send your password now."},
            "evidence": {"document_text": "Send your password now."},
            "llm_analysis": {"analysis_status": "complete", "model_verification_status": "verified",
                             "threat_category": "Phishing"},
            "consistency_check": {"is_consistent": True},
        }

    @staticmethod
    def record(identity="request", source="document", **extra):
        return {"id": identity, "source": source, "matched_evidence": "Send your password now.",
                "extraction_method": "document_text_rules", "rule_id": "credential_request",
                "source_location": "paragraph 1", "indicators": ["disclosure"], **extra}

    def score(self, context, records=None, assessment=None):
        return calculate_confidence_assessment(assessment or {"outcome": "Threat Detected"}, [], {
            "normalized_evidence": records if records is not None else [self.record()],
            "cross_evidence_matches": ["The request and linked address agree."],
        }, context)

    def test_one_attachment_and_its_embedded_url_are_one_source(self):
        context = self.context()
        records = [self.record(source="spreadsheet"),
                   self.record("account", provenance=[{"source": "file", "file_sha256": "a" * 64}]),
                   self.record("url", source="url", matched_evidence="https://example.com/login")]
        result = self.score(context, records)
        self.assertEqual(result["criteria"]["independent_source_count"], 1)
        self.assertFalse(result["criteria"]["independent_cross_source_corroboration"])
        self.assertEqual(result["components"]["weighted_points"]["independent_corroboration"], 0)

    def test_message_and_its_url_are_one_source_but_two_inputs_can_corroborate(self):
        context = self.context()
        context.pop("file_analysis")
        context["evidence"] = {"message_text": "Send your password to https://example.com/login"}
        records = [self.record(source="message"),
                   self.record("url", source="url", matched_evidence="https://example.com/login")]
        self.assertEqual(self.score(context, records)["criteria"]["independent_source_count"], 1)
        records.append(self.record("attachment", source="file", provenance=[{"file_sha256": "b" * 64}]))
        self.assertTrue(self.score(context, records)["criteria"]["independent_cross_source_corroboration"])

    def test_encrypted_office_and_opendocument_content_has_no_coverage(self):
        for scope, marker in (("security_analysis", {"encrypted": True}),
                              ("security_analysis", {"encrypted_members": ["content.xml"]}),
                              ("content_extraction_details", {"encrypted_members": ["content.xml"]})):
            context = self.context()
            context["file_analysis"].update(analysis_status="partial", **{scope: marker})
            result = self.score(context)
            self.assertLessEqual(result["score"], 15)
            self.assertEqual(result["components"]["modality_coverage"]["attachment"], 0)

    def test_streamed_byte_and_character_limits_reduce_measured_coverage(self):
        for details in ({"bytes_inspected": 1, "source_size_bytes": 1000},
                        {"bytes_inspected": 1, "omitted_bytes": 999},
                        {"inspected_characters": 1, "source_characters": 1000},
                        {"characters_inspected": 1, "uninspected_character_count": 999}):
            context = self.context()
            context["file_analysis"]["content_extraction_details"] = details
            result = self.score(context)
            self.assertEqual(result["components"]["modality_coverage"]["attachment"], .001)
            self.assertIn("inspection_incomplete", [cap["reason"] for cap in result["components"]["caps"]])

    def test_separate_extraction_records_retain_the_measured_byte_limit(self):
        context = self.context()
        context["file_analysis"]["content_extraction"] = {"bytes_inspected": 1, "source_size_bytes": 1000}
        context["file_analysis"]["content_extraction_details"] = {"status": "partial", "limitation": "Input byte limit"}
        self.assertEqual(self.score(context)["components"]["modality_coverage"]["attachment"], .001)

    def test_model_agreement_requires_an_observed_consistency_check(self):
        context = self.context()
        measured = self.score(context)
        context.pop("consistency_check")
        unmeasured = self.score(context)
        self.assertGreater(measured["components"]["weighted_points"]["model_agreement"], 0)
        self.assertEqual(unmeasured["components"]["weighted_points"]["model_agreement"], 0)
        self.assertLess(unmeasured["score"], measured["score"])

    def test_different_raw_threat_category_does_not_agree_with_aligned_final_category(self):
        context = self.context()
        matched = self.score(context)
        context["llm_analysis"]["model_threat_category"] = "Suspicious File"
        mismatched = self.score(context)
        self.assertFalse(mismatched["components"]["model_interpretation_agrees"])
        self.assertEqual(mismatched["components"]["weighted_points"]["model_agreement"], 0)
        self.assertEqual(matched["score"] - mismatched["score"], 10)
        self.assertEqual(context["llm_analysis"]["threat_category"], "Phishing")
        self.assertEqual(context["llm_analysis"]["model_threat_category"], "Suspicious File")

    def test_original_prediction_precedes_categories_rewritten_by_deterministic_rules(self):
        for original in ("No Threat Detected", "Suspicious File", "Unknown"):
            with self.subTest(original=original):
                context = self.context()
                context["llm_analysis"].update({
                    "model_threat_category": "Phishing",
                    "provisional_model_assessment": {
                        "source": "local_model_before_evidence_mapping",
                        "claims_status": "unverified_model_interpretation",
                        "threat_category": original,
                    },
                })
                result = self.score(context)
                self.assertFalse(result["components"]["model_interpretation_agrees"])
                self.assertEqual(result["components"]["weighted_points"]["model_agreement"], 0)

    def test_missing_raw_category_in_a_retained_prediction_does_not_use_aligned_fields(self):
        for prediction in ({}, None, {"threat_category": None}):
            with self.subTest(prediction=prediction):
                context = self.context()
                context["llm_analysis"]["provisional_model_assessment"] = prediction
                result = self.score(context)
                self.assertFalse(result["components"]["model_interpretation_agrees"])
                self.assertEqual(result["components"]["weighted_points"]["model_agreement"], 0)

    def test_matching_retained_prediction_preserves_clean_and_threat_agreement(self):
        for category, outcome in (("Phishing", "Threat Detected"),
                                  ("No Threat Detected", "No Threat Detected")):
            with self.subTest(category=category):
                context = self.context()
                context["llm_analysis"].update({
                    "threat_category": category,
                    "provisional_model_assessment": {"threat_category": category},
                })
                result = self.score(context, assessment={"outcome": outcome})
                self.assertTrue(result["components"]["model_interpretation_agrees"])
                self.assertEqual(result["components"]["weighted_points"]["model_agreement"], 10)

    def test_raw_prediction_without_an_established_final_category_has_no_agreement_credit(self):
        context = self.context()
        context["llm_analysis"]["model_threat_category"] = "Phishing"
        context["llm_analysis"].pop("threat_category")
        result = self.score(context)
        self.assertFalse(result["components"]["model_interpretation_agrees"])
        self.assertEqual(result["components"]["weighted_points"]["model_agreement"], 0)

    def test_matching_log_category_earns_agreement_but_another_hostile_category_does_not(self):
        assessment = {"outcome": "Threat Detected", "threat_category": "Suspicious Log Activity"}
        context = self.context()
        context["llm_analysis"]["threat_category"] = "Suspicious Log Activity"
        context["llm_analysis"]["provisional_model_assessment"] = {
            "threat_category": "Suspicious Log Activity",
        }
        matched = self.score(context, assessment=assessment)
        self.assertTrue(matched["components"]["model_interpretation_agrees"])
        self.assertEqual(matched["components"]["weighted_points"]["model_agreement"], 10)
        context["llm_analysis"]["provisional_model_assessment"]["threat_category"] = "Phishing"
        mismatched = self.score(context, assessment=assessment)
        self.assertFalse(mismatched["components"]["model_interpretation_agrees"])
        self.assertEqual(mismatched["components"]["weighted_points"]["model_agreement"], 0)
        self.assertEqual(assessment, {"outcome": "Threat Detected", "threat_category": "Suspicious Log Activity"})

    def test_assessment_final_category_precedes_stale_aligned_model_category(self):
        context = self.context()
        result = self.score(context, assessment={
            "outcome": "Threat Detected", "threat_category": "Suspicious Log Activity",
        })
        self.assertFalse(result["components"]["model_interpretation_agrees"])
        self.assertEqual(result["components"]["weighted_points"]["model_agreement"], 0)

    def test_completed_model_without_verification_cannot_add_agreement_credit(self):
        context = self.context()
        context["llm_analysis"].pop("model_verification_status")
        result = self.score(context)
        self.assertEqual(result["components"]["weighted_points"]["model_agreement"], 0)
        self.assertIn("model_verification_unavailable", [cap["reason"] for cap in result["components"]["caps"]])

    def test_malformed_legacy_metadata_does_not_abort_or_create_threat_support(self):
        from ai_engine.confidence import ensure_result_confidence
        for bad in (None, 1, "unknown", {"unexpected": True}):
            record = self.record(kind="security_log_indicator", provenance=bad, recorded_severity=bad,
                                 source_events=bad, observation_scopes=bad, reported_context=bad)
            result = {"threat_assessment": {"outcome": "Unable to Determine"},
                      "cross_verification": {"normalized_evidence": [record, record]}}
            ensure_result_confidence(result, historical=True)
            self.assertIs(type(result["confidence_score"]), int)
            self.assertEqual(result["confidence_assessment"]["criteria"]["threat_supporting_finding_count"], 0)
            self.assertEqual(record["provenance"], bad)


if __name__ == "__main__":
    unittest.main()
