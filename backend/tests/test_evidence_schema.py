import unittest

from ai_engine.evidence_schema import merge_evidence_records, normalize_evidence_records


class EvidenceSchemaTests(unittest.TestCase):
    def test_finding_ids_are_stable_and_have_non_sensitive_provenance(self):
        finding = {
            "indicator_type": "encoded_command_with_interpreter",
            "matched_evidence": "Observed encoded command in a script interpreter.",
            "source": "extracted_document_text",
            "observation_scope": "reported_in_document_text",
            "independent_observation": False,
        }
        file_info = {
            "filename": "incident.rtf",
            "sha256": "a" * 64,
            "path": "C:/private/server/upload/incident.rtf",
        }
        first = normalize_evidence_records([finding], file_info=file_info)[0]
        second = normalize_evidence_records([finding], file_info=file_info)[0]

        self.assertEqual(first["id"], second["id"])
        self.assertEqual(first["source"], "extracted_document_text")
        self.assertEqual(first["extraction_method"], "document_text_extractor")
        self.assertEqual(first["provenance"][0]["file_name"], "incident.rtf")
        self.assertEqual(first["provenance"][0]["file_sha256"], "a" * 64)
        self.assertEqual(first["observation_scope"], "reported_in_document_text")
        self.assertFalse(first["independent_observation"])
        self.assertNotIn("path", str(first))
        self.assertNotIn("private/server/upload", str(first))

    def test_duplicate_evidence_merges_provenance_without_creating_a_second_finding(self):
        evidence = "Account restricted unless verified today."
        document = normalize_evidence_records([{
            "kind": "account_restriction",
            "text": evidence,
            "source": "document",
        }], file_info={"sha256": "b" * 64})
        rule = normalize_evidence_records([{
            "kind": "account_restriction",
            "matched_evidence": evidence,
            "source": "document",
            "extraction_method": "document_lure_rule",
        }], file_info={"sha256": "b" * 64})

        merged = merge_evidence_records(document, rule)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["id"], document[0]["id"])
        self.assertEqual(len(merged[0]["provenance"]), 2)

    def test_duplicate_finding_preserves_distinct_source_provenance_and_scope(self):
        evidence = "The same source sentence appears in both analyzer outputs."
        document = normalize_evidence_records([{
            "kind": "reported_activity",
            "matched_evidence": evidence,
            "source": "document",
            "observation_scope": "reported_in_document_text",
            "independent_observation": False,
        }], file_info={"sha256": "e" * 64})
        file_scan = normalize_evidence_records([{
            "kind": "reported_activity",
            "matched_evidence": evidence,
            "source": "file",
            "observation_scope": "reported_in_document_text",
            "independent_observation": False,
        }], file_info={"sha256": "e" * 64})

        merged = merge_evidence_records(document, file_scan)

        self.assertEqual(len(merged), 1)
        self.assertEqual(len(merged[0]["provenance"]), 2)
        self.assertEqual(merged[0]["observation_scopes"], ["reported_in_document_text"])
        self.assertFalse(merged[0]["independent_observation"])

    def test_file_content_changes_change_finding_identity(self):
        finding = {"kind": "credential_request", "text": "Provide your password."}
        first = normalize_evidence_records([finding], file_info={"sha256": "c" * 64})[0]
        second = normalize_evidence_records([finding], file_info={"sha256": "d" * 64})[0]
        self.assertNotEqual(first["id"], second["id"])

    def test_repeated_source_excerpt_retains_each_location_without_inflating_findings(self):
        finding = {"indicator": "dynamic execution", "matched_evidence": "eval(",
                   "source_line_start": 2, "source_line_end": 2,
                   "source_char_start": 14, "source_char_end": 19,
                   "line_numbers": [2], "source_char_offsets": [14]}
        repeated = {**finding, "source_line_start": 8, "source_line_end": 8,
                    "source_char_start": 90, "source_char_end": 95,
                    "line_numbers": [8], "source_char_offsets": [90]}
        records = normalize_evidence_records([finding, repeated], source="file",
                                            file_info={"sha256": "f" * 64})
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["matched_evidence"], "eval(")
        self.assertEqual([item["source_lines"] for item in records[0]["provenance"]], [[2], [8]])
        self.assertEqual([item["source_char_start"] for item in records[0]["provenance"]], [14, 90])
        self.assertNotIn("source_char_start", records[0])

    def test_invalid_source_coordinates_cannot_become_validated_locations(self):
        finding = {"matched_evidence": "Source excerpt", "source_line_start": True,
                   "source_line_end": -1, "source_char_start": 3.5, "source_char_end": "10",
                   "line_numbers": [True, -1, 0, 2.5, "7"], "source_char_offsets": [-1, False]}
        record = normalize_evidence_records([finding], source="file")[0]
        self.assertEqual(record["provenance"], [{"source": "file", "extraction_method": "static_file_analyzer"}])

    def test_source_coordinate_lists_are_bounded_and_reversed_ranges_are_rejected(self):
        finding = {"matched_evidence": "Source excerpt", "source_line_start": 9,
                   "source_line_end": 3, "source_char_start": 100, "source_char_end": 5,
                   "line_numbers": list(range(1, 1000))}
        provenance = normalize_evidence_records([finding], source="file")[0]["provenance"][0]
        self.assertEqual(provenance["source_lines"], list(range(1, 26)))
        self.assertEqual(provenance["source_char_start"], 100)
        self.assertNotIn("source_line_end", provenance)
        self.assertNotIn("source_char_end", provenance)


if __name__ == "__main__":
    unittest.main()
