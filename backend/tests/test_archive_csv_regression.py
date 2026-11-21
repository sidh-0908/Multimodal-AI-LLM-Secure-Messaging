"""CSV archive members retain static findings without parser errors or invented matches."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from ai_engine import file_analyzer


class ArchiveCsvRegressionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-archive-csv-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def archive(self, content):
        path = self.root / "sample.zip"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("samples.csv", content)
        return path

    def test_url_dataset_retains_structured_static_matches_directly_and_in_zip(self):
        for newline in ("\n", "\r\n"):
            with self.subTest(newline=repr(newline)):
                content = newline.join((
                    "url,notes",
                    'https://example.invalid/help,"powershell.exe -EncodedCommand AA=="',
                    "",
                ))
                direct_path = self.root / "samples.csv"
                # Both paths must inspect identical bytes: Windows write_text
                # newline translation would otherwise shift source coordinates.
                direct_path.write_bytes(content.encode("utf-8"))
                direct = file_analyzer.analyze_file(str(direct_path))
                self.assertNotIn("error", direct)
                self.assertEqual(direct["analysis_status"], "analyzed")
                findings = direct["security_analysis"]["suspicious_indicators"]
                match = next(item for item in findings if isinstance(item, dict)
                             and item["indicator"] == "dangerous script or administrative command")
                self.assertEqual(match["occurrences"], 1)
                self.assertEqual(match["line_numbers"], [2])
                self.assertEqual(match["source_char_start"], content.index("powershell.exe"))
                self.assertEqual(content[match["source_char_start"]:match["source_char_end"]],
                                 match["matched_evidence"])
                self.assertEqual(direct["security_analysis"]["dataset_summary"]["url_values_analyzed"], 1)
                self.assertTrue(any(reference["file_name"] == "samples.csv"
                                    for item in direct["normalized_findings"]
                                    for reference in item["provenance"]))

                archive = file_analyzer.analyze_file(str(self.archive(content)))
                security = archive["security_analysis"]
                self.assertNotIn("error", archive)
                self.assertEqual(security["archive_accounting"]["failed"], 0)
                member = security["members_analyzed"][0]
                self.assertNotIn("error", member)
                self.assertIn(match, member["security_analysis"]["suspicious_indicators"])
                self.assertTrue(security["suspicious"])

    def test_large_benign_url_dataset_has_no_zero_occurrence_findings(self):
        content = "url,label\n" + "https://example.invalid/help,legitimate\n" * 9_000
        self.assertGreater(len(content), file_analyzer.MAX_TEXT_IN_MEMORY_CHARS)
        result = file_analyzer.analyze_file(str(self.archive(content)))
        security = result["security_analysis"]
        self.assertNotIn("error", result)
        self.assertEqual(security["archive_accounting"]["failed"], 0)
        self.assertEqual(security["archive_accounting"]["fully_inspected"], 1)
        member = security["members_analyzed"][0]
        self.assertNotIn("error", member)
        self.assertEqual(member["analysis_status"], "analyzed")
        self.assertEqual(member["security_analysis"]["suspicious_indicators"], [])
        self.assertFalse(member["security_analysis"]["suspicious"])
        self.assertEqual(member["security_analysis"]["dataset_summary"]["rows_processed"], 9_000)
        self.assertFalse(security["suspicious"])

    def test_truncated_csv_member_is_partial_without_a_failed_static_scan(self):
        content = (
            "url,notes\n"
            'https://example.invalid/help,"powershell.exe -EncodedCommand AA=="\n'
            + "https://example.invalid/help,routine maintenance\n" * 300
        )
        path = self.archive(content)
        with patch.object(file_analyzer, "MAX_ARCHIVE_MEMBER_BYTES", 8_192):
            result = file_analyzer.analyze_file(str(path))
        security = result["security_analysis"]
        self.assertEqual(result["analysis_status"], "partial")
        self.assertEqual(security["archive_accounting"]["failed"], 0)
        self.assertEqual(security["archive_accounting"]["partially_inspected"], 1)
        member = security["members_analyzed"][0]
        self.assertNotIn("error", member)
        self.assertEqual(member["analysis_status"], "partial")
        self.assertEqual(member["inspected_bytes"], 8_192)
        self.assertEqual(member["size_bytes"], len(content.encode("utf-8")))
        self.assertTrue(any(isinstance(item, dict) and item.get("occurrences", 0) > 0
                            for item in member["security_analysis"]["suspicious_indicators"]))


if __name__ == "__main__":
    unittest.main()
