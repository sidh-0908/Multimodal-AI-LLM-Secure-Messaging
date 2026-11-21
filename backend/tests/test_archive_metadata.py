"""Real metadata parsing stays distinct from archive content inspection."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ai_engine import file_analyzer
from ai_engine.file_analyzer import analyze_file, analyze_metadata_only_archive


class ArchiveMetadataTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="securechat-archive-metadata-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    @unittest.skipUnless(importlib.util.find_spec("py7zr"), "Optional py7zr parser is not installed")
    def test_real_7z_metadata_preserves_names_and_sizes_without_content_extraction(self):
        import py7zr

        path = self.root / "metadata.7z"
        long_name = "quarterly_security_review_" + "extended_segment_" * 8 + ".txt"
        contents = {"balanced_urls.csv": b"url,label\nhttps://example.com,benign\n", long_name: b"Review notes."}
        with py7zr.SevenZipFile(path, "w") as archive:
            for name, data in contents.items():
                archive.writestr(data, name)
        original = path.read_bytes()
        with (
            patch.object(py7zr.SevenZipFile, "extract", side_effect=AssertionError("Unexpected member extraction")),
            patch.object(py7zr.SevenZipFile, "extractall", side_effect=AssertionError("Unexpected member extraction")),
        ):
            security = analyze_metadata_only_archive(str(path), "7-Zip archive")
        self.assertEqual(security["analysis_status"], "partial")
        self.assertEqual(security["content_inspection"], "metadata_only")
        self.assertTrue(security["member_count_known"])
        self.assertEqual(security["archive_accounting"]["discovered_members"], 2)
        self.assertEqual(security["archive_accounting"]["unsupported"], 2)
        self.assertEqual(security["members_failed_count"], 0)
        self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)
        self.assertEqual(security["total_uncompressed_bytes_available"], sum(map(len, contents.values())))
        self.assertEqual({item["filename"] for item in security["members_analyzed"]}, set(contents))
        self.assertFalse(security["suspicious"])
        self.assertFalse(security["execution_performed"])
        self.assertFalse(security.get("extracted_text"))
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(security["container_password_required"])
        self.assertTrue(security["member_encryption_status_known"])

    @unittest.skipUnless(importlib.util.find_spec("py7zr"), "Optional py7zr parser is not installed")
    def test_real_password_protected_7z_discloses_container_encryption_without_guessing_members(self):
        import py7zr

        for encrypted_header in (False, True):
            with self.subTest(encrypted_header=encrypted_header):
                path = self.root / f"protected-{encrypted_header}.7z"
                with py7zr.SevenZipFile(path, "w", password="synthetic-test-password",
                                       header_encryption=encrypted_header) as archive:
                    archive.writestr(b"Synthetic archive metadata test.", "member.txt")
                original = path.read_bytes()
                # Optional parsers execute in a child process. Observe the real
                # worker boundary so this assertion also covers that process.
                with patch.object(file_analyzer, "run_archive_worker",
                                  wraps=file_analyzer.run_archive_worker) as worker:
                    result = analyze_file(str(path))
                self.assertEqual(worker.call_count, 1)
                self.assertEqual(worker.call_args.args[0]["action"], "metadata")
                security = result["security_analysis"]
                self.assertEqual(result["analysis_status"], "partial")
                self.assertEqual(security["content_inspection"], "recursive_static")
                self.assertTrue(security["container_password_required"])
                self.assertFalse(security["member_encryption_status_known"])
                self.assertIsNone(security["members_encrypted_count"])
                self.assertIsNone(security["archive_accounting"]["encrypted"])
                self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)
                self.assertRegex(" ".join(security["limitations"]), r"requires? a password")
                self.assertFalse(security["suspicious"])
                self.assertEqual(path.read_bytes(), original)
                if encrypted_header:
                    self.assertFalse(security["member_count_known"])
                    self.assertIsNone(security["archive_accounting"]["discovered_members"])
                    self.assertEqual(security["members_analyzed"], [])
                else:
                    self.assertTrue(security["member_count_known"])
                    self.assertEqual(security["archive_accounting"]["unsupported"], 0)
                    self.assertEqual(security["members_analyzed"][0]["encryption_status"], "unknown")
                    self.assertIn("Encrypted-member count unknown", security["message"])

    def test_missing_7z_parser_keeps_member_count_unknown_and_coverage_incomplete(self):
        path = self.root / "metadata.7z"
        path.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"unreadable without parser")
        # Patching this process's sys.modules would not reach the decoder.
        with patch.object(file_analyzer, "run_archive_worker", return_value={
            "unavailable": True,
            "error": "Optional archive parser is not installed: py7zr",
        }) as worker:
            result = analyze_file(str(path))
        self.assertEqual(worker.call_count, 1)
        self.assertEqual(worker.call_args.args[0]["action"], "metadata")
        security = result["security_analysis"]
        self.assertEqual(result["analysis_status"], "partial")
        self.assertFalse(security["member_count_known"])
        self.assertIsNone(security["archive_accounting"]["discovered_members"])
        self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)
        self.assertIn("parser is not installed", security["message"])
        self.assertFalse(security["suspicious"])

    def check_original(self, name, expected_members):
        source = Path(os.environ["SECURECHAT_ARCHIVE_FIXTURE_DIR"], name)
        self.assertTrue(source.is_file())
        detected_type = "RAR archive" if source.suffix.lower() == ".rar" else "7-Zip archive"
        security = analyze_metadata_only_archive(str(source), detected_type)
        self.assertEqual(security["analysis_status"], "partial")
        self.assertEqual(security["content_inspection"], "metadata_only")
        self.assertTrue(security["member_count_known"])
        self.assertEqual(security["member_count"], expected_members)
        self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)
        self.assertGreater(security["total_uncompressed_bytes_available"], 0)
        self.assertEqual(security["members_failed_count"], 0)
        self.assertNotIn("error", security)

    @unittest.skipUnless(os.getenv("SECURECHAT_ARCHIVE_FIXTURE_DIR"), "Original archives are optional local fixtures")
    def test_original_rar_metadata(self):
        self.check_original("1561440539.rar", 1)

    @unittest.skipUnless(os.getenv("SECURECHAT_ARCHIVE_FIXTURE_DIR"), "Original archives are optional local fixtures")
    def test_original_7z_metadata(self):
        self.check_original("balanced_urls.7z", 2)


if __name__ == "__main__":
    unittest.main()
