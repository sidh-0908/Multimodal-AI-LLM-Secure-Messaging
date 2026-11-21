"""Real bounded archive member extraction, static dispatch and recursion.

The RAR fixtures below are genuine RAR4 containers using the documented stored
method. They have valid header and file CRCs and are read by the production RAR
reader; ZIP files renamed to .rar are never used as an extraction substitute.
"""
from __future__ import annotations

import importlib.util
import io
from pathlib import Path
import stat
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

from ai_engine import file_analyzer


def _rar_header(block_type: int, flags: int, body: bytes = b"") -> bytes:
    raw = struct.pack("<BHH", block_type, flags, len(body) + 7) + body
    return struct.pack("<H", zlib.crc32(raw) & 0xFFFF) + raw


def write_stored_rar(path: Path, entries, *, solid=False) -> Path:
    """Write valid harmless RAR4 entries: (name, bytes[, Unix mode])."""
    chunks = [b"Rar!\x1a\x07\x00", _rar_header(0x73, 0x0008 if solid else 0, b"\x00" * 6)]
    for entry in entries:
        name, data = entry[:2]
        mode = entry[2] if len(entry) > 2 else stat.S_IFREG | 0o644
        name_bytes = name.encode("utf-8")
        flags = 0x8000 | 0x0200  # packed-size field, UTF-8 filename
        if stat.S_ISDIR(mode):
            flags |= 0x00E0
        body = struct.pack(
            "<IIBIIBBHI", len(data), len(data), 3,
            zlib.crc32(data) & 0xFFFFFFFF, 0x58210000, 20, 0x30,
            len(name_bytes), mode,
        ) + name_bytes
        chunks.extend((_rar_header(0x74, flags, body), data))
    chunks.append(_rar_header(0x7B, 0))
    path.write_bytes(b"".join(chunks))
    return path


def make_pdf(text: str) -> bytes:
    import pymupdf
    document = pymupdf.open()
    try:
        document.new_page().insert_text((72, 72), text)
        return document.tobytes()
    finally:
        document.close()


def make_docx(text: str) -> bytes:
    from docx import Document
    result = io.BytesIO()
    document = Document()
    document.add_paragraph(text)
    document.save(result)
    return result.getvalue()


def rar_reader_available() -> bool:
    # These fixtures use the stored method, which rarfile reads directly.
    return bool(importlib.util.find_spec("rarfile"))


class ArchiveContentExtractionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="securechat-real-archive-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def archive(self, extension: str, entries, *, password=None) -> Path:
        path = self.root / f"bundle.{extension}"
        if extension == "rar":
            if not rar_reader_available():
                self.skipTest("RAR parser and an extraction backend are required")
            return write_stored_rar(path, entries)
        if extension == "7z":
            if not importlib.util.find_spec("py7zr"):
                self.skipTest("py7zr is required")
            import py7zr
            with py7zr.SevenZipFile(path, "w", password=password) as archive:
                for name, data, *_mode in entries:
                    archive.writestr(data, name)
        elif extension == "zip":
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for name, data, *_mode in entries:
                    archive.writestr(name, data)
        else:
            mode = "w:gz" if extension in {"tar.gz", "tgz"} else "w"
            with tarfile.open(path, mode) as archive:
                for name, data, *_mode in entries:
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
        return path

    def inspect(self, path: Path):
        original = path.read_bytes()
        result = file_analyzer.analyze_file(str(path))
        self.assertTrue(result["success"], result)
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(result["execution_performed"])
        self.assertEqual(result["category"], "archive")
        return result

    def assert_pdf_member(self, result, marker="PDF extraction marker"):
        security = result["security_analysis"]
        self.assertEqual(security["members_failed_count"], 0, security)
        member = next(item for item in security["members_analyzed"]
                      if item.get("category") == "pdf")
        self.assertGreater(member["inspected_bytes"], 0)
        self.assertEqual(member["file_info"]["detected_type"], "PDF document")
        self.assertIn(marker, result["extracted_text"])
        self.assertGreater(security["total_uncompressed_bytes_inspected"], 0)
        self.assertNotEqual(security.get("content_inspection"), "metadata_only")
        return member

    def test_pdf_contents_are_extracted_in_all_supported_archive_formats(self):
        pdf = make_pdf("PDF extraction marker https://example.invalid/document")
        for extension in ("zip", "rar", "7z", "tar", "tar.gz", "tgz"):
            with self.subTest(format=extension):
                result = self.inspect(self.archive(extension, [("docs/page.pdf", pdf)]))
                member = self.assert_pdf_member(result)
                self.assertEqual(member["filename"], "docs/page.pdf")
                self.assertIn("https://example.invalid/document", result["extracted_text"])

    def test_multiple_rar_documents_use_the_existing_pdf_and_docx_analyzers(self):
        path = self.archive("rar", [("review.pdf", make_pdf("PDF extraction marker")),
                                    ("docs/meeting.docx", make_docx("DOCX extraction marker")),
                                    ("notes.txt", b"Plain text extraction marker")])
        result = self.inspect(path)
        self.assert_pdf_member(result)
        self.assertIn("DOCX extraction marker", result["extracted_text"])
        self.assertIn("Plain text extraction marker", result["extracted_text"])
        self.assertEqual({m.get("category") for m in result["security_analysis"]["members_analyzed"]},
                         {"pdf", "document"})
        self.assertEqual(result["security_analysis"]["members_incomplete_count"], 0)

    def test_multiple_7z_documents_use_the_existing_pdf_and_docx_analyzers(self):
        path = self.archive("7z", [("review.pdf", make_pdf("PDF extraction marker")),
                                   ("docs/meeting.docx", make_docx("DOCX extraction marker")),
                                   ("notes.txt", b"Plain text extraction marker")])
        result = self.inspect(path)
        self.assert_pdf_member(result)
        self.assertIn("DOCX extraction marker", result["extracted_text"])
        self.assertIn("Plain text extraction marker", result["extracted_text"])
        self.assertEqual(result["security_analysis"]["members_incomplete_count"], 0)

    def test_nested_zip_inside_rar_retains_recursive_child_analysis(self):
        inner = self.root / "inner.zip"
        with zipfile.ZipFile(inner, "w") as archive:
            archive.writestr("docs/page.pdf", make_pdf("Nested PDF extraction marker"))
        result = self.inspect(self.archive("rar", [("nested/inner.zip", inner.read_bytes())]))
        nested = result["security_analysis"]["members_analyzed"][0]
        self.assertEqual(nested["category"], "archive")
        child = nested["security_analysis"]["members_analyzed"][0]
        self.assertEqual(child["category"], "pdf")
        self.assertGreater(child["inspected_bytes"], 0)
        self.assertIn("Nested PDF extraction marker", result["extracted_text"])

    def test_nested_suspicious_document_reaches_parent_with_its_member_path(self):
        inner = self.root / "suspicious.zip"
        with zipfile.ZipFile(inner, "w") as archive:
            archive.writestr("docs/request.txt", (
                "Harmless static regression fixture: password collect and send to "
                "http://192.0.2.44/verify. This content is never executed or contacted."))
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                result = self.inspect(self.archive(extension, [("nested/suspicious.zip", inner.read_bytes())]))
                security = result["security_analysis"]
                nested = security["members_analyzed"][0]
                child = nested["security_analysis"]["members_analyzed"][0]
                self.assertTrue(child["security_analysis"]["suspicious"])
                self.assertTrue(security["suspicious"])
                self.assertTrue(any("nested/suspicious.zip" in str(item) and "request.txt" in str(item)
                                    for item in security["suspicious_indicators"]))

    def test_unsupported_member_is_explicit_and_prevents_complete_coverage(self):
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                result = self.inspect(self.archive(extension, [("normal.txt", b"Routine meeting notes."),
                                                               ("opaque.unknownext", b"\x00" * 32)]))
                security = result["security_analysis"]
                self.assertEqual(result["analysis_status"], "partial")
                self.assertEqual(security["members_unsupported_count"], 1)
                self.assertEqual(security["members_incomplete_count"], 1)
                self.assertGreater(security["members_inspected_count"], 0)

    def test_encrypted_7z_does_not_decompress_or_guess_safe_content(self):
        result = self.inspect(self.archive("7z", [("private.txt", b"Synthetic protected content.")],
                                           password="synthetic-test-only"))
        security = result["security_analysis"]
        self.assertEqual(result["analysis_status"], "partial")
        self.assertTrue(security["container_password_required"])
        self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)
        self.assertEqual(security["members_inspected_count"], 0)
        self.assertTrue(any("password" in str(item).lower() for item in security["limitations"]))

    def test_corrupt_rar_and_7z_are_incomplete_without_successful_members(self):
        for extension, signature in (("rar", b"Rar!\x1a\x07\x00"), ("7z", b"7z\xbc\xaf\x27\x1c")):
            with self.subTest(format=extension):
                path = self.root / f"broken.{extension}"
                path.write_bytes(signature + b"truncated invalid header")
                result = self.inspect(path)
                security = result["security_analysis"]
                self.assertNotEqual(result["analysis_status"], "analyzed")
                self.assertEqual(security["members_inspected_count"], 0)
                self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)
                self.assertTrue(security.get("error") or security.get("limitations"))

    def test_empty_rar_and_7z_report_structure_without_invented_content(self):
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                result = self.inspect(self.archive(extension, []))
                security = result["security_analysis"]
                self.assertTrue(security["member_count_known"])
                self.assertEqual(security["archive_entry_count"], 0)
                self.assertEqual(security["content_inspection"], "structure_only_no_regular_files")
                self.assertEqual(security["members_analyzed"], [])
                self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)

    def test_path_traversal_and_absolute_names_are_rejected_before_member_inspection(self):
        entries = [("../outside.txt", b"Unsafe traversal marker"),
                   ("/absolute.txt", b"Unsafe absolute marker"),
                   ("C:/drive.txt", b"Unsafe drive marker"),
                   ("good.txt", b"Harmless regular member.")]
        for extension in ("zip", "rar", "tar"):
            with self.subTest(format=extension):
                result = self.inspect(self.archive(extension, entries))
                security = result["security_analysis"]
                self.assertEqual(result["analysis_status"], "partial")
                unsafe = [m for m in security["members_analyzed"] if m["filename"] != "good.txt"]
                self.assertTrue(all(not m.get("inspected_bytes", 0) for m in unsafe))
                self.assertNotIn("Unsafe traversal marker", result["extracted_text"])
                self.assertNotIn("Unsafe absolute marker", result["extracted_text"])
                self.assertNotIn("Unsafe drive marker", result["extracted_text"])
                self.assertIn("Harmless regular member", result["extracted_text"])
                self.assertFalse((self.root.parent / "outside.txt").exists())

    def test_oversized_members_retain_bounded_prefix_and_partial_accounting(self):
        payload = b"Routine archive member text.\n" * 200
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                path = self.archive(extension, [("large.txt", payload)])
                with patch.object(file_analyzer, "MAX_ARCHIVE_MEMBER_BYTES", 1024):
                    result = self.inspect(path)
                security = result["security_analysis"]
                member = security["members_analyzed"][0]
                self.assertEqual(result["analysis_status"], "partial")
                self.assertGreater(member.get("inspected_bytes", 0), 0)
                self.assertLessEqual(member.get("inspected_bytes", 0), 1024)
                self.assertEqual(member["size_bytes"], len(payload))
                self.assertEqual(security["members_incomplete_count"], 1)
                self.assertEqual(security["members_inspected_count"], 0)

    def test_rar_symlink_is_not_followed_or_analyzed_as_a_regular_file(self):
        path = self.archive("rar", [("external.txt", b"../outside.txt", stat.S_IFLNK | 0o777),
                                    ("good.txt", b"Regular static member.")])
        result = self.inspect(path)
        security = result["security_analysis"]
        link = security["members_analyzed"][0]
        self.assertEqual(result["analysis_status"], "partial")
        self.assertEqual(link.get("inspected_bytes", 0), 0)
        self.assertNotEqual(link["analysis_status"], "analyzed")
        self.assertNotIn("../outside.txt", result["extracted_text"])
        self.assertIn("Regular static member", result["extracted_text"])

    def test_solid_rar_stays_partial_without_starting_an_unbounded_decoder(self):
        if not rar_reader_available():
            self.skipTest("rarfile is required")
        path = write_stored_rar(self.root / "solid.rar", [("notes.txt", b"Uninspected solid member.")], solid=True)
        with patch.object(file_analyzer, "run_archive_worker", wraps=file_analyzer.run_archive_worker) as worker:
            result = self.inspect(path)
        self.assertEqual([call.args[0]["action"] for call in worker.call_args_list], ["metadata"])
        security = result["security_analysis"]
        self.assertEqual(result["analysis_status"], "partial")
        self.assertEqual(security["members_unsupported_count"], 1)
        self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)
        self.assertTrue(any("Solid RAR" in item for item in security["limitations"]))

    def test_rar_special_file_is_not_extracted_as_regular_content(self):
        if not rar_reader_available():
            self.skipTest("rarfile is required")
        path = write_stored_rar(self.root / "special.rar", [("pipe.txt", b"Uninspected special member.", stat.S_IFIFO | 0o644)])
        result = self.inspect(path)
        self.assertEqual(result["analysis_status"], "partial")
        self.assertEqual(result["security_analysis"]["total_uncompressed_bytes_inspected"], 0)
        self.assertEqual(result["extracted_text"], "")

    def test_decoder_timeout_keeps_expansion_unknown_and_blocks_further_expansion(self):
        path = self.archive("7z", [("notes.txt", b"Static fixture.")])
        real_worker = file_analyzer.run_archive_worker

        def worker(request, destination, timeout):
            if request["action"] == "extract":
                raise file_analyzer.ArchiveExtractionTimeout("Archive decoder exceeded its extraction time limit.")
            return real_worker(request, destination, timeout)

        shared = {"members_attempted": 0, "uncompressed_bytes_inspected": 0, "uncompressed_bytes_expanded": 0}
        token = file_analyzer._ACTIVE_ARCHIVE_SCAN_BUDGET.set(shared)
        try:
            with patch.object(file_analyzer, "run_archive_worker", side_effect=worker):
                result = self.inspect(path)
            self.assertEqual(file_analyzer._archive_remaining_bytes(), 0)
        finally:
            file_analyzer._ACTIVE_ARCHIVE_SCAN_BUDGET.reset(token)
        security = result["security_analysis"]
        self.assertEqual(result["analysis_status"], "partial")
        self.assertTrue(security["deadline_reached"])
        self.assertIsNone(security["total_expanded_bytes"])
        self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)

    def test_shared_member_limit_applies_across_rar_or_7z_and_nested_zip(self):
        inner = self.root / "limited.zip"
        with zipfile.ZipFile(inner, "w") as archive:
            archive.writestr("payload.txt", "Nested content must remain uninspected.")
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                path = self.archive(extension, [("nested.zip", inner.read_bytes())])
                with patch.object(file_analyzer, "MAX_ARCHIVE_DEEP_ANALYSIS_MEMBERS", 1):
                    result = self.inspect(path)
                self.assertEqual(result["analysis_status"], "partial")
                nested = result["security_analysis"]["members_analyzed"][0]
                self.assertEqual(nested["security_analysis"]["members_skipped_count"], 1)
                self.assertNotIn("Nested content must remain uninspected", result["extracted_text"])

    def test_shared_expanded_byte_limit_covers_rar_and_7z_member_data(self):
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                path = self.archive(extension, [("first.txt", b"Routine text first. " * 30),
                                                ("second.txt", b"Routine text second. " * 30)])
                with patch.object(file_analyzer, "MAX_ARCHIVE_TOTAL_BYTES", 128):
                    result = self.inspect(path)
                security = result["security_analysis"]
                self.assertEqual(result["analysis_status"], "partial")
                self.assertLessEqual(security["recursive_archive_accounting"][
                    "uncompressed_bytes_inspected_including_nested_containers"], 128)
                self.assertGreaterEqual(security["members_incomplete_count"], 1)

    def test_signature_dispatch_identifies_pdf_under_non_pdf_member_extension(self):
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                result = self.inspect(self.archive(extension, [("misnamed.bin", make_pdf("PDF extraction marker"))]))
                member = self.assert_pdf_member(result)
                self.assertEqual(member["filename"], "misnamed.bin")

    def test_recursive_depth_limit_applies_before_nested_archive_contents(self):
        inner = self.root / "deeper.zip"
        with zipfile.ZipFile(inner, "w") as archive:
            archive.writestr("deep.txt", "Deeper marker must not be inspected.")
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                path = self.archive(extension, [("deeper.zip", inner.read_bytes())])
                with patch.object(file_analyzer, "MAX_ARCHIVE_DEPTH", 1):
                    result = self.inspect(path)
                self.assertEqual(result["analysis_status"], "partial")
                self.assertNotIn("Deeper marker must not be inspected", result["extracted_text"])
                nested = result["security_analysis"]["members_analyzed"][0]
                self.assertTrue(any("depth" in str(item).lower()
                                    for item in nested["security_analysis"]["limitations"]))

    def test_member_enumeration_limit_prevents_false_complete_coverage(self):
        for extension in ("rar", "7z"):
            with self.subTest(format=extension):
                path = self.archive(extension, [("one.txt", b"First regular member."),
                                                ("two.txt", b"Second regular member.")])
                with patch.object(file_analyzer, "MAX_ARCHIVE_MEMBERS", 1):
                    result = self.inspect(path)
                security = result["security_analysis"]
                self.assertEqual(result["analysis_status"], "partial")
                self.assertLessEqual(len(security["members_analyzed"]), 1)
                self.assertGreater(security["members_incomplete_count"], 0)

    def test_expired_extraction_deadline_stays_partial_with_zero_inspected_members(self):
        for extension, detected_type in (("rar", "RAR archive"), ("7z", "7-Zip archive")):
            with self.subTest(format=extension):
                path = self.archive(extension, [("notes.txt", b"Must not be inspected after deadline.")])
                with patch.object(file_analyzer, "check_file_processing_deadline",
                                  side_effect=file_analyzer.FileProcessingTimeLimit("analysis deadline expired")):
                    security = file_analyzer.analyze_content_archive(str(path), detected_type)
                self.assertEqual(security["analysis_status"], "partial")
                self.assertEqual(security["members_inspected_count"], 0)
                self.assertEqual(security["total_uncompressed_bytes_inspected"], 0)
                self.assertTrue(security.get("deadline_reached"))

    def test_rar4_fixture_is_valid_in_independent_library_reader(self):
        if not importlib.util.find_spec("rarfile"):
            self.skipTest("rarfile is required")
        import rarfile
        path = write_stored_rar(self.root / "proof.rar", [("docs/test.txt", b"Genuine RAR stored bytes.")])
        with rarfile.RarFile(path) as archive:
            self.assertEqual(archive.namelist(), ["docs/test.txt"])
            self.assertEqual(archive.read("docs/test.txt"), b"Genuine RAR stored bytes.")


if __name__ == "__main__":
    unittest.main()
