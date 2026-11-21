"""DOCX MIME metadata follows validated package structure rather than ZIP magic."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from docx import Document

from ai_engine import file_analyzer


DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


class DocumentMimeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="securechat-document-mime-")
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name, "notice.docx")
        document = Document()
        document.add_paragraph("Routine library opening hours.")
        document.save(self.path)
        with zipfile.ZipFile(self.path) as archive:
            self.members = {item.filename: archive.read(item) for item in archive.infolist()}

    def rewrite(self, members):
        with zipfile.ZipFile(self.path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, payload in members.items():
                archive.writestr(name, payload)

    def test_valid_docx_retains_zip_signature_and_uses_document_effective_mime(self):
        info = file_analyzer.get_basic_file_info(str(self.path))
        self.assertEqual(info["detected_type"], "ZIP container")
        self.assertEqual(info["detected_mime_type"], "application/zip")
        self.assertEqual(info["mime_type"], DOCX_MIME)
        self.assertEqual(info["package_mime_type"], DOCX_MIME)
        self.assertFalse(info["mime_mismatch"])
        self.assertFalse(info["declared_mime_mismatch"])

    def test_arbitrary_or_malformed_zip_named_docx_retains_container_mime(self):
        variants = [
            {"notice.txt": b"An arbitrary ZIP is not a Word document."},
            {name: payload for name, payload in self.members.items() if name != "word/document.xml"},
            {**self.members, "[Content_Types].xml": b"<Types/>"},
            {**self.members, "_rels/.rels": self.members["_rels/.rels"].replace(b'word/document.xml', b'https://example.com/document.xml')},
            {**self.members, "[Content_Types].xml": b'<!DOCTYPE Types [<!ENTITY x "x">]><Types>&x;</Types>'},
        ]
        for members in variants:
            with self.subTest(names=list(members)):
                self.rewrite(members)
                info = file_analyzer.get_basic_file_info(str(self.path))
                self.assertEqual(info["mime_type"], "application/zip")
                self.assertIsNone(info["package_mime_type"])
                self.assertTrue(info["declared_mime_mismatch"])

    def test_duplicate_critical_member_and_exceeded_package_limits_are_not_normalized(self):
        with zipfile.ZipFile(self.path, "a") as archive:
            with self.assertWarns(UserWarning):
                archive.writestr("word/document.xml", self.members["word/document.xml"])
        self.assertIsNone(file_analyzer.get_basic_file_info(str(self.path))["package_mime_type"])
        self.rewrite(self.members)
        with patch.object(file_analyzer, "inspect_zip_package_limits", return_value={"safe_for_content_extraction": False}):
            self.assertIsNone(file_analyzer.get_basic_file_info(str(self.path))["package_mime_type"])


if __name__ == "__main__":
    unittest.main()
