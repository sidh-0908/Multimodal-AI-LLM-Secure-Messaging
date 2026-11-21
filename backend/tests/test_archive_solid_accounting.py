"""A solid decoder's discarded output still consumes its shared byte budget."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

from ai_engine.archive_reader import run_archive_worker


@unittest.skipUnless(importlib.util.find_spec("py7zr"), "Optional py7zr parser is not installed")
class SolidArchiveAccountingTests(unittest.TestCase):
    def test_7z_expanded_count_includes_unselected_preceding_solid_member(self):
        import py7zr

        with tempfile.TemporaryDirectory(prefix="securechat-solid-accounting-") as temporary:
            root = Path(temporary)
            source = root / "solid.7z"
            discarded = os.urandom(128 * 1024)
            selected = b"Selected member after discarded solid data."
            with py7zr.SevenZipFile(source, "w") as archive:
                archive.writestr(discarded, "unselected.bin")
                archive.writestr(selected, "selected.txt")
            with py7zr.SevenZipFile(source, "r") as archive:
                self.assertTrue(archive.archiveinfo().solid)
            destination = root / "worker"
            destination.mkdir()
            result = run_archive_worker({
                "action": "extract", "path": str(source), "format": "7-Zip archive",
                "members": [{"index": 1, "filename": "selected.txt", "byte_limit": len(selected)}],
                "expanded_limit": len(discarded) + len(selected),
            }, str(destination / "result.json"), 10)
            self.assertFalse(result.get("error"), result)
            self.assertEqual((destination / "member-1").read_bytes(), selected)
            self.assertTrue(result["members"]["1"]["decoded"])
            self.assertEqual(result["expanded_bytes"], len(discarded) + len(selected))


if __name__ == "__main__":
    unittest.main()
