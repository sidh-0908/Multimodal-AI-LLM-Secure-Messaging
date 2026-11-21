import subprocess
import sys
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]


class MainImportSafetyTests(unittest.TestCase):
    def test_import_does_not_initialize_or_migrate_the_configured_database(self):
        script = "\n".join((
            "import backend.database as database",
            "calls = []",
            "database.initialize_database = lambda *args, **kwargs: calls.append((args, kwargs))",
            "import backend.main",
            "assert calls == [], calls",
        ))

        subprocess.run(
            [sys.executable, "-c", script],
            check=True,
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )


if __name__ == "__main__":
    unittest.main()
