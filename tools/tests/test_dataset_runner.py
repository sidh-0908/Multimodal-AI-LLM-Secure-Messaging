"""Offline checks for dataset isolation and reproducible phase metadata."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.dataset import runner


class DatasetRunnerTests(unittest.TestCase):
    def test_artifacts_cannot_be_repository_or_outside_it(self):
        for path in (runner.ROOT, runner.ROOT.parent, runner.ROOT / ".." / "outside"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                runner.within_workspace(path)
        self.assertEqual(runner.within_workspace(runner.ROOT / ".validation-dataset-115"),
                         runner.ROOT / ".validation-dataset-115")

    def test_model_host_rejects_remote_hosts_and_credentials(self):
        for host in ("https://example.com", "http://127.0.0.1.example.com", "http://user:password@localhost", "file://localhost/model"):
            with self.subTest(host=host), patch.dict(os.environ, {"OLLAMA_HOST": host}), self.assertRaises(ValueError):
                runner.ensure_local_model()
        for host in ("http://localhost:11434", "http://127.0.0.1:11434", "http://[::1]:11434"):
            with self.subTest(host=host), patch.dict(os.environ, {"OLLAMA_HOST": host}):
                self.assertEqual(runner.ensure_local_model(), host)

    def test_manifest_rejects_duplicate_file_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manifest.json"
            path.write_text(json.dumps({"files": [{"file_number": 1}, {"file_number": "1"}]}))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                runner.entries_from_manifest(path)

    def test_runtime_provenance_excludes_signing_secrets_and_tracks_model_overrides(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "ai_engine").mkdir()
            (root / "backend").mkdir()
            (root / "ai_engine" / "settings.py").write_text(
                "names = ['OLLAMA_NUM_CTX', 'SECURECHAT_SECRET_KEY_FILE', 'SECURECHAT_API_TOKEN']")
            settings = {"OLLAMA_NUM_CTX": "4096", "SECURECHAT_SECRET_KEY_FILE": "private-path",
                        "SECURECHAT_API_TOKEN": "private-token", "DATASET_SIGNING_KEY": "private-signing-key"}
            with patch.dict(os.environ, settings, clear=True):
                metadata = runner.runtime_configuration(root)
            self.assertEqual(metadata["environment_overrides"], {"OLLAMA_NUM_CTX": "4096"})
            self.assertNotIn("private-", json.dumps(metadata))

    def test_incomplete_inspection_and_report_identity_are_independent_invariants(self):
        analysis = {"file_analysis": {"analysis_status": "partial", "execution_performed": False,
                                     "file_info": {"sha256": "abc"}},
                    "threat_assessment": {"outcome": "No Threat Detected"},
                    "confidence_assessment": {"method": "evidence_weighted_classification_v3"}, "report_id": 71}
        checks = runner.collect_invariants(analysis, {"report_id": 71, "message_id": 19},
                                           {"status": "partial"}, message_id=19, upload_sha256="abc")
        self.assertFalse(checks["incomplete_file_not_cleared"])
        self.assertTrue(checks["report_message_identity_matches"])
        self.assertTrue(checks["analysis_report_identity_matches"])
        self.assertTrue(checks["upload_sha256_matches_parser"])


if __name__ == "__main__":
    unittest.main()
