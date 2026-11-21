import unittest
from unittest.mock import Mock, patch

from ai_engine import llm_processor


class LocalModelHealthTests(unittest.TestCase):
    def test_exact_configured_model_is_required(self):
        client = Mock()
        client.list.return_value = {
            "models": [{"name": "qwen3:4b"}],
        }
        ollama = Mock(Client=Mock(return_value=client))

        with patch.object(llm_processor, "MODEL_NAME", "qwen3:4b"):
            with patch.object(llm_processor, "ollama", ollama):
                self.assertEqual(llm_processor.check_local_model_availability(), "available")

    def test_different_tag_of_same_model_family_is_not_reported_available(self):
        client = Mock()
        client.list.return_value = {
            "models": [{"name": "qwen3:8b"}],
        }
        ollama = Mock(Client=Mock(return_value=client))

        with patch.object(llm_processor, "MODEL_NAME", "qwen3:4b"):
            with patch.object(llm_processor, "ollama", ollama):
                self.assertEqual(
                    llm_processor.check_local_model_availability(),
                    "model_missing",
                )


if __name__ == "__main__":
    unittest.main()
