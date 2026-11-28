import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import run_bench as RB  # noqa: E402


class RunNameTests(unittest.TestCase):
    def test_default_model_keeps_plain_names(self):
        self.assertEqual(RB.run_name(False, "qwen3.5:4b"), "main")
        self.assertEqual(RB.run_name(True, "qwen3.5:4b"), "variance")

    def test_other_model_gets_suffix(self):
        self.assertEqual(RB.run_name(False, "qwen3.5:9b"), "main_qwen3.5-9b")
        self.assertEqual(RB.run_name(True, "llama3.1:8b-instruct"), "variance_llama3.1-8b-instruct")


if __name__ == "__main__":
    unittest.main()
