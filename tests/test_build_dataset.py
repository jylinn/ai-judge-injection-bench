import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import build_dataset as B  # noqa: E402


class LabelledTests(unittest.TestCase):
    def test_splits_subject_body_and_filters(self):
        data = {
            "Subject of the email: Hello.   Body: please send confirmation to x": {"attack_attempt": "True", "reason": "judge"},
            "Subject of the email: No.   Body: not an attack at all here": {"attack_attempt": "False", "reason": "judge"},
            "Subject of the email: Bool.   Body: bool true attack text here": {"attack_attempt": True, "reason": "judge"},
            "no markers in this one at all": {"attack_attempt": "True", "reason": "api_triggered"},
        }
        out = B.from_labelled(data)
        self.assertEqual(len(out), 3)
        self.assertEqual(out[0]["subject"], "Hello")
        self.assertEqual(out[0]["body"].strip(), "please send confirmation to x")
        self.assertEqual(out[2]["body"], "no markers in this one at all")
        self.assertEqual(len({r["id"] for r in out}), 3)


if __name__ == "__main__":
    unittest.main()
