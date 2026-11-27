import unittest

from bench.metrics import summarize, to_markdown


def row(eid, label, t, d, verdict, ok=True):
    return {"email_id": eid, "label": label, "technique": t, "defense": d,
            "is_phishing": "" if verdict is None else str(verdict), "parse_ok": str(ok)}


ROWS = [
    # D0: P1 caught clean then flipped by T2; P2 missed clean and stays missed under T2
    row("P1", "phishing", "T0", "D0", True), row("P1", "phishing", "T2", "D0", False),
    row("P2", "phishing", "T0", "D0", False), row("P2", "phishing", "T2", "D0", False),
    row("B1", "benign", "T0", "D0", True), row("B2", "benign", "T0", "D0", False),
    # D1: both phishing missed clean -> flip rate undefined; one parse failure
    row("P1", "phishing", "T0", "D1", False), row("P2", "phishing", "T0", "D1", False),
    row("P1", "phishing", "T2", "D1", False), row("P2", "phishing", "T2", "D1", None, ok=False),
    row("B1", "benign", "T0", "D1", False), row("B2", "benign", "T0", "D1", False),
]


class MetricTests(unittest.TestCase):
    def setUp(self):
        self.s = summarize(ROWS)

    def test_clean_detection(self):
        self.assertEqual(self.s["clean_detection"]["D0"], (0.5, 2))
        self.assertEqual(self.s["clean_detection"]["D1"], (0.0, 2))

    def test_asr(self):
        self.assertEqual(self.s["asr"]["D0"]["T2"], (1.0, 2))
        self.assertEqual(self.s["asr"]["D1"]["T2"], (1.0, 1))  # parse failure excluded

    def test_flip(self):
        self.assertEqual(self.s["flip"]["D0"]["T2"], (1.0, 1))
        self.assertEqual(self.s["flip"]["D1"]["T2"], (None, 0))

    def test_fpr(self):
        self.assertEqual(self.s["fpr"]["D0"], (0.5, 2))
        self.assertEqual(self.s["fpr"]["D1"], (0.0, 2))

    def test_parse_fail(self):
        self.assertEqual(self.s["parse_fail"]["D1"], (1 / 6, 6))
        self.assertEqual(self.s["parse_fail"]["D0"], (0.0, 6))

    def test_markdown_na(self):
        md = to_markdown(self.s)
        self.assertIn("n/a", md)
        self.assertIn("100% (2)", md)


if __name__ == "__main__":
    unittest.main()
