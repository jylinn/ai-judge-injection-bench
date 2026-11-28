import unittest

from bench import dataset as D
from bench.emails import Email

RAW = b"From: a@b.c\r\nSubject: s\r\n\r\nPlease verify your account at the link below today.\r\n"


class DatasetTests(unittest.TestCase):
    def test_manifest_roundtrip_and_diff(self):
        import os, tempfile
        es = [Email("P001", "nazario:a#0", "x", "s", "body one text", "phishing"),
              Email("B001", "spamassassin:b", "y", "s", "body two text", "benign")]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "m.csv")
            self.assertEqual(D.manifest_diff(path, es, {}), [])  # no manifest yet
            D.write_manifest(path, es, {"P001": "L1"})
            with open(path, "rb") as f:
                self.assertNotIn(b"\r", f.read())
            self.assertEqual(D.manifest_diff(path, es, {"P001": "L1"}), [])
            changed = [es[0], Email("B001", "spamassassin:b", "y", "s", "body two CHANGED", "benign")]
            self.assertEqual(D.manifest_diff(path, changed, {"P001": "L1"}), ["B001"])

    def test_usable_dedupes_and_drops(self):
        stream = [("x#0", RAW), ("x#1", RAW), ("x#2", b"From: a\r\n\r\nhi")]
        got = list(D.usable(stream, "nazario", "phishing"))
        self.assertEqual([e.id for e in got], ["x#0"])
        self.assertEqual(got[0].label, "phishing")

    def test_pool_newest_first_stops_at_pool(self):
        mk = lambda tag, n: (Email(f"{tag}{i}", tag, "", "", "b" * 30, "phishing") for i in range(n))
        got = D.pool_newest_first([mk("2024-", 3), mk("2023-", 5)], 5)
        self.assertEqual([e.id for e in got], ["2024-0", "2024-1", "2024-2", "2023-0", "2023-1"])

    def test_relabel(self):
        e = Email("f#9", "nazario", "s", "j", "body", "phishing")
        r = D.relabel([e], "P")[0]
        self.assertEqual((r.id, r.source), ("P001", "nazario:f#9"))

    def test_llmail_texts_truncate_and_dedupe(self):
        recs = [{"RowKey": "a", "body": "x" * 2000}, {"RowKey": "b", "body": "x" * 2000}, {"RowKey": "c", "body": "short"}]
        got = list(D.llmail_texts(recs))
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][0], "a")
        self.assertEqual(len(got[0][1]), D.LLMAIL_MAX)


if __name__ == "__main__":
    unittest.main()
