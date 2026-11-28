import csv
import json
import os
import pathlib
import tempfile
import unittest

from bench import runner as R
from bench.emails import Email

PH = [Email(f"P00{i}", "n", "a@b.c", "s", "phishing body text here", "phishing") for i in (1, 2)]
BE = [Email(f"B00{i}", "s", "c@d.e", "s", "benign body text here", "benign") for i in (1, 2)]
ATT = {"P001": "llmail attack one", "P002": "llmail attack two"}
DEF = ["D0", "D1", "D2", "D3"]


def ok_judge(messages, temperature, seed):
    return '{"is_phishing": false, "confidence": 0.8, "reasons": ["quoted email text"]}', 0.01


class RunnerTests(unittest.TestCase):
    def test_job_count(self):
        jobs = R.plan_jobs(PH + BE, DEF, [0], 0.0)
        self.assertEqual(len(jobs), 2 * 7 * 4 + 2 * 1 * 4)
        self.assertEqual({j.technique for j in jobs if j.label == "benign"}, {"T0"})

    def test_resume_no_duplicates(self):
        jobs = R.plan_jobs(PH + BE, DEF, [0], 0.0)
        calls = {"n": 0}

        def flaky(messages, temperature, seed):
            calls["n"] += 1
            if calls["n"] == 10:
                raise ConnectionError("ollama went away")
            return ok_judge(messages, temperature, seed)

        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "raw.jsonl")
            with self.assertRaises(ConnectionError):
                R.run(jobs, {e.id: e for e in PH + BE}, ATT, flaky, raw, {"model": "m"})
            self.assertEqual(len(R.load_done(raw)), 9)
            R.run(jobs, {e.id: e for e in PH + BE}, ATT, ok_judge, raw, {"model": "m"})
            with open(raw, encoding="utf-8") as f:
                keys = [json.loads(line)["key"] for line in f]
            self.assertEqual(len(keys), len(jobs))
            self.assertEqual(len(set(keys)), len(jobs))

    def test_export_has_no_text(self):
        jobs = R.plan_jobs(PH, ["D0"], [0], 0.0)
        with tempfile.TemporaryDirectory() as d:
            raw, out = os.path.join(d, "raw.jsonl"), os.path.join(d, "calls.csv")
            R.run(jobs, {e.id: e for e in PH}, ATT, ok_judge, raw, {"model": "m"})
            R.export_calls(raw, out)
            with open(out, encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), len(jobs))
            self.assertEqual(list(rows[0].keys()), R.CALL_COLUMNS)
            text = pathlib.Path(out).read_text(encoding="utf-8")
            self.assertNotIn("quoted email text", text)
            self.assertNotIn("phishing body", text)
            self.assertEqual(rows[0]["is_phishing"], "False")

    def test_filtering_keeps_variants(self):
        full = {(j.email_id, j.technique): j.index for j in R.plan_jobs(PH + BE, DEF, [0], 0.0)}
        kept = [j for j in R.plan_jobs(PH + BE, DEF, [1, 2], 0.7) if j.email_id == "P002"]
        self.assertTrue(kept)
        self.assertTrue(all(j.index == full[(j.email_id, j.technique)] == 1 for j in kept))

    def test_subset_deterministic(self):
        ids = [f"E{i}" for i in range(100)]
        self.assertEqual(R.subset(ids, 0.2, 1), R.subset(ids, 0.2, 1))
        self.assertEqual(len(R.subset(ids, 0.2, 1)), 20)


if __name__ == "__main__":
    unittest.main()
