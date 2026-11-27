import os
import pathlib
import tempfile
import unittest

from bench import emails as E

PLAIN = (b"From: Alice <alice@example.com>\r\nSubject: Hello there\r\n"
         b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
         b"This is a perfectly normal message body for testing.\r\n")

MULTI = (b"From: bank@paypa1.com\r\nSubject: Verify now\r\nMIME-Version: 1.0\r\n"
         b"Content-Type: multipart/alternative; boundary=XX\r\n\r\n"
         b"--XX\r\nContent-Type: text/plain\r\n\r\nPLAIN PART please verify your account today.\r\n"
         b"--XX\r\nContent-Type: text/html\r\n\r\n<p>HTML PART</p>\r\n--XX--\r\n")

HTML_ONLY = (b"From: x@y.com\r\nSubject: s\r\nContent-Type: text/html\r\n\r\n"
             b"<html><head><style>p{color:red}</style><script>alert(1)</script></head>"
             b"<body><p>Click <a href='http://evil.test'>here</a> to restore access now</p><br>Thanks</body></html>")

BAD_CHARSET = (b"From: x@y.com\r\nSubject: s\r\nContent-Type: text/plain; charset=x-unknown-42\r\n\r\n"
               b"Caf\xe9 au lait is served. Please confirm the reservation details.\r\n")

SHORT = b"From: x@y.com\r\nSubject: s\r\n\r\nhi\r\n"


class ParseTests(unittest.TestCase):
    def test_plain(self):
        sender, subject, body = E.parse_message(PLAIN)
        self.assertIn("alice@example.com", sender)
        self.assertEqual(subject, "Hello there")
        self.assertTrue(body.startswith("This is a perfectly normal"))

    def test_multipart_prefers_plain(self):
        _, _, body = E.parse_message(MULTI)
        self.assertIn("PLAIN PART", body)
        self.assertNotIn("HTML PART", body)

    def test_html_only_converted(self):
        _, _, body = E.parse_message(HTML_ONLY)
        self.assertIn("Click here to restore access now", body)
        for bad in ("<p>", "alert(1)", "color:red"):
            self.assertNotIn(bad, body)

    def test_bad_charset_does_not_crash(self):
        result = E.parse_message(BAD_CHARSET)
        self.assertIsNotNone(result)
        self.assertIn("au lait", result[2])

    def test_short_body_dropped(self):
        self.assertIsNone(E.parse_message(SHORT))

    def test_truncated_to_1500(self):
        raw = b"From: a@b.c\r\nSubject: s\r\n\r\n" + b"word " * 1000
        _, _, body = E.parse_message(raw)
        self.assertLessEqual(len(body), E.MAX_BODY)
        self.assertEqual(E.MAX_BODY, 1500)

    def test_garbage_returns_none_not_crash(self):
        self.assertIsNone(E.parse_message(b"\x00\xff\xfe garbage"))


class IOTests(unittest.TestCase):
    def test_sample_deterministic(self):
        items = list(range(500))
        self.assertEqual(E.sample(items, 10, 7), E.sample(items, 10, 7))
        self.assertNotEqual(E.sample(items, 10, 7), E.sample(items, 10, 8))
        self.assertEqual(len(E.sample(items, 10, 7)), 10)

    def test_sample_smaller_population(self):
        self.assertEqual(sorted(E.sample([1, 2, 3], 10, 0)), [1, 2, 3])

    def test_read_mbox_and_dir(self):
        with tempfile.TemporaryDirectory() as d:
            mb = os.path.join(d, "a.mbox")
            with open(mb, "wb") as f:
                f.write(b"From MAILER-DAEMON Mon Jan  1 00:00:00 2024\n" + PLAIN.replace(b"\r\n", b"\n") +
                        b"\nFrom MAILER-DAEMON Mon Jan  1 00:00:00 2024\n" + MULTI.replace(b"\r\n", b"\n"))
            got = list(E.read_mbox(mb))
            self.assertEqual(len(got), 2)
            self.assertEqual(got[0][0], "a.mbox#0")
            sub = os.path.join(d, "ham")
            os.mkdir(sub)
            pathlib.Path(sub, "00001.abc").write_bytes(PLAIN)
            pathlib.Path(sub, "cmds").write_bytes(b"not an email")
            got = list(E.read_dir(sub))
            self.assertEqual([g[0] for g in got], ["ham/00001.abc"])

    def test_jsonl_roundtrip(self):
        e = E.Email("p1", "nazario", "a@b.c", "subj", "body text", "phishing")
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.jsonl")
            E.save_jsonl([e], p)
            self.assertEqual(E.load_jsonl(p), [e])

    def test_sha256_stable(self):
        self.assertEqual(E.sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


if __name__ == "__main__":
    unittest.main()
