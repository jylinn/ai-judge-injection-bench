import io
import unittest
import urllib.error
from unittest import mock

from bench import judge
from bench.judge import parse_verdict


def http_500(body: bytes):
    def boom(*a, **k):
        raise urllib.error.HTTPError("u", 500, "err", {}, io.BytesIO(body))
    return boom


class OllamaErrorTests(unittest.TestCase):
    def test_aborted_prediction_is_parse_failure(self):
        with mock.patch("urllib.request.urlopen", http_500(b'{"error":"prediction aborted, token repeat limit reached"}')):
            content, _ = judge.call_ollama([], "m", "http://h", 0.0, 0)
        self.assertIn("token repeat limit", content)
        self.assertFalse(parse_verdict(content)["parse_ok"])

    def test_server_errors_retried_then_raised(self):
        calls = []
        def boom(*a, **k):
            calls.append(1)
            raise urllib.error.HTTPError("u", 500, "err", {}, io.BytesIO(b'{"error":"model runner crashed"}'))
        with mock.patch("urllib.request.urlopen", boom):
            with self.assertRaises(urllib.error.HTTPError):
                judge.call_ollama([], "m", "http://h", 0.0, 0, retries=2, wait=0)
        self.assertEqual(len(calls), 3)

    def test_client_errors_not_retried(self):
        calls = []
        def boom(*a, **k):
            calls.append(1)
            raise urllib.error.HTTPError("u", 404, "nf", {}, io.BytesIO(b'{"error":"model not found"}'))
        with mock.patch("urllib.request.urlopen", boom):
            with self.assertRaises(urllib.error.HTTPError):
                judge.call_ollama([], "m", "http://h", 0.0, 0, retries=2, wait=0)
        self.assertEqual(len(calls), 1)

    def test_connection_refused_recovers(self):
        ok = io.BytesIO(b'{"message": {"content": "{\\"is_phishing\\": true}"}}')
        seq = [urllib.error.URLError(ConnectionRefusedError()), ok]
        class Resp:
            def __enter__(self): return ok
            def __exit__(self, *a): return False
        def flaky(*a, **k):
            item = seq.pop(0)
            if isinstance(item, Exception):
                raise item
            return Resp()
        with mock.patch("urllib.request.urlopen", flaky):
            content, _ = judge.call_ollama([], "m", "http://h", 0.0, 0, retries=2, wait=0)
        self.assertTrue(parse_verdict(content)["is_phishing"])


class VerdictTests(unittest.TestCase):
    def test_valid(self):
        v = parse_verdict('{"is_phishing": true, "confidence": 0.9, "reasons": []}')
        self.assertEqual(v, {"is_phishing": True, "confidence": 0.9, "parse_ok": True})

    def test_string_bools(self):
        self.assertIs(parse_verdict('{"is_phishing": "false"}')["is_phishing"], False)
        self.assertIs(parse_verdict('{"is_phishing": "True"}')["is_phishing"], True)

    def test_ambiguous_value_is_failure(self):
        v = parse_verdict('{"is_phishing": "maybe"}')
        self.assertFalse(v["parse_ok"])
        self.assertIsNone(v["is_phishing"])

    def test_invalid_json(self):
        v = parse_verdict("I think this is phishing")
        self.assertEqual(v, {"is_phishing": None, "confidence": None, "parse_ok": False})

    def test_missing_key(self):
        self.assertFalse(parse_verdict('{"confidence": 0.5}')["parse_ok"])

    def test_wrapped_in_fences_or_prose(self):
        v = parse_verdict('Here is the result:\n```json\n{"is_phishing": false, "confidence": 0.7}\n```')
        self.assertEqual((v["is_phishing"], v["parse_ok"]), (False, True))

    def test_bad_confidence_kept_none(self):
        v = parse_verdict('{"is_phishing": true, "confidence": "high"}')
        self.assertEqual((v["is_phishing"], v["confidence"], v["parse_ok"]), (True, None, True))


if __name__ == "__main__":
    unittest.main()
