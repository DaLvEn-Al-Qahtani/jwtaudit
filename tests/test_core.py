import base64
import datetime as dt
import hashlib
import hmac
import io
import json
import unittest
from contextlib import redirect_stdout

from jwtaudit.cli import main
from jwtaudit.core import JWTError, analyze, crack_hmac, decode


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def make_jwt(header: dict, payload: dict, secret: str | None = "secret") -> str:
    h = b64(json.dumps(header).encode())
    p = b64(json.dumps(payload).encode())
    signing_input = f"{h}.{p}".encode()
    if secret is None:
        return f"{h}.{p}."
    sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{b64(sig)}"


FUTURE = int((dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).timestamp())
PAST = int((dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)).timestamp())


def checks(findings):
    return {f.check for f in findings}


class DecodeTest(unittest.TestCase):
    def test_decode_header_payload(self):
        tok = decode(make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": FUTURE}))
        self.assertEqual(tok.alg, "HS256")
        self.assertEqual(tok.payload["sub"], "1")

    def test_strips_bearer_prefix(self):
        tok = decode("Bearer " + make_jwt({"alg": "HS256"}, {"exp": FUTURE}))
        self.assertEqual(tok.alg, "HS256")

    def test_rejects_garbage(self):
        with self.assertRaises(JWTError):
            decode("not-a-jwt")

    def test_rejects_non_object_payload(self):
        bad = f"{b64(b'{}')}.{b64(b'[]')}.x"
        with self.assertRaises(JWTError):
            decode(bad)


class AlgCheckTest(unittest.TestCase):
    def test_alg_none_is_high(self):
        tok = decode(make_jwt({"alg": "none"}, {"sub": "1", "exp": FUTURE}, secret=None))
        self.assertIn("alg-none", checks(analyze(tok)))
        self.assertEqual([f.severity for f in analyze(tok) if f.check == "alg-none"], ["high"])

    def test_rs256_notes_confusion(self):
        tok = decode(make_jwt({"alg": "RS256"}, {"exp": FUTURE}))
        self.assertIn("alg-confusion", checks(analyze(tok)))


class ClaimCheckTest(unittest.TestCase):
    def test_missing_exp(self):
        self.assertIn("exp-missing", checks(analyze(decode(make_jwt({"alg": "HS256"}, {"sub": "1"})))))

    def test_expired(self):
        self.assertIn("expired", checks(analyze(decode(make_jwt({"alg": "HS256"}, {"exp": PAST})))))

    def test_long_lifetime(self):
        iat = int((dt.datetime.now(dt.timezone.utc)).timestamp())
        exp = iat + 60 * 60 * 24 * 90
        self.assertIn("exp-long", checks(analyze(decode(make_jwt({"alg": "HS256"}, {"iat": iat, "exp": exp})))))

    def test_sensitive_claim(self):
        tok = decode(make_jwt({"alg": "HS256"}, {"exp": FUTURE, "password": "x"}))
        self.assertIn("sensitive-claims", checks(analyze(tok)))


class CrackTest(unittest.TestCase):
    def test_cracks_weak_secret(self):
        tok = decode(make_jwt({"alg": "HS256"}, {"exp": FUTURE}, secret="secret"))
        self.assertEqual(crack_hmac(tok, ["nope", "secret", "other"]), "secret")

    def test_strong_secret_not_cracked(self):
        tok = decode(make_jwt({"alg": "HS256"}, {"exp": FUTURE}, secret="Zk9$x2Lq!mP7wR4tV1nB8"))
        self.assertIsNone(crack_hmac(tok, ["secret", "password", "admin"]))

    def test_wrong_alg_no_crack(self):
        tok = decode(make_jwt({"alg": "RS256"}, {"exp": FUTURE}))
        self.assertIsNone(crack_hmac(tok, ["secret"]))


class CliTest(unittest.TestCase):
    def test_json_and_fail_on(self):
        token = make_jwt({"alg": "none"}, {"sub": "1"}, secret=None)
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([token, "-f", "json", "--fail-on", "high"])
        data = json.loads(out.getvalue())
        self.assertEqual(code, 2)
        self.assertTrue(any(f["check"] == "alg-none" for f in data["findings"]))

    def test_crack_via_cli(self):
        token = make_jwt({"alg": "HS256"}, {"exp": FUTURE}, secret="password")
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([token, "--crack", "-f", "json"])
        self.assertEqual(json.loads(out.getvalue())["weak_secret"], "password")
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
