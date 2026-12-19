"""Decode and analyse a JSON Web Token. Entirely offline.

This inspects a token's structure and claims and reports weaknesses. It is for
auditing tokens from systems you own or are authorised to test — understanding
why a token is weak, not forging access.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import hmac
import json
from dataclasses import dataclass, field

SEVERITY_ORDER = ["high", "medium", "low", "info"]

# HMAC family -> hashlib function
_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_ASYM_PREFIXES = ("RS", "ES", "PS")

# Registered claims that carry a time value (seconds since epoch).
_TIME_CLAIMS = {"exp": "expires", "nbf": "not before", "iat": "issued at"}

# Claim names that often hold data that should not live in a (readable) token.
_SENSITIVE_KEYS = ("password", "passwd", "secret", "ssn", "credit", "card",
                   "cvv", "api_key", "apikey", "private")


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str = ""
    recommendation: str = ""


@dataclass
class Token:
    raw: str
    header: dict
    payload: dict
    signature: bytes
    signing_input: bytes

    @property
    def alg(self) -> str:
        return str(self.header.get("alg", ""))


class JWTError(ValueError):
    pass


def b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + pad)
    except (binascii.Error, ValueError) as err:
        raise JWTError(f"invalid base64url segment: {err}") from err


def decode(token: str) -> Token:
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) not in (2, 3):
        raise JWTError("not a JWT: expected 2 or 3 dot-separated segments")
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
    except json.JSONDecodeError as err:
        raise JWTError(f"segment is not valid JSON: {err}") from err
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise JWTError("header and payload must be JSON objects")
    signature = b64url_decode(parts[2]) if len(parts) == 3 and parts[2] else b""
    signing_input = ".".join(parts[:2]).encode()
    return Token(token, header, payload, signature, signing_input)


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #
def check_alg(tok: Token) -> list[Finding]:
    alg = tok.alg
    out = []
    if alg.lower() == "none" or (len(tok.raw.split(".")) == 2) or not tok.signature:
        out.append(Finding(
            "alg-none", "high", 'Token uses "alg: none" or has no signature',
            f'header alg = {alg!r}, signature present = {bool(tok.signature)}',
            "Reject unsigned tokens on the server; never trust the alg header to pick "
            "the verification method.",
        ))
    if alg in _HMAC_ALGS:
        out.append(Finding(
            "alg-hmac", "info", f"Symmetric signature ({alg})",
            "Anyone who knows the shared secret can mint valid tokens.",
            "Keep the secret long and random; prefer asymmetric (RS256/ES256) for "
            "tokens verified by multiple parties.",
        ))
    if alg.startswith(_ASYM_PREFIXES):
        out.append(Finding(
            "alg-confusion", "info", f"Asymmetric signature ({alg})",
            "If the server also accepts HMAC, an attacker could sign with the public "
            "key as the HMAC secret (RS256->HS256 confusion).",
            "Pin the expected algorithm in the verifier; do not accept HMAC where "
            "RSA/EC is expected.",
        ))
    return out


def check_signature_presence(tok: Token) -> list[Finding]:
    if tok.alg not in _HMAC_ALGS and not tok.alg.startswith(_ASYM_PREFIXES) and tok.alg.lower() != "none":
        return [Finding("alg-unknown", "low", f"Unrecognised algorithm {tok.alg!r}",
                        "", "Confirm the verifier supports and pins this algorithm.")]
    return []


def _as_time(value) -> dt.datetime | None:
    try:
        return dt.datetime.fromtimestamp(float(value), dt.timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def check_claims(tok: Token, now: dt.datetime | None = None) -> list[Finding]:
    now = now or dt.datetime.now(dt.timezone.utc)
    p = tok.payload
    out = []

    if "exp" not in p:
        out.append(Finding("exp-missing", "medium", "No expiry (exp) claim",
                           "The token never expires on its own.",
                           "Add a short exp; use refresh tokens for longer sessions."))
    else:
        exp = _as_time(p["exp"])
        if exp is None:
            out.append(Finding("exp-bad", "low", "exp claim is not a valid timestamp",
                               f"exp = {p['exp']!r}"))
        elif exp < now:
            out.append(Finding("expired", "info", "Token is expired",
                               f"expired at {exp.isoformat()}"))
        else:
            lifetime = exp - (_as_time(p.get("iat")) or now)
            if lifetime > dt.timedelta(days=7):
                out.append(Finding(
                    "exp-long", "low", "Very long token lifetime",
                    f"~{lifetime.days} days from issuance to expiry.",
                    "Shorten access-token lifetime (minutes to hours) and rely on refresh tokens."))

    if "alg" in tok.header and "iat" not in p and "exp" in p:
        pass  # informational only, no finding

    found = [k for k in p if any(s in k.lower() for s in _SENSITIVE_KEYS)]
    if found:
        out.append(Finding(
            "sensitive-claims", "medium", "Payload may contain sensitive data",
            "suspicious claim(s): " + ", ".join(found),
            "A JWT payload is only base64, not encrypted. Never put secrets or PII in it; "
            "use JWE if the content must be confidential."))
    return out


def crack_hmac(tok: Token, secrets, max_tries: int | None = None) -> str | None:
    """Return the secret that verifies the token's HMAC signature, if any."""
    func = _HMAC_ALGS.get(tok.alg)
    if func is None or not tok.signature:
        return None
    for i, secret in enumerate(secrets):
        if max_tries is not None and i >= max_tries:
            break
        candidate = secret.encode() if isinstance(secret, str) else secret
        expected = hmac.new(candidate, tok.signing_input, func).digest()
        if hmac.compare_digest(expected, tok.signature):
            return secret if isinstance(secret, str) else secret.decode("utf-8", "replace")
    return None


def analyze(tok: Token, now: dt.datetime | None = None) -> list[Finding]:
    findings = check_alg(tok) + check_signature_presence(tok) + check_claims(tok, now)
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return findings
