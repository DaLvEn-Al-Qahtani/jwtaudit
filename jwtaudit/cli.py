"""jwtaudit command-line interface."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys

from . import __version__
from .core import JWTError, SEVERITY_ORDER, analyze, crack_hmac, decode
from .wordlist import COMMON_SECRETS

COLORS = {"high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}
BOLD, DIM, RESET = "\033[1m", "\033[90m", "\033[0m"


def _read_token(args) -> str:
    if args.token and args.token != "-":
        return args.token
    data = sys.stdin.read().strip()
    if not data:
        raise JWTError("no token provided (pass a token, or pipe one in)")
    return data


def _load_wordlist(path: str | None) -> list[str]:
    secrets = list(COMMON_SECRETS)
    if path:
        with open(path, encoding="utf-8", errors="replace") as fh:
            secrets += [line.rstrip("\n") for line in fh]
    # de-duplicate, keep order
    seen, out = set(), []
    for s in secrets:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _ts(value):
    try:
        return dt.datetime.fromtimestamp(float(value), dt.timezone.utc).isoformat()
    except Exception:  # noqa: BLE001
        return None


def render_text(tok, findings, cracked, color):
    def paint(t, c):
        return f"{c}{t}{RESET}" if color else t

    out = [paint("Header", BOLD), "  " + json.dumps(tok.header, ensure_ascii=False)]
    out.append(paint("Payload", BOLD))
    out.append("  " + json.dumps(tok.payload, ensure_ascii=False, indent=2).replace("\n", "\n  "))
    for claim in ("iat", "nbf", "exp"):
        if claim in tok.payload and _ts(tok.payload[claim]):
            out.append(paint(f"  {claim} = {_ts(tok.payload[claim])}", DIM))
    out.append("")
    out.append(paint("Findings", BOLD))
    for f in findings:
        tag = paint(f"[{f.severity.upper():6}]", COLORS[f.severity])
        out.append(f"  {tag} {f.title}")
        if f.detail:
            out.append(paint(f"           {f.detail}", DIM))
        if f.recommendation:
            out.append(f"           -> {f.recommendation}")
    if cracked is not None:
        out.append("")
        if cracked:
            out.append(paint(f"  [HIGH  ] HMAC secret cracked from wordlist: {cracked!r}",
                             COLORS["high"]))
            out.append("           -> Replace it with a long, random secret immediately.")
        else:
            out.append(paint("  [info  ] HMAC secret not found in the wordlist "
                             "(not proof it is strong).", DIM))
    return "\n".join(out)


def to_json(tok, findings, cracked):
    return {
        "header": tok.header,
        "payload": tok.payload,
        "algorithm": tok.alg,
        "signature_present": bool(tok.signature),
        "findings": [{"check": f.check, "severity": f.severity, "title": f.title,
                      "detail": f.detail, "recommendation": f.recommendation} for f in findings],
        "weak_secret": cracked,
    }


def build_parser():
    p = argparse.ArgumentParser(
        prog="jwtaudit",
        description="Decode a JSON Web Token and report weaknesses (alg:none, weak HMAC "
                    "secret, missing/long expiry, sensitive claims). Runs fully offline.",
        epilog="Audit tokens from systems you own or are authorised to test.",
    )
    p.add_argument("token", nargs="?", help="the JWT (or '-' / omit to read from stdin)")
    p.add_argument("--crack", action="store_true",
                   help="test the HMAC signature against a wordlist of weak secrets")
    p.add_argument("-w", "--wordlist", metavar="FILE",
                   help="extra secrets to try with --crack (one per line)")
    p.add_argument("-f", "--format", choices=("text", "json"), default="text")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--fail-on", choices=SEVERITY_ORDER, metavar="SEVERITY",
                   help="exit 2 if any finding is at least this severe (high|medium|low|info)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        token_str = _read_token(args)
        tok = decode(token_str)
    except JWTError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    findings = analyze(tok)
    cracked = None
    if args.crack:
        try:
            cracked = crack_hmac(tok, _load_wordlist(args.wordlist))
        except OSError as err:
            print(f"error: {err}", file=sys.stderr)
            return 1

    color = (not args.no_color and args.format == "text" and sys.stdout.isatty()
             and "NO_COLOR" not in os.environ)
    if color and os.name == "nt":
        os.system("")

    if args.format == "json":
        print(json.dumps(to_json(tok, findings, cracked), ensure_ascii=False, indent=2))
    else:
        print(render_text(tok, findings, cracked, color))

    worst = min((SEVERITY_ORDER.index(f.severity) for f in findings), default=len(SEVERITY_ORDER))
    if cracked:
        worst = 0
    if args.fail_on is not None and worst <= SEVERITY_ORDER.index(args.fail_on):
        return 2
    return 0
