#!/usr/bin/env python3
"""
eml_hmac_signer.py

Usage:
  # Sign: add signature header to input.eml and write output.eml
  python eml_hmac_signer.py sign --key "my secret" input.eml output.eml

  # Verify: check signature in signed.eml
  python eml_hmac_signer.py verify --key "my secret" signed.eml
"""

import argparse
import email
from email import policy
from email.parser import BytesParser
from email.message import EmailMessage
import hmac
import hashlib
import base64
from typing import Tuple, Optional


SIG_HEADER = "X-Email-Signature"
# Headers we include in canonicalization, in this order:
CANON_HEADERS = ["From", "To", "Subject", "Date", "Message-ID"]


def _b64url_nopad(data: bytes) -> str:
    s = base64.urlsafe_b64encode(data).decode("ascii")
    return s.rstrip("=")


def _b64url_nopad_decode(s: str) -> bytes:
    # add padding back
    pad = (-len(s)) % 4
    s2 = s + ("=" * pad)
    return base64.urlsafe_b64decode(s2.encode("ascii"))


def extract_body_text(msg: EmailMessage) -> str:
    """
    Return a deterministic text representation of the message body:
    - If multipart, concatenates all text/* parts (in order) separated by '\n'
    - If single part, returns the decoded payload as text
    Normalizes line endings to LF and strips trailing whitespace.
    """
    parts = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            # include text/plain and text/html (in preference order), but keep all text/*
            if ctype.startswith("text/"):
                payload = part.get_payload(decode=True)
                if payload is None:
                    continue
                try:
                    text = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                except Exception:
                    text = payload.decode("utf-8", errors="replace")
                parts.append(text)
        body = "\n".join(parts)
    else:
        payload = msg.get_payload(decode=True)
        if payload is None:
            body = ""
        else:
            try:
                body = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
            except Exception:
                body = payload.decode("utf-8", errors="replace")
    # normalize CRLF -> LF, strip trailing spaces
    body = body.replace("\r\n", "\n").replace("\r", "\n").rstrip()
    return body


def canonicalize_eml(msg: EmailMessage) -> bytes:
    """
    Build canonical byte sequence for signing: ordered headers + 'body:' + body text + trailing newline.
    - Drops the signature header if present.
    - Uses the header names in CANON_HEADERS; if header absent, include empty value.
    """
    lines = []
    for hn in CANON_HEADERS:
        # retrieve raw header value(s) folded into a single string
        vals = msg.get_all(hn)
        if vals:
            # join multiple occurrences with ', ' to be deterministic
            v = ", ".join([v.strip() for v in vals])
        else:
            v = ""
        lines.append(f"{hn}:{v}")
    # body
    body = extract_body_text(msg)
    lines.append("body:")
    lines.append(body)
    canonical = "\n".join(lines) + "\n"
    return canonical.encode("utf-8")


def create_hmac_for_eml(msg: EmailMessage, key: bytes) -> str:
    """
    Compute HMAC-SHA256 over the canonicalized bytes and return URL-safe base64 without padding.
    """
    # Make a copy of message where signature header is removed so canonicalization is consistent
    temp = msg.clone() if hasattr(msg, "clone") else email.message_from_bytes(msg.as_bytes(policy=policy.default), policy=policy.default)
    # remove any existing signature header(s)
    if SIG_HEADER in temp:
        del temp[SIG_HEADER]
    data = canonicalize_eml(temp)
    mac = hmac.new(key, data, hashlib.sha256).digest()
    return _b64url_nopad(mac)


def attach_signature_to_eml(msg: EmailMessage, key: bytes) -> EmailMessage:
    """
    Return a copy of the message with the signature header attached.
    """
    sig = create_hmac_for_eml(msg, key)
    # Work on a copy to avoid altering the original object passed by caller
    out = email.message_from_bytes(msg.as_bytes(policy=policy.default), policy=policy.default)
    # Insert header (preference: at top)
    out[SIG_HEADER] = sig
    return out


def verify_eml_signature(msg: EmailMessage, key: bytes) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Verify signature header present in msg using key.
    Returns (ok, expected_sig, found_sig). expected_sig is computed using key.
    """
    headers = msg.get_all(SIG_HEADER)
    if not headers:
        return False, None, None
    # We'll verify against the *first* signature header (typical case)
    found_sig = headers[0].strip()
    # compute expected (removing signature header before computing)
    temp = email.message_from_bytes(msg.as_bytes(policy=policy.default), policy=policy.default)
    # remove all signature headers before computing
    while SIG_HEADER in temp:
        del temp[SIG_HEADER]
    expected_sig = create_hmac_for_eml(temp, key)
    ok = hmac.compare_digest(expected_sig, found_sig)
    return ok, expected_sig, found_sig


# ---------------- CLI ----------------
def cmd_sign(args):
    with open(args.input, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)
    key = args.key.encode("utf-8")
    signed = attach_signature_to_eml(msg, key)
    with open(args.output, "wb") as out:
        out.write(signed.as_bytes(policy=policy.default))
    print(f"Signed written to: {args.output}")
    print(f"Signature header: {SIG_HEADER}: {signed[SIG_HEADER]}")


def cmd_verify(args):
    with open(args.input, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)
    key = args.key.encode("utf-8")
    ok, expected, found = verify_eml_signature(msg, key)
    if found is None:
        print("No signature header found.")
        return_code = 2
    else:
        if ok:
            print("Signature verification: OK ✅")
            print(f"Signature: {found}")
            return_code = 0
        else:
            print("Signature verification: FAILED ❌")
            print(f"Found signature:   {found}")
            print(f"Expected signature:{expected}")
            return_code = 1
    # Optionally, print canonicalized body/hash info
    return return_code


def main():
    ap = argparse.ArgumentParser(description="Sign and verify .eml files with HMAC-SHA256")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_sign = sub.add_parser("sign", help="Sign an .eml file and write signed .eml")
    p_sign.add_argument("--key", required=True, help="Secret key (use secure storage in production)")
    p_sign.add_argument("input", help="Input .eml file")
    p_sign.add_argument("output", help="Output .eml file (signed)")

    p_verify = sub.add_parser("verify", help="Verify signature in .eml file")
    p_verify.add_argument("--key", required=True, help="Secret key used to sign")
    p_verify.add_argument("input", help="Signed .eml file to verify")

    args = ap.parse_args()
    if args.cmd == "sign":
        cmd_sign(args)
    elif args.cmd == "verify":
        code = cmd_verify(args)
        # exit code for program (useful for scripts)
        if code is not None:
            raise SystemExit(code)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
