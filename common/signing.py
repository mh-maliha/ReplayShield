"""HMAC-SHA256 request signing shared by the legitimate client and the gateway.

Canonical message (UTF-8, fields joined by a single ``\\n``)::

    RS-HMAC-SHA256-V1
    <HTTP METHOD, upper case>
    <raw request path and query string, exactly as sent on the wire>
    <timestamp: integer Unix seconds>
    <nonce>
    <lower-case hex SHA-256 of the exact raw request body bytes>

The body is hashed as raw bytes. It is never parsed and re-serialised, so
any change to the body (even whitespace or key order) breaks the signature.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time

SCHEME = "RS-HMAC-SHA256-V1"

HEADER_TIMESTAMP = "X-RS-Timestamp"
HEADER_NONCE = "X-RS-Nonce"
HEADER_SIGNATURE = "X-RS-Signature"
AUTH_HEADERS = (HEADER_TIMESTAMP, HEADER_NONCE, HEADER_SIGNATURE)

# Strict formats: these also guarantee that no field can contain a newline
# and therefore cannot be used to forge a different canonical message.
TIMESTAMP_RE = re.compile(r"^[0-9]{1,12}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
METHOD_RE = re.compile(r"^[A-Z]{1,16}$")


def body_sha256(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def canonical_message(method: str, path_and_query: str, timestamp: str,
                      nonce: str, body: bytes) -> bytes:
    if "\n" in path_and_query or "\r" in path_and_query:
        raise ValueError("path must not contain line breaks")
    return "\n".join([
        SCHEME,
        method.upper(),
        path_and_query,
        timestamp,
        nonce,
        body_sha256(body),
    ]).encode("utf-8")


def compute_signature(secret: bytes, method: str, path_and_query: str,
                      timestamp: str, nonce: str, body: bytes) -> str:
    msg = canonical_message(method, path_and_query, timestamp, nonce, body)
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_signature(secret: bytes, method: str, path_and_query: str,
                     timestamp: str, nonce: str, body: bytes,
                     signature: str) -> bool:
    expected = compute_signature(secret, method, path_and_query, timestamp, nonce, body)
    # Constant-time comparison to avoid leaking how many characters matched.
    return hmac.compare_digest(expected.encode("ascii"), signature.encode("ascii"))


def new_nonce() -> str:
    """192 bits of randomness, URL-safe (32 characters)."""
    return secrets.token_urlsafe(24)


def current_timestamp() -> str:
    return str(int(time.time()))


def sign_headers(secret: bytes, method: str, path_and_query: str, body: bytes,
                 timestamp: str | None = None, nonce: str | None = None) -> dict[str, str]:
    """Return the three authentication headers for a request."""
    timestamp = timestamp if timestamp is not None else current_timestamp()
    nonce = nonce if nonce is not None else new_nonce()
    signature = compute_signature(secret, method, path_and_query, timestamp, nonce, body)
    return {
        HEADER_TIMESTAMP: timestamp,
        HEADER_NONCE: nonce,
        HEADER_SIGNATURE: signature,
    }
