"""The legitimate client: signs requests for ReplayShield with the shared key.

The body is serialised to bytes once, and those exact bytes are both hashed
for the signature and sent on the wire.
"""
from __future__ import annotations

import json
from typing import Any

import requests

from common import signing
from common.config import get_secret
from common.httputil import ensure_loopback_url, local_session


def encode_json(payload: Any) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def build_signed_request(base_url: str, method: str, path: str, *,
                         json_body: Any = None, body: bytes | None = None,
                         secret: bytes | None = None, sign: bool = True,
                         timestamp: str | None = None, nonce: str | None = None,
                         params: dict | None = None) -> requests.PreparedRequest:
    """Prepare (but do not send) a request, signed over its final path+query."""
    base_url = ensure_loopback_url(base_url)
    headers = {}
    if json_body is not None:
        body = encode_json(json_body)
        headers["Content-Type"] = "application/json"
    req = requests.Request(method.upper(), base_url + path, data=body or b"",
                           headers=headers, params=params)
    prepared = req.prepare()
    raw_body = prepared.body or b""
    if isinstance(raw_body, str):
        raw_body = raw_body.encode("utf-8")
    if sign:
        prepared.headers.update(signing.sign_headers(
            secret or get_secret(), prepared.method, prepared.path_url, raw_body,
            timestamp=timestamp, nonce=nonce))
    return prepared


def send(prepared: requests.PreparedRequest, timeout: float = 15) -> requests.Response:
    with local_session() as session:
        return session.send(prepared, timeout=timeout, allow_redirects=False)


def transfer(base_url: str, to: str, amount: int, *, sender: str = "maliha",
             memo: str | None = None, sign: bool = True,
             secret: bytes | None = None) -> requests.Response:
    payload = {"from": sender, "to": to, "amount": amount}
    if memo:
        payload["memo"] = memo
    return send(build_signed_request(base_url, "POST", "/transfer", json_body=payload,
                                     sign=sign, secret=secret))


def balance(base_url: str, account: str = "maliha", *, sign: bool = True,
            secret: bytes | None = None) -> requests.Response:
    return send(build_signed_request(base_url, "GET", "/balance",
                                     params={"account": account}, sign=sign, secret=secret))
