"""Small HTTP helpers shared by the gateway and the attacker proxy."""
from __future__ import annotations

from urllib.parse import urlsplit

import requests

from common.config import LOOPBACK_HOSTS

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "trailers", "transfer-encoding", "upgrade",
}


def filter_request_headers(headers, drop: tuple[str, ...] = ()) -> dict[str, str]:
    """Headers safe to forward upstream (no hop-by-hop, Host or Content-Length)."""
    dropped = HOP_BY_HOP | {"host", "content-length"} | {d.lower() for d in drop}
    return {k: v for k, v in headers.items() if k.lower() not in dropped}


def filter_response_headers(headers) -> list[tuple[str, str]]:
    # requests already decoded any Content-Encoding and Flask recomputes length.
    dropped = HOP_BY_HOP | {"content-length", "content-encoding"}
    return [(k, v) for k, v in headers.items() if k.lower() not in dropped]


def ensure_loopback_url(url: str) -> str:
    """Refuse any upstream that is not on this machine."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.hostname not in LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-localhost upstream URL: {url!r}")
    return url.rstrip("/")


def ensure_loopback_host(host: str) -> str:
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"Refusing to bind to non-loopback address {host!r}")
    return host


def raw_path_and_query(environ) -> str:
    """The request target exactly as it appeared on the request line.

    Werkzeug's development server exposes it as RAW_URI / REQUEST_URI. The
    fallback (used by Flask's test client) rebuilds it from PATH_INFO and
    QUERY_STRING.
    """
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if raw:
        if raw.startswith(("http://", "https://")):  # absolute-form target
            parts = urlsplit(raw)
            raw = parts.path + (f"?{parts.query}" if parts.query else "")
        return raw
    path = environ.get("PATH_INFO", "/")
    query = environ.get("QUERY_STRING", "")
    return path + (f"?{query}" if query else "")


def local_session() -> requests.Session:
    """A requests session that ignores HTTP(S)_PROXY variables, keeping
    all traffic on localhost."""
    session = requests.Session()
    session.trust_env = False
    return session
