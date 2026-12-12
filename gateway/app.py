"""Component 2: ReplayShield, an inline replay-protection reverse proxy.

    client --> ReplayShield (127.0.0.1:8000) --> vulnerable bank (127.0.0.1:5001)

The bank is not modified. ReplayShield checks each request in this order:

1. required authentication fields are present and well-formed
2. HMAC-SHA256 signature over method, path+query, timestamp, nonce, SHA-256(raw body)
3. timestamp freshness (past window and future window)
4. atomic nonce check-and-insert (UNIQUE constraint), only after 2 and 3 pass
5. forward to the bank
6. finalise the nonce according to the backend outcome

Monitoring endpoints (served by the gateway, never forwarded):
    GET /dashboard, GET /gateway/stats, GET /gateway/events, GET /gateway/health
"""
from __future__ import annotations

import argparse
import logging
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

import requests
import urllib3
from flask import Flask, Response, jsonify, request, send_from_directory

from common import signing
from common.config import (BANK_URL, DATA_DIR, GATEWAY_PORT, LOCALHOST, LOG_DIR,
                           get_secret, get_time_window)
from common.httputil import (ensure_loopback_host, ensure_loopback_url,
                             filter_request_headers, filter_response_headers,
                             local_session, raw_path_and_query)
from gateway import storage as st

UPSTREAM_ALLOWED_HEADERS = {"content-type", "accept"}
log = logging.getLogger("replayshield.gateway")

PROXY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
STATIC_DIR = Path(__file__).resolve().parent / "static"
PRUNE_INTERVAL_SECONDS = 60


def _request_never_sent(exc: Exception) -> bool:
    """True only when we are certain the bank never received the request
    (TCP connection could not be established)."""
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return True
    if isinstance(exc, requests.exceptions.ConnectionError):
        reason = exc.args[0] if exc.args else None
        inner = getattr(reason, "reason", reason)
        return isinstance(inner, urllib3.exceptions.NewConnectionError)
    return False


def create_app(*, secret: bytes, backend_url: str = BANK_URL,
               db_path: str | Path | None = None,
               max_age: int = 300, max_future: int = 30,
               connect_timeout: float = 3.0, read_timeout: float = 10.0,
               checks: dict[str, bool] | None = None) -> Flask:
    """Build the gateway.

    ``checks`` exists only for the ablation experiment, e.g.
    ``{"hmac": True, "timestamp": False, "nonce": True}``. It is not exposed on
    the command line, so a real deployment always runs with every check on.
    """
    if not secret or len(secret) < 16:
        raise ValueError("HMAC secret is missing or too short")
    if max_age <= 0 or max_future <= 0:
        raise ValueError("time windows must be positive")
    backend_url = ensure_loopback_url(backend_url)
    checks = {"hmac": True, "timestamp": True, "nonce": True, **(checks or {})}
    if not all(checks.values()):
        log.warning("ABLATION MODE: security checks disabled: %s",
                    [k for k, v in checks.items() if not v])

    store = st.GatewayStore(db_path or DATA_DIR / "gateway.db")
    store.initialise()
    prune_state = {"last": 0.0}
    prune_lock = threading.Lock()

    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
    app.config["REPLAYSHIELD"] = {
        "backend_url": backend_url, "max_age": max_age, "max_future": max_future,
        "checks": checks, "store": store,
    }

    # ------------------------------------------------------------------
    def maybe_prune(conn) -> None:
        if not (checks["timestamp"] and checks["nonce"]):
            return  # without timestamps, forgetting nonces would re-open replays
        now = time.time()
        with prune_lock:
            if now - prune_state["last"] < PRUNE_INTERVAL_SECONDS:
                return
            prune_state["last"] = now
        removed = store.prune_nonces(conn, int(now) - max_age - max_future - 60)
        if removed:
            log.info("pruned %d expired nonces", removed)

    @app.route("/", defaults={"_path": ""}, methods=PROXY_METHODS)
    @app.route("/<path:_path>", methods=PROXY_METHODS)
    def protect(_path: str):
        method = request.method.upper()
        path_and_query = raw_path_and_query(request.environ)
        body = request.get_data(cache=False)          # exact raw bytes
        ts_raw = request.headers.get(signing.HEADER_TIMESTAMP)
        nonce = request.headers.get(signing.HEADER_NONCE)
        signature = request.headers.get(signing.HEADER_SIGNATURE)
        client_ip = request.remote_addr

        conn = store.connect()  # one SQLite connection per request
        try:
            def event(decision, category, status, detail, nonce_value=nonce):
                store.log_event(conn, client_ip=client_ip, method=method, path=path_and_query,
                                nonce=nonce_value, decision=decision, category=category,
                                status_code=status, detail=detail)
                level = logging.INFO if decision == "ACCEPTED" else logging.WARNING
                log.log(level, "%s %s %s %s -> %s %s (%s)", client_ip, method,
                        path_and_query, category, status, decision, detail)

            def reject(status, category, message):
                event("REJECTED", category, status, message)
                return jsonify(error=message, reason=category, gateway="ReplayShield"), status

            # Reject malformed request targets before forwarding upstream.
            if not path_and_query.startswith("/") or path_and_query.startswith("//"):
                return reject(400, st.MALFORMED_FIELDS, "invalid request target")

            # 1. Required fields and formats --------------------------------
            # The signature covers timestamp and nonce, so HMAC needs all three.
            needed = [(signing.HEADER_TIMESTAMP, ts_raw, checks["timestamp"] or checks["hmac"]),
                      (signing.HEADER_NONCE, nonce, checks["nonce"] or checks["hmac"]),
                      (signing.HEADER_SIGNATURE, signature, checks["hmac"])]
            missing = [name for name, value, required in needed if required and not value]
            if missing:
                return reject(400, st.MISSING_FIELDS, "missing authentication header(s): "
                              + ", ".join(missing))
            if ts_raw is not None and not signing.TIMESTAMP_RE.match(ts_raw):
                return reject(400, st.MALFORMED_FIELDS, "timestamp must be integer Unix seconds")
            if nonce is not None and not signing.NONCE_RE.match(nonce):
                return reject(400, st.MALFORMED_FIELDS, "nonce must be 16-128 chars of [A-Za-z0-9_-]")
            if checks["hmac"] and not signing.SIGNATURE_RE.match(signature):
                return reject(400, st.MALFORMED_FIELDS, "signature must be 64 lower-case hex chars")

            # 2. HMAC signature (integrity + authenticity) -------------------
            if checks["hmac"] and not signing.verify_signature(
                    secret, method, path_and_query, ts_raw, nonce, body, signature):
                return reject(401, st.INVALID_SIGNATURE,
                              "signature verification failed (tampered request or wrong key)")

            # 3. Timestamp freshness ---------------------------------------
            if checks["timestamp"]:
                age = int(time.time()) - int(ts_raw)
                if age > max_age:
                    return reject(401, st.EXPIRED,
                                  f"timestamp expired ({age}s old, limit {max_age}s)")
                if -age > max_future:
                    return reject(401, st.FUTURE_TIMESTAMP,
                                  f"timestamp {-age}s in the future (limit {max_future}s)")

            # 4. Atomic nonce check-and-insert ---------------------------------
            reserved = False
            if checks["nonce"]:
                maybe_prune(conn)
                if not store.reserve_nonce(conn, nonce, int(ts_raw or 0), method,
                                           path_and_query, signing.body_sha256(body)):
                    return reject(409, st.REPLAY, "nonce already used: replay detected")
                reserved = True

            # 5. Forward to the protected application ------------------------
            fwd_headers = {
                key: value
                for key, value in filter_request_headers(
                    request.headers,
                    drop=signing.AUTH_HEADERS
                ).items()
                if key.lower() in UPSTREAM_ALLOWED_HEADERS
          }
            fwd_headers["X-Forwarded-For"] = client_ip or ""
            fwd_headers["X-ReplayShield-Verified"] = "1"
            try:
                with local_session() as session:
                    upstream = session.request(method, backend_url + path_and_query,
                                               data=body, headers=fwd_headers,
                                               timeout=(connect_timeout, read_timeout),
                                               allow_redirects=False)
            except Exception as exc:  # noqa: BLE001 - classify every failure
                # 6a. Backend failure: decide what happens to the nonce.
                if _request_never_sent(exc):
                    if reserved:
                        store.release_nonce(conn, nonce)
                    event("ERROR", st.BACKEND_UNAVAILABLE, 502,
                          "backend unreachable; request not delivered, nonce released")
                    return jsonify(error="protected service unavailable; the request was not "
                                         "delivered and may be retried unchanged",
                                   reason=st.BACKEND_UNAVAILABLE, retry_same_request=True,
                                   gateway="ReplayShield"), 502
                if reserved:
                    store.finalise_nonce(conn, nonce, st.UNCERTAIN, None)
                event("ERROR", st.BACKEND_UNCERTAIN, 504,
                      f"outcome unknown ({type(exc).__name__}); nonce kept consumed")
                return jsonify(error="outcome unknown: check the balance/transaction history "
                                     "before re-signing with a NEW nonce",
                               reason=st.BACKEND_UNCERTAIN, retry_same_request=False,
                               gateway="ReplayShield"), 504

            # 6b. Backend answered: the nonce is now permanently used.
            if upstream.status_code >= 500:
                if reserved:
                    store.finalise_nonce(conn, nonce, st.UNCERTAIN, upstream.status_code)
                event("ERROR", st.BACKEND_UNCERTAIN, upstream.status_code,
                      "backend 5xx; outcome uncertain, nonce kept consumed")
            else:
                if reserved:
                    store.finalise_nonce(conn, nonce, st.CONSUMED, upstream.status_code)
                event("ACCEPTED", st.ACCEPTED, upstream.status_code,
                      f"forwarded; backend answered {upstream.status_code}")

            resp = Response(upstream.content, status=upstream.status_code,
                            headers=filter_response_headers(upstream.headers))
            resp.headers["X-ReplayShield"] = "verified"
            return resp
        finally:
            conn.close()

    # ---------------- monitoring -----------------------------------------
    @app.get("/gateway/health")
    def health():
        return jsonify(status="ok", backend=backend_url, max_age=max_age,
                       max_future=max_future, checks=checks)

    @app.get("/gateway/stats")
    def stats():
        return jsonify(store.stats())

    @app.get("/gateway/events")
    def events():
        limit = max(1, min(request.args.get("limit", 50, type=int), 500))
        return jsonify(store.recent_events(limit))

    @app.get("/dashboard")
    def dashboard():
        return send_from_directory(STATIC_DIR, "dashboard.html")

    @app.get("/dashboard/<path:filename>")
    def dashboard_assets(filename: str):
        return send_from_directory(STATIC_DIR, filename)

    return app


def _configure_logging() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    file_handler = RotatingFileHandler(LOG_DIR / "replayshield_security.log",
                                       maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    file_handler.setFormatter(fmt)
    console = logging.StreamHandler()
    console.setFormatter(fmt)
    root = logging.getLogger("replayshield")
    root.setLevel(logging.INFO)
    root.addHandler(file_handler)
    root.addHandler(console)


def main() -> None:
    parser = argparse.ArgumentParser(description="ReplayShield security gateway")
    parser.add_argument("--host", default=LOCALHOST)
    parser.add_argument("--port", type=int, default=GATEWAY_PORT)
    parser.add_argument("--backend", default=BANK_URL)
    parser.add_argument("--db", default=str(DATA_DIR / "gateway.db"))
    args = parser.parse_args()
    ensure_loopback_host(args.host)
    _configure_logging()
    max_age, max_future = get_time_window()
    app = create_app(secret=get_secret(), backend_url=args.backend, db_path=args.db,
                     max_age=max_age, max_future=max_future)
    print(f"[gateway] ReplayShield on http://{args.host}:{args.port} -> {args.backend} "
          f"(window -{max_age}s/+{max_future}s); dashboard: http://{args.host}:{args.port}/dashboard")
    app.run(host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
