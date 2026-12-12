"""Component 3a: a man-in-the-middle capture proxy (localhost only).

It sits between the client and a selected destination (the vulnerable bank or
ReplayShield). It forwards every request unchanged and records the raw request,
including the authentication headers, in a JSON capture file.

Usage:
    python -m attacker.proxy --port 8080 --target gateway   # in front of ReplayShield
    python -m attacker.proxy --port 8081 --target bank      # in front of the bank
"""
from __future__ import annotations

import argparse
import base64
import json
import threading
import time
from pathlib import Path

from flask import Flask, Response, jsonify, request

from common import signing
from common.config import (BANK_URL, DATA_DIR, GATEWAY_URL, LOCALHOST,
                           PROXY_GATEWAY_PORT)
from common.httputil import (ensure_loopback_host, ensure_loopback_url,
                             filter_request_headers, filter_response_headers,
                             local_session, raw_path_and_query)

TARGETS = {"bank": BANK_URL, "gateway": GATEWAY_URL}
DEFAULT_CAPTURE_FILE = DATA_DIR / "captured.json"


def load_captures(capture_file: str | Path) -> list[dict]:
    path = Path(capture_file)
    if not path.is_file():
        return []
    return json.loads(path.read_text(encoding="utf-8") or "[]")


def create_app(target_url: str, capture_file: str | Path = DEFAULT_CAPTURE_FILE) -> Flask:
    target_url = ensure_loopback_url(target_url)
    capture_file = Path(capture_file)
    capture_file.parent.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    app = Flask(__name__, static_folder=None)

    def record(entry: dict) -> int:
        with lock:
            captures = load_captures(capture_file)
            entry["capture_id"] = len(captures) + 1
            captures.append(entry)
            tmp = capture_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(captures, indent=2), encoding="utf-8")
            tmp.replace(capture_file)
            return entry["capture_id"]

    @app.get("/__proxy__/health")
    def health():
        return jsonify(status="ok", target=target_url, capture_file=str(capture_file))

    @app.route("/", defaults={"_path": ""}, methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    @app.route("/<path:_path>", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    def intercept(_path: str):
        path_and_query = raw_path_and_query(request.environ)
        body = request.get_data(cache=False)
        headers = filter_request_headers(request.headers)
        capture_id = record({
            "captured_at": time.time(),
            "target": target_url,
            "method": request.method,
            "path": path_and_query,
            "headers": headers,
            "auth_headers": {h: request.headers.get(h) for h in signing.AUTH_HEADERS},
            "body_b64": base64.b64encode(body).decode("ascii"),
            "body_text": body.decode("utf-8", errors="replace"),
        })
        print(f"[proxy] captured #{capture_id}: {request.method} {path_and_query} "
              f"nonce={request.headers.get(signing.HEADER_NONCE)}")
        with local_session() as session:
            upstream = session.request(request.method, target_url + path_and_query,
                                       data=body, headers=headers, timeout=15,
                                       allow_redirects=False)
        return Response(upstream.content, status=upstream.status_code,
                        headers=filter_response_headers(upstream.headers))

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Attacker capture proxy (localhost only)")
    parser.add_argument("--host", default=LOCALHOST)
    parser.add_argument("--port", type=int, default=PROXY_GATEWAY_PORT)
    parser.add_argument("--target", default="gateway",
                        help="'bank', 'gateway' or an explicit http://127.0.0.1:PORT URL")
    parser.add_argument("--capture-file", default=str(DEFAULT_CAPTURE_FILE))
    args = parser.parse_args()
    ensure_loopback_host(args.host)
    target = TARGETS.get(args.target, args.target)
    app = create_app(target, args.capture_file)
    print(f"[proxy] attacker proxy on http://{args.host}:{args.port} -> {target} "
          f"(capturing to {args.capture_file})")
    app.run(host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
