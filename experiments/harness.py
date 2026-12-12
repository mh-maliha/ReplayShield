"""Run the components in background threads on free loopback ports.

Used by the pytest suite and the ablation experiment so that they never clash
with servers you may already be running on 5001/8000/8080.
"""
from __future__ import annotations

import logging
import threading
from contextlib import contextmanager
from pathlib import Path

from werkzeug.serving import make_server

from bank.app import create_app as create_bank
from common.config import LOCALHOST
from gateway.app import create_app as create_gateway

# Keep experiment/test output readable: no per-request access logs.
logging.getLogger("werkzeug").setLevel(logging.ERROR)
logging.getLogger("replayshield").setLevel(logging.ERROR)


class ServerThread(threading.Thread):
    def __init__(self, app, port: int = 0):
        super().__init__(daemon=True)
        self.app = app
        self.server = make_server(LOCALHOST, port, app, threaded=True)
        self.port = self.server.server_port
        self.url = f"http://{LOCALHOST}:{self.port}"

    def run(self) -> None:
        self.server.serve_forever()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@contextmanager
def running(app, port: int = 0):
    server = ServerThread(app, port)
    server.start()
    try:
        yield server
    finally:
        server.stop()


@contextmanager
def bank_and_gateway(workdir: Path, secret: bytes, *, max_age: int = 300,
                     max_future: int = 30, checks: dict | None = None,
                     read_timeout: float = 10.0):
    """Yield (bank_server, gateway_server) with fresh databases in workdir."""
    workdir = Path(workdir)
    with running(create_bank(workdir / "bank.db")) as bank:
        gw_app = create_gateway(secret=secret, backend_url=bank.url,
                                db_path=workdir / "gateway.db", max_age=max_age,
                                max_future=max_future, checks=checks,
                                read_timeout=read_timeout)
        with running(gw_app) as gateway:
            yield bank, gateway
