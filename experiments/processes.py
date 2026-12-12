"""Start the four demo servers as separate OS processes on their fixed ports.

    bank          127.0.0.1:5001
    ReplayShield  127.0.0.1:8000  -> bank
    proxy (gw)    127.0.0.1:8080  -> ReplayShield
    proxy (bank)  127.0.0.1:8081  -> bank
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import requests

from common.config import (BANK_PORT, GATEWAY_PORT, LOCALHOST, LOG_DIR,
                           PROJECT_ROOT, PROXY_BANK_PORT, PROXY_GATEWAY_PORT)


def port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex((LOCALHOST, port)) == 0


def stack_commands(data_dir: Path) -> list[tuple[str, list[str], str]]:
    py = sys.executable
    capture = str(data_dir / "captured.json")
    return [
        ("bank", [py, "-m", "bank.app", "--db", str(data_dir / "bank.db")],
         f"http://{LOCALHOST}:{BANK_PORT}/balance"),
        ("gateway", [py, "-m", "gateway.app", "--db", str(data_dir / "gateway.db")],
         f"http://{LOCALHOST}:{GATEWAY_PORT}/gateway/health"),
        ("proxy-gateway", [py, "-m", "attacker.proxy", "--port", str(PROXY_GATEWAY_PORT),
                           "--target", "gateway", "--capture-file", capture],
         f"http://{LOCALHOST}:{PROXY_GATEWAY_PORT}/__proxy__/health"),
        ("proxy-bank", [py, "-m", "attacker.proxy", "--port", str(PROXY_BANK_PORT),
                        "--target", "bank", "--capture-file", capture],
         f"http://{LOCALHOST}:{PROXY_BANK_PORT}/__proxy__/health"),
    ]


def start_stack(data_dir: Path, env: dict | None = None) -> list[subprocess.Popen]:
    busy = [p for p in (BANK_PORT, GATEWAY_PORT, PROXY_GATEWAY_PORT, PROXY_BANK_PORT)
            if port_in_use(p)]
    if busy:
        raise RuntimeError(f"port(s) {busy} already in use; stop the other servers first")
    data_dir.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, **(env or {}), "PYTHONPATH": str(PROJECT_ROOT),
           "PYTHONUNBUFFERED": "1"}
    procs = []
    try:
        for name, cmd, health_url in stack_commands(data_dir):
            log_file = open(LOG_DIR / f"{name}.out.log", "w", encoding="utf-8")
            proc = subprocess.Popen(cmd, cwd=PROJECT_ROOT, env=env, stdout=log_file,
                                    stderr=subprocess.STDOUT)
            proc.name, proc.log_file = name, log_file
            procs.append(proc)
            _wait_ready(proc, health_url)
    except Exception:
        stop_stack(procs)
        raise
    return procs


def _wait_ready(proc: subprocess.Popen, url: str, timeout: float = 20) -> None:
    session = requests.Session()
    session.trust_env = False
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{proc.name} exited early; see logs/{proc.name}.out.log")
        try:
            if session.get(url, timeout=1).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"{proc.name} did not become ready at {url}")


def stop_stack(procs: list[subprocess.Popen]) -> None:
    for proc in reversed(procs):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        proc.log_file.close()
