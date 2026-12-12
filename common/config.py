"""Shared configuration for all ReplayShield components.

Secrets come from environment variables. For convenience a local, git-ignored
``.env`` file in the project root is also read (real environment variables
always take precedence over values in the file).
"""
from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
LOG_DIR = PROJECT_ROOT / "logs"
RESULTS_DIR = PROJECT_ROOT / "results"

# Every server in this project binds to loopback only.
LOCALHOST = "127.0.0.1"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

BANK_PORT = 5001
GATEWAY_PORT = 8000
PROXY_GATEWAY_PORT = 8080  # attacker proxy placed in front of ReplayShield
PROXY_BANK_PORT = 8081     # attacker proxy placed in front of the bank directly

BANK_URL = f"http://{LOCALHOST}:{BANK_PORT}"
GATEWAY_URL = f"http://{LOCALHOST}:{GATEWAY_PORT}"

DEFAULT_MAX_AGE = 300    # seconds a signed request stays valid
DEFAULT_MAX_FUTURE = 30  # tolerated client clock skew into the future
MIN_SECRET_LENGTH = 32


def _load_dotenv(path: Path = PROJECT_ROOT / ".env") -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()


def get_secret() -> bytes:
    """Return the shared HMAC key, or fail loudly if it is missing/weak."""
    secret = os.environ.get("REPLAYSHIELD_SECRET", "")
    if len(secret) < MIN_SECRET_LENGTH or secret.startswith("replace-with"):
        raise RuntimeError(
            "REPLAYSHIELD_SECRET is not set (or shorter than "
            f"{MIN_SECRET_LENGTH} characters). Run 'python scripts/make_secret.py' "
            "or set the environment variable."
        )
    return secret.encode("utf-8")


def env_positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    value = int(raw)
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}")
    return value


def get_time_window() -> tuple[int, int]:
    """(max_age, max_future) in seconds, both strictly positive."""
    return (
        env_positive_int("REPLAYSHIELD_MAX_AGE", DEFAULT_MAX_AGE),
        env_positive_int("REPLAYSHIELD_MAX_FUTURE", DEFAULT_MAX_FUTURE),
    )
