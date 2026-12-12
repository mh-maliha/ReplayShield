"""SQLite persistence for ReplayShield: nonce ledger + security event log.

Nonce life cycle (see README "Nonce consumption vs. forwarding")::

    (absent) --INSERT--> PENDING --backend answered (<500)--> CONSUMED
                            |---backend unreachable, request NOT sent--> (deleted / released)
                            '---timeout, 5xx, crash, unknown outcome---> UNCERTAIN

The UNIQUE constraint on ``nonces.nonce`` is the atomic "check and insert":
of any number of concurrent requests carrying the same nonce, exactly one
INSERT succeeds. Every caller opens its own connection (one per request).
"""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path

PENDING, CONSUMED, UNCERTAIN = "PENDING", "CONSUMED", "UNCERTAIN"

# Event categories
ACCEPTED = "ACCEPTED"
REPLAY = "REPLAY"
INVALID_SIGNATURE = "INVALID_SIGNATURE"
EXPIRED = "EXPIRED"
FUTURE_TIMESTAMP = "FUTURE_TIMESTAMP"
MISSING_FIELDS = "MISSING_FIELDS"
MALFORMED_FIELDS = "MALFORMED_FIELDS"
BACKEND_UNAVAILABLE = "BACKEND_UNAVAILABLE"
BACKEND_UNCERTAIN = "BACKEND_UNCERTAIN"

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS nonces (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    nonce         TEXT    NOT NULL UNIQUE,
    request_ts    INTEGER NOT NULL,
    received_at   REAL    NOT NULL,
    method        TEXT    NOT NULL,
    path          TEXT    NOT NULL,
    body_sha256   TEXT    NOT NULL,
    status        TEXT    NOT NULL CHECK (status IN ('{PENDING}', '{CONSUMED}', '{UNCERTAIN}')),
    backend_status INTEGER,
    updated_at    REAL    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nonces_request_ts ON nonces(request_ts);

CREATE TABLE IF NOT EXISTS security_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  REAL    NOT NULL,
    client_ip   TEXT,
    method      TEXT,
    path        TEXT,
    nonce       TEXT,
    decision    TEXT    NOT NULL,   -- ACCEPTED | REJECTED | ERROR
    category    TEXT    NOT NULL,
    status_code INTEGER NOT NULL,
    detail      TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_category ON security_events(category);
"""


class GatewayStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)

    # -- connections -----------------------------------------------------
    def connect(self) -> sqlite3.Connection:
        """A fresh connection. The gateway opens one per request."""
        conn = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)  # autocommit
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    def initialise(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self.connect()
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
            # A PENDING row at start-up means the gateway stopped while a request
            # was in flight. We cannot know whether the bank executed it, so keep
            # the nonce blocked (fail safe: never risk a double transaction).
            conn.execute("UPDATE nonces SET status = ?, updated_at = ? WHERE status = ?",
                         (UNCERTAIN, time.time(), PENDING))
        finally:
            conn.close()

    # -- nonce ledger ------------------------------------------------------
    @staticmethod
    def reserve_nonce(conn: sqlite3.Connection, nonce: str, request_ts: int,
                      method: str, path: str, body_hash: str) -> bool:
        """Atomically claim a nonce. False means it was already used (replay)."""
        now = time.time()
        try:
            conn.execute(
                "INSERT INTO nonces(nonce, request_ts, received_at, method, path, "
                "body_sha256, status, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (nonce, request_ts, now, method, path, body_hash, PENDING, now))
            return True
        except sqlite3.IntegrityError:
            return False

    @staticmethod
    def finalise_nonce(conn: sqlite3.Connection, nonce: str, status: str,
                       backend_status: int | None) -> None:
        conn.execute("UPDATE nonces SET status = ?, backend_status = ?, updated_at = ? "
                     "WHERE nonce = ?", (status, backend_status, time.time(), nonce))

    @staticmethod
    def release_nonce(conn: sqlite3.Connection, nonce: str) -> None:
        """Undo a reservation; only used when the request provably never left."""
        conn.execute("DELETE FROM nonces WHERE nonce = ? AND status = ?", (nonce, PENDING))

    @staticmethod
    def prune_nonces(conn: sqlite3.Connection, oldest_acceptable_ts: int) -> int:
        """Forget nonces whose timestamp can no longer pass the freshness check.

        Safe only while timestamp validation is enabled: a replay of a pruned
        nonce would be rejected as EXPIRED anyway.
        """
        cur = conn.execute("DELETE FROM nonces WHERE request_ts < ? AND status != ?",
                           (oldest_acceptable_ts, PENDING))
        return cur.rowcount

    # -- security events ----------------------------------------------------
    @staticmethod
    def log_event(conn: sqlite3.Connection, *, client_ip: str | None, method: str,
                  path: str, nonce: str | None, decision: str, category: str,
                  status_code: int, detail: str = "") -> None:
        conn.execute(
            "INSERT INTO security_events(created_at, client_ip, method, path, nonce, "
            "decision, category, status_code, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (time.time(), client_ip, method, path[:500], (nonce or "")[:128] or None,
             decision, category, status_code, detail[:500]))

    def stats(self) -> dict:
        conn = self.connect()
        try:
            by_cat = {r["category"]: r["n"] for r in conn.execute(
                "SELECT category, COUNT(*) AS n FROM security_events GROUP BY category")}
            by_decision = {r["decision"]: r["n"] for r in conn.execute(
                "SELECT decision, COUNT(*) AS n FROM security_events GROUP BY decision")}
            by_nonce_status = {r["status"]: r["n"] for r in conn.execute(
                "SELECT status, COUNT(*) AS n FROM nonces GROUP BY status")}
        finally:
            conn.close()
        return {
            "total_requests": sum(by_decision.values()),
            "accepted_requests": by_decision.get("ACCEPTED", 0),
            "rejected_requests": by_decision.get("REJECTED", 0),
            "backend_errors": by_decision.get("ERROR", 0),
            "replay_attempts": by_cat.get(REPLAY, 0),
            "invalid_signatures": by_cat.get(INVALID_SIGNATURE, 0),
            "expired_requests": by_cat.get(EXPIRED, 0),
            "future_timestamps": by_cat.get(FUTURE_TIMESTAMP, 0),
            "missing_or_malformed": by_cat.get(MISSING_FIELDS, 0) + by_cat.get(MALFORMED_FIELDS, 0),
            "by_category": by_cat,
            "tracked_nonces": by_nonce_status,
        }

    def recent_events(self, limit: int = 50) -> list[dict]:
        conn = self.connect()
        try:
            return [dict(r) for r in conn.execute(
                "SELECT id, created_at, client_ip, method, path, nonce, decision, "
                "category, status_code, detail FROM security_events "
                "ORDER BY id DESC LIMIT ?", (limit,))]
        finally:
            conn.close()
