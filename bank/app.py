"""Component 1: a deliberately VULNERABLE simulated bank.

* No authentication, no nonce, no timestamp, no idempotency.
* Every POST /transfer that is well-formed is executed, including exact
  duplicates. This is the baseline vulnerability that ReplayShield protects.

Simulated money only. Binds to 127.0.0.1 and must never be exposed publicly.
"""
from __future__ import annotations

import argparse
import sqlite3
import time
from pathlib import Path

from flask import Flask, jsonify, request

from common.config import BANK_PORT, DATA_DIR, LOCALHOST
from common.httputil import ensure_loopback_host

INITIAL_ACCOUNTS = {
    "maliha": 500_000,
    "maimuna": 20_000,
    "alice": 10_000,
    "bob": 1_000,
    "soha": 20_000,
    "farin": 15_000,
    "anika": 60_000,
    "tinni": 15_000,
    "tamim": 19_000,
}
MAX_AMOUNT = 1_000_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    name    TEXT PRIMARY KEY,
    balance INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  REAL    NOT NULL,
    from_acct   TEXT    NOT NULL,
    to_acct     TEXT    NOT NULL,
    amount      INTEGER NOT NULL,
    memo        TEXT
);
"""


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def reset_database(db_path: Path) -> None:
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM transactions")
        conn.execute("DELETE FROM accounts")
        conn.executemany("INSERT INTO accounts(name, balance) VALUES (?, ?)",
                         INITIAL_ACCOUNTS.items())
        conn.execute("COMMIT")
    finally:
        conn.close()


def init_database(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = _connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        empty = conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0
    finally:
        conn.close()
    if empty:
        reset_database(db_path)


def create_app(db_path: str | Path | None = None) -> Flask:
    db_path = Path(db_path) if db_path else DATA_DIR / "bank.db"
    init_database(db_path)

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

    @app.post("/transfer")
    def transfer():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="body must be a JSON object"), 400
        src = data.get("from", "maliha")
        dst = data.get("to")
        amount = data.get("amount")
        memo = data.get("memo")
        if not isinstance(src, str) or not isinstance(dst, str) or src == dst:
            return jsonify(error="'from' and 'to' must be two different account names"), 400
        if isinstance(amount, bool) or not isinstance(amount, int) or not 0 < amount <= MAX_AMOUNT:
            return jsonify(error=f"'amount' must be an integer between 1 and {MAX_AMOUNT}"), 400
        if memo is not None and not isinstance(memo, str):
            return jsonify(error="'memo' must be a string"), 400

        conn = _connect(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            rows = {r["name"]: r["balance"] for r in conn.execute(
                "SELECT name, balance FROM accounts WHERE name IN (?, ?)", (src, dst))}
            if src not in rows or dst not in rows:
                conn.execute("ROLLBACK")
                return jsonify(error="unknown account"), 404
            if rows[src] < amount:
                conn.execute("ROLLBACK")
                return jsonify(error="insufficient funds", balance=rows[src]), 400
            conn.execute("UPDATE accounts SET balance = balance - ? WHERE name = ?", (amount, src))
            conn.execute("UPDATE accounts SET balance = balance + ? WHERE name = ?", (amount, dst))
            cur = conn.execute(
                "INSERT INTO transactions(created_at, from_acct, to_acct, amount, memo) "
                "VALUES (?, ?, ?, ?, ?)", (time.time(), src, dst, amount, memo))
            new_balance = conn.execute(
                "SELECT balance FROM accounts WHERE name = ?", (src,)).fetchone()[0]
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        return jsonify({"status": "ok", "transaction_id": cur.lastrowid, "from": src,
                        "to": dst, "amount": amount, "balance": new_balance}), 200

    @app.get("/balance")
    def balance():
        account = request.args.get("account", "maliha")
        conn = _connect(db_path)
        try:
            row = conn.execute("SELECT balance FROM accounts WHERE name = ?", (account,)).fetchone()
            if row is None:
                return jsonify(error="unknown account"), 404
            tx_count = conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
            recent = [dict(r) for r in conn.execute(
                "SELECT id, created_at, from_acct, to_acct, amount, memo "
                "FROM transactions ORDER BY id DESC LIMIT 10")]
        finally:
            conn.close()
        return jsonify(account=account, balance=row["balance"],
                       transaction_count=tx_count, recent_transactions=recent)

    @app.post("/admin/reset")
    def admin_reset():
        """Demo helper: restore the initial balances. Local use only."""
        reset_database(db_path)
        return jsonify(status="reset", accounts=INITIAL_ACCOUNTS)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Vulnerable demo bank (simulated money)")
    parser.add_argument("--host", default=LOCALHOST)
    parser.add_argument("--port", type=int, default=BANK_PORT)
    parser.add_argument("--db", default=str(DATA_DIR / "bank.db"))
    args = parser.parse_args()
    ensure_loopback_host(args.host)
    app = create_app(args.db)
    print(f"[bank] VULNERABLE demo bank on http://{args.host}:{args.port} (db={args.db})")
    app.run(host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
