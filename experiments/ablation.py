"""Ablation: why HMAC, timestamp AND nonce checks are each necessary.

Each gateway configuration disables one check. Four attacks are run against
each, and we record whether the attack made the bank execute an extra
transaction ("BREACH") or not ("blocked").

    python -m experiments.ablation

Runs entirely in-process on random loopback ports with temporary databases.
"""
from __future__ import annotations

import json
import secrets
import tempfile
import time
from pathlib import Path

from client import bank_client
from common import signing
from common.config import RESULTS_DIR
from common.httputil import local_session
from experiments.harness import bank_and_gateway

MAX_AGE = 3      # short window so the "stale replay" attack takes seconds, not minutes
MAX_FUTURE = 3

CONFIGS = {
    "full (all checks)": {"hmac": True, "timestamp": True, "nonce": True},
    "no HMAC": {"hmac": False, "timestamp": True, "nonce": True},
    "no timestamp": {"hmac": True, "timestamp": False, "nonce": True},
    "no nonce": {"hmac": True, "timestamp": True, "nonce": False},
}

ATTACKS = {
    "exact_replay": "Replay the captured request immediately (same nonce, same signature)",
    "stale_replay": f"Replay an old capture after the nonce store forgot it "
                    f"(nonce retention expired / gateway DB reset), age > {MAX_AGE}s",
    "tampered_body": "Intercept a request, change the amount, keep the original headers",
    "forged_fresh_headers": "Replay with a fresh nonce + current timestamp the attacker "
                            "made up, keeping the old signature",
}

PAYLOAD = {"from": "maliha", "to": "maimuna", "amount": 100}


def _tx_count(bank_url: str) -> int:
    with local_session() as s:
        return s.get(f"{bank_url}/balance", timeout=5).json()["transaction_count"]


def _clone(prepared, body: bytes | None = None, **header_overrides):
    p = prepared.copy()
    if body is not None:
        p.body = body
        p.headers["Content-Length"] = str(len(body))
    p.headers.update(header_overrides)
    return p


def run_attack(attack: str, bank, gateway, secret: bytes) -> dict:
    """Return the attack outcome. The legitimate request does not count."""
    payload = PAYLOAD
    legit = bank_client.build_signed_request(gateway.url, "POST", "/transfer",
                                             json_body=payload, secret=secret)
    if attack == "tampered_body":
        # The attacker blocks the original and sends a modified copy instead.
        before = _tx_count(bank.url)
        evil = _clone(legit, body=bank_client.encode_json({**payload, "amount": 9000}))
        resp = bank_client.send(evil)
    else:
        assert bank_client.send(legit).status_code == 200, "legitimate request failed"
        before = _tx_count(bank.url)
        if attack == "exact_replay":
            resp = bank_client.send(legit)
        elif attack == "stale_replay":
            time.sleep(MAX_AGE + 1.5)
            store = gateway.app.config["REPLAYSHIELD"]["store"]
            conn = store.connect()
            conn.execute("DELETE FROM nonces")   # bounded nonce retention
            conn.close()
            resp = bank_client.send(legit)
        elif attack == "forged_fresh_headers":
            resp = bank_client.send(_clone(legit, **{
                signing.HEADER_NONCE: signing.new_nonce(),
                signing.HEADER_TIMESTAMP: signing.current_timestamp()}))
        else:
            raise ValueError(attack)
    executed = _tx_count(bank.url) - before
    reason = resp.json().get("reason") if resp.status_code != 200 else None
    return {"status": resp.status_code, "reason": reason, "extra_transactions": executed,
            "breach": executed > 0}


def run_ablation(verbose: bool = True) -> dict:
    secret = secrets.token_bytes(32)
    matrix: dict[str, dict[str, dict]] = {}
    for config_name, checks in CONFIGS.items():
        matrix[config_name] = {}
        for attack in ATTACKS:
            with tempfile.TemporaryDirectory() as tmp, bank_and_gateway(
                    Path(tmp), secret, max_age=MAX_AGE, max_future=MAX_FUTURE,
                    checks=checks) as (bank, gateway):
                matrix[config_name][attack] = run_attack(attack, bank, gateway, secret)
    if verbose:
        print_matrix(matrix)
    return matrix


def print_matrix(matrix: dict) -> None:
    print("\nAttacks:")
    for key, text in ATTACKS.items():
        print(f"  {key:<22} {text}")
    width = 24
    print("\n" + "configuration".ljust(20) + "".join(a.ljust(width) for a in ATTACKS))
    for config_name, row in matrix.items():
        cells = []
        for attack in ATTACKS:
            r = row[attack]
            label = "BREACH" if r["breach"] else f"blocked {r['status']}"
            cells.append(label.ljust(width))
        print(config_name.ljust(20) + "".join(cells))
    print("\nBREACH = the bank executed a transaction the legitimate user did not intend.")


def main() -> None:
    matrix = run_ablation()
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = RESULTS_DIR / "ablation.json"
    out.write_text(json.dumps({"attacks": ATTACKS, "configs": CONFIGS, "matrix": matrix},
                              indent=2), encoding="utf-8")
    print(f"Written to {out}")


if __name__ == "__main__":
    main()
