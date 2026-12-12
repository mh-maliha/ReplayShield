"""Run demonstration experiments A, B and C against the real servers.

    python -m experiments.run_experiments           # servers already running
    python -m experiments.run_experiments --spawn   # start + stop servers itself

A: capture-and-replay straight against the vulnerable bank
B: the same attack, with ReplayShield in front of the bank
C: invalid / tampered requests sent to ReplayShield
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import time
from pathlib import Path

from attacker import replay
from client import bank_client
from common import signing
from common.config import (BANK_URL, DATA_DIR, GATEWAY_URL, LOCALHOST,
                           PROXY_BANK_PORT, PROXY_GATEWAY_PORT, RESULTS_DIR,
                           get_secret)
from common.httputil import local_session

PROXY_TO_BANK = f"http://{LOCALHOST}:{PROXY_BANK_PORT}"
PROXY_TO_GATEWAY = f"http://{LOCALHOST}:{PROXY_GATEWAY_PORT}"
REPLAYS = 4


def banner(title: str) -> None:
    print("\n" + "=" * 78 + f"\n{title}\n" + "=" * 78)


def reset_bank() -> None:
    with local_session() as s:
        s.post(f"{BANK_URL}/admin/reset", timeout=5).raise_for_status()


def experiment_a(capture_file: Path) -> dict:
    banner("Experiment A: replay attack directly against the VULNERABLE bank")
    reset_bank()
    result = replay.run(PROXY_TO_BANK, sign=False, count=REPLAYS, amount=100, to="maimuna",
                        capture_file=capture_file)
    result["passed"] = result["times_processed"] == 1 + REPLAYS
    print(f"Expected: original + {REPLAYS} replays all executed -> "
          f"{'CONFIRMED (vulnerable)' if result['passed'] else 'UNEXPECTED'}")
    return result


def experiment_b(capture_file: Path) -> dict:
    banner("Experiment B: the same attack through ReplayShield")
    reset_bank()
    result = replay.run(PROXY_TO_GATEWAY, sign=True, count=REPLAYS, amount=100, to="maimuna",
                        capture_file=capture_file)
    result["passed"] = (result["original_status"] == 200
                        and all(a["status"] == 409 for a in result["replays"])
                        and result["times_processed"] == 1)
    print("Expected: original accepted, every replay rejected with 409, bank executes once -> "
          f"{'PASS' if result['passed'] else 'FAIL'}")
    return result


def experiment_c(secret: bytes) -> list[dict]:
    banner("Experiment C: invalid requests sent to ReplayShield")
    reset_bank()
    with local_session() as s:
        health = s.get(f"{GATEWAY_URL}/gateway/health", timeout=5).json()
    max_age, max_future = health["max_age"], health["max_future"]
    payload = {"from": "maliha", "to": "maimuna", "amount": 50}
    now = int(time.time())

    def signed(**kw):
        return bank_client.build_signed_request(GATEWAY_URL, "POST", "/transfer",
                                                json_body=payload, secret=secret, **kw)

    def modified_body():
        p = signed()
        p.body = bank_client.encode_json({**payload, "amount": 5000})  # attacker edits amount
        p.headers["Content-Length"] = str(len(p.body))
        return p

    def invalid_hmac():
        return bank_client.build_signed_request(GATEWAY_URL, "POST", "/transfer",
                                                json_body=payload,
                                                secret=secrets.token_bytes(32))

    def missing_nonce():
        p = signed()
        del p.headers[signing.HEADER_NONCE]
        return p

    cases = [
        ("Modified request body", modified_body, 401, "INVALID_SIGNATURE", 0),
        ("Invalid HMAC (wrong key)", invalid_hmac, 401, "INVALID_SIGNATURE", 0),
        (f"Expired timestamp (now-{max_age + 60}s, correctly signed)",
         lambda: signed(timestamp=str(now - max_age - 60)), 401, "EXPIRED", 0),
        (f"Future timestamp (now+{max_future + 60}s, correctly signed)",
         lambda: signed(timestamp=str(now + max_future + 60)), 401, "FUTURE_TIMESTAMP", 0),
        ("Missing nonce", missing_nonce, 400, "MISSING_FIELDS", 0),
        ("New valid nonce (fresh legitimate request)", signed, 200, None, 1),
    ]
    results = []
    for name, build, want_status, want_reason, want_tx in cases:
        before = replay.bank_snapshot()["transaction_count"]
        resp = bank_client.send(build())
        executed = replay.bank_snapshot()["transaction_count"] - before
        reason = resp.json().get("reason") if resp.headers.get(
            "Content-Type", "").startswith("application/json") else None
        ok = (resp.status_code == want_status and executed == want_tx
              and (want_reason is None or reason == want_reason))
        results.append({"case": name, "status": resp.status_code, "reason": reason,
                        "bank_transactions_executed": executed, "passed": ok})
        print(f"[{'PASS' if ok else 'FAIL'}] {name:<52} HTTP {resp.status_code} "
              f"{reason or '':<18} bank executed: {executed}")
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--spawn", action="store_true",
                        help="start all servers (fresh databases) and stop them afterwards")
    args = parser.parse_args()

    procs = []
    capture_file = DATA_DIR / "captured.json"
    if args.spawn:
        from experiments.processes import start_stack, stop_stack
        if not os.environ.get("REPLAYSHIELD_SECRET"):
            os.environ["REPLAYSHIELD_SECRET"] = secrets.token_hex(32)
            print("No REPLAYSHIELD_SECRET configured: using a random one for this run.")
        run_dir = DATA_DIR / f"experiment_run_{time.strftime('%Y%m%d_%H%M%S')}"
        capture_file = run_dir / "captured.json"
        print(f"Starting servers (data in {run_dir}) ...")
        procs = start_stack(run_dir)
    try:
        secret = get_secret()
        results = {
            "A_direct_attack": experiment_a(capture_file),
            "B_through_replayshield": experiment_b(capture_file),
            "C_invalid_requests": experiment_c(secret),
        }
        with local_session() as s:
            results["gateway_stats"] = s.get(f"{GATEWAY_URL}/gateway/stats", timeout=5).json()
    finally:
        if procs:
            stop_stack(procs)

    banner("Summary")
    c_ok = all(c["passed"] for c in results["C_invalid_requests"])
    print(f"A  vulnerability reproduced (bank executed {results['A_direct_attack']['times_processed']}x): "
          f"{'yes' if results['A_direct_attack']['passed'] else 'NO'}")
    print(f"B  replays blocked (bank executed {results['B_through_replayshield']['times_processed']}x): "
          f"{'PASS' if results['B_through_replayshield']['passed'] else 'FAIL'}")
    print(f"C  invalid-request cases: {'PASS' if c_ok else 'FAIL'}")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = RESULTS_DIR / "experiments_ABC.json"
    out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Detailed results written to {out}")


if __name__ == "__main__":
    main()
