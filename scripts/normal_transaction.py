"""Interactive legitimate transaction demo through ReplayShield."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

# Allow running this script directly from the project root.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from common.config import DATA_DIR, GATEWAY_URL
from client import bank_client


def get_accounts():
    db_path = DATA_DIR / "bank.db"
    if not db_path.exists():
        raise FileNotFoundError(f"Bank database not found: {db_path}")

    # Read-only connection: this script never modifies the database directly.
    conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT name FROM accounts ORDER BY name"
        ).fetchall()
        return [row[0] for row in rows]
    finally:
        conn.close()


def show_balance(account):
    response = bank_client.balance(GATEWAY_URL, account=account)
    if response.status_code != 200:
        print(f"Could not retrieve {account}'s balance: HTTP {response.status_code}")
        return None

    data = response.json()
    return data.get("balance")


def main():
    print("\n========================================")
    print("       REPLAYSHIELD NORMAL TRANSACTION")
    print("========================================")

    try:
        accounts = get_accounts()
    except Exception as exc:
        print(f"Could not load accounts: {exc}")
        return

    print("\nAvailable accounts:")
    for account in accounts:
        print(f" - {account}")

    sender = input("\nSender: ").strip().lower()
    receiver = input("Receiver: ").strip().lower()

    if sender not in accounts or receiver not in accounts:
        print("Error: Please select accounts from the available list.")
        return

    if sender == receiver:
        print("Error: Sender and receiver must be different.")
        return

    try:
        amount = int(input("Amount (BDT): ").strip())
        if amount <= 0:
            print("Error: Amount must be greater than zero.")
            return
    except ValueError:
        print("Error: Please enter a valid whole-number amount.")
        return

    memo = input("Memo (optional): ").strip()

    print("\nChecking ReplayShield gateway...")
    try:
        import requests
        health = requests.get(
            GATEWAY_URL + "/gateway/health", timeout=5
        )
        health.raise_for_status()
        health_data = health.json()
        if health_data.get("status") != "ok":
            print("Error: ReplayShield gateway is not healthy.")
            return
    except Exception as exc:
        print(f"Cannot connect to ReplayShield: {exc}")
        return

    print("\nChecking balances...")
    before_sender = show_balance(sender)
    before_receiver = show_balance(receiver)

    if before_sender is None or before_receiver is None:
        print("Could not verify balances. Transaction cancelled.")
        return

    print(f"{sender} balance: BDT {before_sender}")
    print(f"{receiver} balance: BDT {before_receiver}")

    print("\nSending signed transaction through ReplayShield...")

    try:
        response = bank_client.transfer(
            GATEWAY_URL,
            to=receiver,
            amount=amount,
            sender=sender,
            memo=memo or None,
        )
    except Exception as exc:
        print(f"Request failed: {exc}")
        return

    print(f"\nHTTP Status: {response.status_code}")

    try:
        result = response.json()
    except ValueError:
        print(response.text)
        return

    if response.status_code == 200:
        print("\nTRANSACTION SUCCESSFUL")
        print(f"Transaction ID: {result.get('transaction_id')}")
        print(f"From: {sender}")
        print(f"To: {receiver}")
        print(f"Amount: BDT {amount}")
        print(f"Memo: {memo or '(none)'}")

        after_sender = show_balance(sender)
        after_receiver = show_balance(receiver)

        print("\nUpdated balances:")
        print(f"{sender}: BDT {after_sender}")
        print(f"{receiver}: BDT {after_receiver}")
    else:
        print("\nTRANSACTION REJECTED")
        print(result)


if __name__ == "__main__":
    main()
