"""Start bank, ReplayShield and both attacker proxies; Ctrl+C stops them all.

    python scripts/start_servers.py
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common.config import DATA_DIR, LOG_DIR, get_secret  # noqa: E402
from experiments.processes import start_stack, stop_stack  # noqa: E402


def main() -> None:
    get_secret()  # fail early with a clear message if the secret is missing
    procs = start_stack(DATA_DIR)
    print("All servers running (localhost only):")
    print("  Vulnerable bank     http://127.0.0.1:5001   (GET /balance, POST /transfer)")
    print("  ReplayShield        http://127.0.0.1:8000   -> bank")
    print("  Dashboard           http://127.0.0.1:8000/dashboard")
    print("  Attacker proxy      http://127.0.0.1:8080   -> ReplayShield")
    print("  Attacker proxy      http://127.0.0.1:8081   -> bank (no protection)")
    print(f"Server output: {LOG_DIR}\\*.out.log   Press Ctrl+C to stop.")
    try:
        while all(p.poll() is None for p in procs):
            time.sleep(1)
        print("A server exited unexpectedly; shutting down.")
    except KeyboardInterrupt:
        pass
    finally:
        stop_stack(procs)
        print("Stopped.")


if __name__ == "__main__":
    main()
