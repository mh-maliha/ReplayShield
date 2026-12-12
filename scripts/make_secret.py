"""Create a git-ignored .env file containing a random REPLAYSHIELD_SECRET."""
import secrets
import sys
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"

if ENV_FILE.exists() and "--force" not in sys.argv:
    print(f"{ENV_FILE} already exists (use --force to overwrite).")
    sys.exit(0)

ENV_FILE.write_text(
    "# Local secrets for ReplayShield. Do not commit.\n"
    f"REPLAYSHIELD_SECRET={secrets.token_hex(32)}\n"
    "REPLAYSHIELD_MAX_AGE=300\n"
    "REPLAYSHIELD_MAX_FUTURE=30\n",
    encoding="utf-8",
)
print(f"Wrote a new random secret to {ENV_FILE}")
