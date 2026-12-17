"""Operator utilities for the SPYWARE console.

Usage:
    python -m console.manage reset [--root PATH] [--data-dir PATH]

Reset creates a new random operator password, disables two-factor
authentication and signs out every session. The new password is written to
console/data/initial_password.txt and printed as a file path only.
"""

import argparse
import os
from pathlib import Path

from .store import atomic_write_text, generate_password, hash_password, write_json


def reset_password(data_dir: Path) -> Path:
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(data_dir, 0o700)
    except OSError:
        pass
    password = generate_password()
    auth = {
        "password": hash_password(password),
        "totp": {"enabled": False, "secret": ""},
    }
    write_json(data_dir / "auth.json", auth, 0o600)
    write_json(data_dir / "sessions.json", {}, 0o600)
    initial = data_dir / "initial_password.txt"
    atomic_write_text(initial, password + "\n", 0o600)
    return initial


def main():
    parser = argparse.ArgumentParser(description="SPYWARE console operator tools")
    sub = parser.add_subparsers(dest="command", required=True)
    reset = sub.add_parser(
        "reset",
        help="Set a new operator password, disable 2FA and sign out all sessions.",
    )
    reset.add_argument(
        "--root",
        default=os.environ.get("SPYWARE_ROOT", str(Path(__file__).resolve().parent.parent)),
    )
    reset.add_argument("--data-dir", default=None)
    args = parser.parse_args()

    if args.command == "reset":
        data_dir = Path(args.data_dir).resolve() if args.data_dir else Path(__file__).resolve().parent / "data"
        initial = reset_password(data_dir)
        print(f"New operator password written to: {initial}")
        print("Two-factor authentication disabled. All sessions signed out.")
        print("Restart the console if it is running: systemctl --user restart spyware-console")


if __name__ == "__main__":
    main()
