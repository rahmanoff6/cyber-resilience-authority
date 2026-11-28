"""Forgot the password? Run this on the computer that runs the platform:

    venv\\Scripts\\python.exe scripts\\reset_owner.py      (Linux/macOS: venv/bin/python scripts/reset_owner.py)

It removes the owner account (your scan history stays). Then open http://127.0.0.1:8000 on this
computer and create the account again. Everyone signed in is signed out at once.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import auth  # noqa: E402


def main() -> None:
    if not auth.account_exists():
        print("There is no owner account yet. Open http://127.0.0.1:8000 on this computer to create it.")
        return
    if input("Remove the owner account and create a new one? Type yes: ").strip().lower() != "yes":
        print("Nothing was changed.")
        return
    auth.ACCOUNT_FILE.unlink()
    print("Removed. Open http://127.0.0.1:8000 on this computer to create the new account.")


if __name__ == "__main__":
    main()
