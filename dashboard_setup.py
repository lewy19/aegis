"""Initialize the dashboard password using prompts from a local terminal."""

from __future__ import annotations

import argparse
import getpass
import os
from pathlib import Path

from dotenv import set_key

from aegis.api.dashboard_api import DashboardAuth


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Set the single-user Aegis dashboard password."
    )
    parser.add_argument(
        "--enable-totp",
        action="store_true",
        help="Generate a TOTP secret to add to .env.",
    )
    args = parser.parse_args()

    auth = DashboardAuth(os.getenv("AEGIS_DB", "aegis.db"))
    password = getpass.getpass("New dashboard password (14+ characters): ")
    repeated = getpass.getpass("Repeat password: ")
    if password != repeated:
        raise SystemExit("Passwords do not match.")
    try:
        auth.set_password(password)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    if args.enable_totp:
        enable_totp()

    print("Dashboard password initialized in the configured SQLite database.")


def enable_totp() -> None:
    import pyotp

    env_path = Path(__file__).resolve().with_name(".env")
    env_path.touch(exist_ok=True)
    secret = pyotp.random_base32()
    set_key(str(env_path), "DASHBOARD_TOTP_SECRET", secret)
    set_key(str(env_path), "DASHBOARD_TOTP_ENABLED", "true")
    print("TOTP enabled. Add this account to your authenticator using this URI:")
    print(pyotp.TOTP(secret).provisioning_uri(name="Aegis", issuer_name="Aegis"))


if __name__ == "__main__":
    main()
