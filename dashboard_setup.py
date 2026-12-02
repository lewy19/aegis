"""Initialize the dashboard password from a local terminal; never accepts it as an argument."""

import argparse
import getpass
import os

from dotenv import set_key

from aegis.api.dashboard_api import DashboardAuth


def main():
    parser = argparse.ArgumentParser(
        description="Set the single-user Aegis dashboard password."
    )
    parser.add_argument(
        "--enable-totp",
        action="store_true",
        help="Generate a TOTP secret to add to .env.",
    )
    args = parser.parse_args()
    db_path = os.getenv("AEGIS_DB", "aegis.db")
    auth = DashboardAuth(db_path)
    first = getpass.getpass("New dashboard password (14+ characters): ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        raise SystemExit("Passwords do not match.")
    try:
        auth.set_password(first)
    except ValueError as exc:
        raise SystemExit(str(exc))
    if args.enable_totp:
        import pyotp

        secret = pyotp.random_base32()
        env_path = os.path.join(os.path.dirname(__file__), ".env")
        if not os.path.exists(env_path):
            with open(env_path, "a", encoding="utf-8"):
                pass
        set_key(env_path, "DASHBOARD_TOTP_SECRET", secret)
        set_key(env_path, "DASHBOARD_TOTP_ENABLED", "true")
        print(
            "TOTP enabled. Add this account to your authenticator now; the secret is stored only in the ignored .env:"
        )
        print(pyotp.TOTP(secret).provisioning_uri(name="Aegis", issuer_name="Aegis"))
    print("Dashboard password initialized in the configured SQLite database.")


if __name__ == "__main__":
    main()
