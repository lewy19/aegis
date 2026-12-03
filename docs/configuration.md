# Configuration reference

`.env.example` lists environment variables and conservative defaults. Copy it
to ignored `.env` or use `python -m aegis.cli init`. Keep it private. The main
groups are model routing and budgets; Telegram identity; Gmail/Calendar OAuth;
scan tools and quarantine; monitoring paths and alert limits; phone API;
dashboard; voice and vision; browser; and local memory. Risky capabilities
should remain disabled until individually reviewed.

Approval requests expire after 300 seconds by default. Set
`APPROVAL_EXPIRY_SECONDS` to change this; values below 60 seconds use the
60-second minimum, and invalid values fall back to 300 seconds. The action-log
integrity monitor runs at `LOG_VERIFY_INTERVAL_MINUTES` (default 30). External
hash anchors are recorded at `LOG_ANCHOR_INTERVAL_MINUTES` (default 60) in
`data/log_anchors.db`, or at the path configured by `LOG_ANCHOR_DB`.

The setup CLI writes `GMAIL_SEND_ENABLED=false`, `BROWSER_ENABLED=false`,
`WAKE_WORD_ENABLED=false`, `NOTIFICATIONS_ENABLED=false`,
`PHONE_API_ENABLED=false`, `DASHBOARD_ENABLED=false`, and
`SANDBOX_ENABLED=false`, binds the dashboard to `127.0.0.1`, and caps the daily
cost at one dollar. Read the matching feature section in README before changing
any of these settings.

The dashboard password is initialized separately with
`python -m aegis.dashboard_setup`; that command prompts twice and enforces the
minimum length. Dashboard sessions use random per-session credentials stored
server-side, so the setup wizard does not create a separate global cookie key.
