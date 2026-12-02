"""Single-user Google OAuth with explicit read/write scope stages."""

import os
from pathlib import Path

READ_SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/calendar.readonly",
]
WRITE_SCOPES = [
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/calendar.events",
]


def credentials():
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from google_auth_oauthlib.flow import InstalledAppFlow

    stage = os.getenv("GOOGLE_OAUTH_STAGE", "A").upper()
    scopes = READ_SCOPES + (WRITE_SCOPES if stage == "B" else [])
    if os.getenv("GMAIL_SEND_ENABLED", "false").lower() == "true":
        scopes.append("https://www.googleapis.com/auth/gmail.send")
    token_file = Path(os.getenv("GOOGLE_TOKEN_FILE", "token.json"))
    creds = (
        Credentials.from_authorized_user_file(str(token_file), scopes)
        if token_file.exists()
        else None
    )
    if creds and not creds.has_scopes(scopes):
        # Re-consent explicitly when stage/scopes change; never silently expand access.
        creds = None
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file(
                os.getenv("GOOGLE_CREDENTIALS_FILE", "credentials.json"), scopes
            )
            creds = flow.run_local_server(port=0)
        token_file.write_text(creds.to_json(), encoding="utf-8")
    return creds


def service(api, version):
    from googleapiclient.discovery import build

    return build(api, version, credentials=credentials(), cache_discovery=False)
