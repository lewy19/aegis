"""Read metadata-only security alerts from the authenticated user's Gmail."""

import re

from aegis.core.sanitize import redact_secrets
from aegis.monitor.findings import Finding
from aegis.tools.google_auth import service

SEARCH_QUERY = 'newer_than:1d {subject:"new sign-in" subject:"new sign in" subject:"security alert" subject:"password changed" subject:"password was changed"}'


def scan_account_signals():
    gmail = service("gmail", "v1")
    listed = (
        gmail.users()
        .messages()
        .list(userId="me", q=SEARCH_QUERY, maxResults=25)
        .execute()
    )
    findings = []
    for item in listed.get("messages", []):
        # Metadata format deliberately excludes message snippets, bodies, and attachments.
        msg = (
            gmail.users()
            .messages()
            .get(
                userId="me",
                id=item["id"],
                format="metadata",
                metadataHeaders=["From", "Subject", "Date"],
            )
            .execute()
        )
        headers = {
            header.get("name", "").lower(): header.get("value", "")
            for header in msg.get("payload", {}).get("headers", [])
        }
        sender = redact_secrets(headers.get("from", ""))[:240]
        subject = redact_secrets(headers.get("subject", ""))[:240]
        normalized = re.sub(r"</?email>", "", subject, flags=re.I)
        if not re.search(
            r"new sign.?in|security alert|password.{0,20}changed", normalized, re.I
        ):
            continue
        severity = (
            "high"
            if re.search(r"password.{0,20}changed|security alert", normalized, re.I)
            else "medium"
        )
        findings.append(
            Finding(
                "account_signals",
                "gmail_security_notice",
                severity,
                "Security-related account email received",
                "A recent Gmail message subject matches a sign-in or account security signal. Verify it directly with the provider.",
                {
                    "message_id": item.get("id", "")[:120],
                    "sender": sender,
                    "subject": normalized,
                    "date": headers.get("date", "")[:100],
                },
                identity=[item.get("id"), normalized],
            )
        )
    return findings
