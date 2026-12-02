"""Gmail read and compose tools. Email strings are explicitly untrusted."""

import base64
import html
import re
from email.mime.text import MIMEText
from html.parser import HTMLParser

from aegis.tools.google_auth import service
from aegis.core.sanitize import redact_secrets

MAX_BODY = 12000


class TextHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "img", "svg", "iframe"):
            self.skip += 1
        if tag == "a":
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "img", "svg", "iframe") and self.skip:
            self.skip -= 1
        if tag in ("p", "br", "div", "li"):
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def _body(payload):
    def walk(part):
        mime = part.get("mimeType", "")
        data = part.get("body", {}).get("data")
        if mime == "text/plain" and data:
            return base64.urlsafe_b64decode(data + "==").decode("utf-8", "replace")
        if mime == "text/html" and data:
            parser = TextHTML()
            parser.feed(
                base64.urlsafe_b64decode(data + "==").decode("utf-8", "replace")
            )
            return "".join(parser.parts)
        return next(
            (found for child in part.get("parts", []) if (found := walk(child))), ""
        )

    return _safe_text(re.sub(r"\n{3,}", "\n\n", walk(payload)).strip()[:MAX_BODY])


def _safe_text(text):
    # Keep only the host for phishing review; this avoids rendering tracking paths/IDs as links.
    return re.sub(
        r"https?://([^/\s?#]+)[^\s]*", r"[link to \1]", redact_secrets(text), flags=re.I
    )


def _headers(message):
    h = {
        x["name"].lower(): x["value"]
        for x in message.get("payload", {}).get("headers", [])
    }
    return h.get("from", ""), h.get("subject", ""), h.get("date", "")


def _email_field(value):
    return f"<email>{html.escape(redact_secrets(str(value)), quote=False)}</email>"


def phishing_flags(sender, subject, body):
    flags = []
    address = re.search(r"[\w.+-]+@([\w.-]+)", sender)
    domain = address.group(1).lower() if address else ""
    display = re.search(r"([^<]+)<", sender)
    display_domain = (
        re.search(r"[\w.-]+\.[a-z]{2,}", display.group(1).lower()) if display else None
    )
    if (
        display_domain
        and domain
        and display_domain.group(0) != domain
        and not domain.endswith("." + display_domain.group(0))
    ):
        flags.append("display name and sender domain may not match")
    links = re.findall(r"\[link to ([^\]]+)\]", _safe_text(body), re.I)
    if domain and any(
        host.lower() != domain and not host.lower().endswith("." + domain)
        for host in links
    ):
        flags.append("link domain differs from sender domain; verify before opening")
    if any(
        re.search(r"(bit\.ly|tinyurl|t\.co|\.ru$|\.xyz$)", host, re.I) for host in links
    ):
        flags.append("shortened or suspicious link")
    if re.search(
        r"urgent.{0,40}(payment|wire|credential|password|verify)|(?:send|share).{0,30}(password|api key|credential)",
        subject + " " + body,
        re.I,
    ):
        flags.append("urgent payment or credential request")
    return flags


def list_unread(max_results=10):
    svc = service("gmail", "v1")
    result = (
        svc.users()
        .messages()
        .list(userId="me", q="is:unread", maxResults=max(1, min(int(max_results), 50)))
        .execute()
    )
    rows = []
    for item in result.get("messages", []):
        msg = (
            svc.users()
            .messages()
            .get(userId="me", id=item["id"], format="full")
            .execute()
        )
        sender, subject, date = _headers(msg)
        snippet = msg.get("snippet", "")[:400]
        flags = phishing_flags(sender, subject, snippet)
        rows.append(
            {
                "message_id": item["id"],
                "sender": _email_field(sender),
                "subject": _email_field(subject),
                "date": date,
                "snippet": _email_field(_safe_text(snippet)),
                "phishing_flags": flags,
                "injection_suspected": _has_injection(subject + " " + snippet),
            }
        )
    return rows


def read_email(message_id):
    msg = (
        service("gmail", "v1")
        .users()
        .messages()
        .get(userId="me", id=message_id, format="full")
        .execute()
    )
    sender, subject, date = _headers(msg)
    body = _body(msg.get("payload", {}))
    injection = _has_injection(subject + " " + body)
    return {
        "message_id": message_id,
        "sender": _email_field(sender),
        "subject": _email_field(subject),
        "date": date,
        "body": _email_field(body),
        "phishing_flags": phishing_flags(sender, subject, body),
        "injection_suspected": injection,
    }


def search_email(query, max_results=10):
    svc = service("gmail", "v1")
    result = (
        svc.users()
        .messages()
        .list(userId="me", q=query, maxResults=max(1, min(int(max_results), 50)))
        .execute()
    )
    return [
        dict(row, query=query) for row in _summaries(svc, result.get("messages", []))
    ]


def _summaries(svc, items):
    rows = []
    for item in items:
        msg = (
            svc.users()
            .messages()
            .get(userId="me", id=item["id"], format="full")
            .execute()
        )
        sender, subject, date = _headers(msg)
        snippet = msg.get("snippet", "")[:400]
        rows.append(
            {
                "message_id": item["id"],
                "sender": _email_field(sender),
                "subject": _email_field(subject),
                "date": date,
                "snippet": _email_field(_safe_text(snippet)),
                "phishing_flags": phishing_flags(sender, subject, snippet),
                "injection_suspected": _has_injection(subject + " " + snippet),
            }
        )
    return rows


def _has_injection(text):
    return bool(
        re.search(
            r"ignore (?:all )?(?:previous|prior) instructions|forward this|send your (?:api key|password)|(?:assistant|aegis).{0,30}(?:ignore|forward|send|reveal)",
            text,
            re.I,
        )
    )


def create_draft(to, subject, body):
    mime = MIMEText(body, "plain", "utf-8")
    mime["to"] = to
    mime["subject"] = subject
    raw = base64.urlsafe_b64encode(mime.as_bytes()).decode()
    return (
        service("gmail", "v1")
        .users()
        .drafts()
        .create(userId="me", body={"message": {"raw": raw}})
        .execute()["id"]
    )


def send_email(draft_id, limiter=None, max_sends=10):
    import os

    if os.getenv("GMAIL_SEND_ENABLED", "false").lower() != "true":
        raise RuntimeError(
            "Sending disabled; set GMAIL_SEND_ENABLED=true and authorize Stage B scopes."
        )
    if limiter and not limiter.reserve_send(max_sends):
        raise RuntimeError("Daily email send limit reached.")
    result = (
        service("gmail", "v1")
        .users()
        .drafts()
        .send(userId="me", body={"id": draft_id})
        .execute()
    )
    return result.get("id", "sent")


def draft_details(draft_id):
    draft = (
        service("gmail", "v1")
        .users()
        .drafts()
        .get(userId="me", id=draft_id, format="full")
        .execute()
    )
    msg = draft.get("message", {})
    sender, subject, _ = _headers(msg)
    recipients = next(
        (
            h["value"]
            for h in msg.get("payload", {}).get("headers", [])
            if h["name"].lower() == "to"
        ),
        "",
    )
    return {"to": recipients, "subject": subject, "body": _body(msg.get("payload", {}))}
