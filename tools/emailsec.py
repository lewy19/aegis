"""Inspect Gmail headers, links and attachment hashes without executing content."""

import base64
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

from aegis.tools.google_auth import service
from aegis.tools.filescan import quarantine_bytes, scan_file, verdict_text
from aegis.tools.urlscan import scan_url
from aegis.safety.action_log import ActionLog
import os


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.current = {"href": dict(attrs).get("href", ""), "text": ""}

    def handle_data(self, data):
        if self.current is not None:
            self.current["text"] += data

    def handle_endtag(self, tag):
        if tag == "a" and self.current is not None:
            self.links.append(self.current)
            self.current = None


def _walk(payload):
    if payload.get("mimeType") == "text/html" and payload.get("body", {}).get("data"):
        raw = base64.urlsafe_b64decode(payload["body"]["data"] + "==").decode(
            "utf-8", "replace"
        )
        parser = Links()
        parser.feed(raw)
        return parser.links
    if payload.get("mimeType") == "text/plain" and payload.get("body", {}).get("data"):
        raw = base64.urlsafe_b64decode(payload["body"]["data"] + "==").decode(
            "utf-8", "replace"
        )
        return [
            {"href": url, "text": url}
            for url in re.findall(r"https?://[^\s<>\"']+", raw, re.I)
        ]
    links = []
    for child in payload.get("parts", []):
        links.extend(_walk(child))
    return links


def _body_text(payload):
    if payload.get("mimeType") == "text/plain" and payload.get("body", {}).get("data"):
        return base64.urlsafe_b64decode(payload["body"]["data"] + "==").decode(
            "utf-8", "replace"
        )
    return " ".join(_body_text(part) for part in payload.get("parts", []))


def _header(message, name):
    return next(
        (
            h["value"]
            for h in message.get("payload", {}).get("headers", [])
            if h["name"].lower() == name.lower()
        ),
        "",
    )


def _auth_results(message):
    value = _header(message, "Authentication-Results")
    return {
        name: (
            re.search(rf"\b{name}=([\w-]+)", value, re.I).group(1).lower()
            if re.search(rf"\b{name}=([\w-]+)", value, re.I)
            else "not reported"
        )
        for name in ("spf", "dkim", "dmarc")
    }


def _attachments(svc, msg, payload):
    found = []
    max_bytes = int(__import__("os").getenv("MAX_SCAN_SIZE_MB", "20")) * 1024 * 1024
    for part in payload.get("parts", []):
        body = part.get("body", {})
        filename = part.get("filename", "")
        if filename and (body.get("attachmentId") or body.get("data")):
            if int(body.get("size", 0)) > max_bytes:
                found.append(
                    {
                        "verdict": "unknown",
                        "note": "Attachment exceeds scan size limit; not downloaded.",
                    }
                )
                continue
            encoded = body.get("data")
            if not encoded:
                encoded = (
                    svc.users()
                    .messages()
                    .attachments()
                    .get(userId="me", messageId=msg["id"], id=body["attachmentId"])
                    .execute()
                    .get("data", "")
                )
            if len(encoded) > ((max_bytes + 2) // 3) * 4 + 8:
                found.append(
                    {
                        "verdict": "unknown",
                        "note": "Attachment exceeds scan size limit; not decoded.",
                    }
                )
                continue
            data = base64.urlsafe_b64decode(encoded + "===")
            if len(data) > max_bytes:
                found.append(
                    {
                        "verdict": "unknown",
                        "note": "Attachment exceeds scan size limit.",
                    }
                )
                continue
            path = quarantine_bytes(data)
            try:
                result = scan_file(path)
                # File names and contents are untrusted; report only security-relevant metadata.
                found.append(
                    {
                        "sha256": result["sha256"],
                        "size_bytes": result["size_bytes"],
                        "file_type": result["file_type"],
                        "verdict": result["verdict"],
                        "clamav": result["clamav"],
                        "yara_matches": result["yara_matches"],
                        "virustotal": result["virustotal"],
                    }
                )
            finally:
                path.unlink(missing_ok=True)
        found.extend(_attachments(svc, msg, part))
    return found


def check_email_security(message_id):
    svc = service("gmail", "v1")
    message = (
        svc.users().messages().get(userId="me", id=message_id, format="full").execute()
    )
    payload = message.get("payload", {})
    headers = _auth_results(message)
    sender = _header(message, "From")
    reply_to = _header(message, "Reply-To")
    mismatch = bool(
        reply_to
        and re.search(r"[\w.+-]+@[\w.-]+", sender)
        and (
            re.search(r"[\w.+-]+@[\w.-]+", sender).group(0).lower()
            != re.search(r"[\w.+-]+@[\w.-]+", reply_to).group(0).lower()
            if re.search(r"[\w.+-]+@[\w.-]+", reply_to)
            else True
        )
    )
    link_results = []
    for link in _walk(payload):
        actual = link.get("href", "").strip()
        if actual.startswith(("http://", "https://")):
            shown = re.search(
                r"(?:https?://)?(?:www\.)?([\w.-]+\.[a-z]{2,})",
                link.get("text", ""),
                re.I,
            )
            actual_host = (urlsplit(actual).hostname or "").lower()
            shown_host = shown.group(1).lower().removeprefix("www.") if shown else ""
            mismatch_text = bool(
                shown_host
                and shown_host != actual_host
                and not actual_host.endswith("." + shown_host)
            )
            try:
                checked = scan_url(actual)
            except ValueError as exc:
                checked = {
                    "verdict": "suspicious",
                    "summary": verdict_text("suspicious", str(exc)),
                }
            link_results.append({"link_text_mismatch": mismatch_text, "scan": checked})
    body = str(message.get("snippet", "")) + " " + _body_text(payload)
    urgent = bool(
        re.search(
            r"urgent.{0,60}(payment|wire|credential|password|verify)|(?:send|share).{0,40}(password|api key|credential)",
            body,
            re.I,
        )
    )
    attachments = _attachments(svc, message, payload)
    flags = []
    if mismatch:
        flags.append("Reply-To differs from From")
    if any(x["link_text_mismatch"] for x in link_results):
        flags.append("link text does not match target URL")
    if urgent:
        flags.append("urgent payment or credential language")
    if any(value not in ("pass", "not reported") for value in headers.values()):
        flags.append("email authentication check did not pass")
    if any(x["scan"]["verdict"] in ("malicious", "suspicious") for x in link_results):
        flags.append("one or more links have a security finding")
    verdict = (
        "malicious"
        if any(x["scan"]["verdict"] == "malicious" for x in link_results)
        or any(a.get("verdict") == "malicious" for a in attachments)
        else (
            "suspicious"
            if flags or any(a.get("verdict") == "suspicious" for a in attachments)
            else "unknown"
        )
    )
    result = {
        "verdict": verdict,
        "summary": verdict_text(verdict),
        "message_id": message_id,
        "authentication": headers,
        "reply_to_mismatch": mismatch,
        "links": link_results,
        "attachments": attachments,
        "flags": flags,
    }
    ActionLog(os.getenv("AEGIS_DB", "aegis.db")).record_scan(
        "check_email_security", message_id, verdict
    )
    return result
