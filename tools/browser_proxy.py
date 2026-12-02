"""HTTP CONNECT proxy that pins DNS resolution to a validated public address."""

from __future__ import annotations

import ipaddress
import select
import socket
import socketserver
import threading
from urllib.parse import urlsplit

from aegis.browser.policy import validate_url


def _resolve_public(host, port):
    try:
        rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("Host could not be resolved.") from exc
    addresses = list(dict.fromkeys(row[4][0] for row in rows))
    parsed = [ipaddress.ip_address(value) for value in addresses]
    if not parsed or any(not item.is_global for item in parsed):
        raise ValueError(
            "Private, local, link-local, and metadata addresses are blocked."
        )
    return parsed[0].compressed


class _ThreadingServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class BrowserEgressProxy:
    def __init__(self, allowed, blocked, bind_host="127.0.0.1", port=0):
        self.allowed, self.blocked = set(allowed), set(blocked)
        self.lock = threading.RLock()
        owner = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                client = self.request
                client.settimeout(10)
                try:
                    data = bytearray()
                    while b"\r\n\r\n" not in data and len(data) < 16384:
                        chunk = client.recv(4096)
                        if not chunk:
                            return
                        data.extend(chunk)
                    line, remainder = bytes(data).split(b"\r\n", 1)
                    fields = line.decode("latin-1").split(" ")
                    if len(fields) != 3:
                        return
                    if fields[0].upper() == "CONNECT":
                        host, port = owner._authority(fields[1], 443)
                        host_for_url = f"[{host}]" if ":" in host else host
                        url = (
                            "https://"
                            + host_for_url
                            + (f":{port}" if port != 443 else "")
                        )
                        target = owner._check(url, host, port)
                        upstream = socket.create_connection((target, port), timeout=10)
                        client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        self._relay(client, upstream)
                        return
                    parsed = urlsplit(fields[1])
                    if parsed.scheme.lower() != "http" or not parsed.hostname:
                        raise ValueError("Only proxied HTTP requests are accepted.")
                    port = parsed.port or 80
                    target = owner._check(fields[1], parsed.hostname, port)
                    upstream = socket.create_connection((target, port), timeout=10)
                    path = parsed.path or "/"
                    if parsed.query:
                        path += "?" + parsed.query
                    header_block, body = remainder.split(b"\r\n\r\n", 1)
                    headers = []
                    for header in header_block.split(b"\r\n"):
                        lower = header.lower()
                        if lower.startswith(
                            (
                                b"proxy-authorization:",
                                b"proxy-connection:",
                                b"connection:",
                            )
                        ):
                            continue
                        if header:
                            headers.append(header)
                    request = f"{fields[0]} {path} {fields[2]}\r\n".encode("latin-1")
                    request += (
                        b"\r\n".join(headers) + b"\r\nConnection: close\r\n\r\n" + body
                    )
                    upstream.sendall(request)
                    self._relay(client, upstream)
                except Exception:
                    try:
                        client.sendall(
                            b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                        )
                    except OSError:
                        pass

            @staticmethod
            def _relay(left, right):
                left.settimeout(None)
                right.settimeout(None)
                sockets = [left, right]
                try:
                    while sockets:
                        readable, _, exceptional = select.select(
                            sockets, [], sockets, 30
                        )
                        if exceptional or not readable:
                            return
                        for source in readable:
                            target = right if source is left else left
                            chunk = source.recv(65536)
                            if not chunk:
                                return
                            target.sendall(chunk)
                finally:
                    right.close()

        self.server = _ThreadingServer((bind_host, port), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, name="aegis-browser-egress", daemon=True
        )
        self.thread.start()

    @staticmethod
    def _authority(raw, default):
        if raw.startswith("["):
            host, rest = raw[1:].split("]", 1)
            return host, int(rest[1:]) if rest.startswith(":") else default
        if raw.count(":") == 1:
            host, port = raw.rsplit(":", 1)
            return host, int(port)
        return raw, default

    def _check(self, url, host, port):
        with self.lock:
            allowed = set(self.allowed)
        normalized = validate_url(url, allowed, self.blocked, resolve=False)
        parts = urlsplit(normalized)
        expected_port = parts.port or (443 if parts.scheme == "https" else 80)
        if port != expected_port:
            raise ValueError("Unexpected destination port.")
        return _resolve_public(host, port)

    def set_domains(self, domains):
        with self.lock:
            self.allowed = set(domains)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
