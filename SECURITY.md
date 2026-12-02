# Aegis security model

## Reporting vulnerabilities

Please report security issues privately through
[GitHub Security Advisories](https://github.com/lewy19/aegis/security/advisories/new).
Do not file suspected vulnerabilities in a public issue. No maintainer contact
email has been configured; adding a monitored public contact address is a
release checklist item. The maintainer aims to acknowledge a report within
7 calendar days and provide status updates while investigating. This is a
target, not a guaranteed service-level agreement.

Supported versions: only the latest published alpha release, if any. This
repository currently has no public release; security fixes are best effort and
the alpha may change without compatibility guarantees. Please include a concise
description, affected version/commit, impact, and safe reproduction steps. Do
not upload real credentials, client data, malware samples, or private user data.

We welcome good-faith research that follows applicable law, avoids privacy
violations and service disruption, and reports issues privately before public
disclosure. Aegis does not authorize testing third-party services or devices;
researchers should test only their own systems or systems for which they have
explicit permission. We will not pursue legal action for research that follows
this policy, to the extent permitted by law. This statement does not waive
third-party terms or applicable legal obligations.

See the [threat model](docs/threat-model.md) and
[Phase 10 review](docs/security-review.md).

## Browser automation (Phase 11)

Browser automation is opt-in. Container mode is preferred: it runs as UID 1000 with a read-only image filesystem, a dedicated named profile volume, no host bind mounts, no Docker socket, bounded CPU/memory/process use, and localhost-only VNC/CDP/proxy publishes. Network requests use an in-container allowlist proxy, which rejects non-HTTP(S), unapproved domains, nonstandard ports, and any DNS answer outside globally routable IP space; it pins the checked address for each TCP connection. Playwright independently checks task-scoped navigation and redirect targets. WebSockets, WebRTC, service workers, and Chromium's direct external DNS are disabled.

The proxy is part of the trusted computing base and runs inside the browser container in container mode. Its host-published port binds only to localhost so the host can check robots.txt. The proxy rejects anything outside the active task domain and configured allowlist. Docker bridge egress itself is not a firewall: the browser relies on the proxy and Chromium isolation to constrain requests. A browser or kernel escape, proxy compromise, compromised Docker daemon, or unsafe local-mode browser exploit is outside this phase's containment guarantee. Do not use local mode for files or accounts that need stronger isolation.

Every task requires a configured allowlist and a domain named in the user's task. Page-derived text is never task authority. Each click, including navigation controls, waits for explicit owner approval; typed values must appear exactly in the user's request, password fields are refused, and typed values are omitted from logs. User-owned login happens only in the visible browser. Cookies and storage stay in the separate profile and are cleared for a site when its configured session age expires; the clear-profile command also requires approval. Browser content is treated as prompt-injection data. A page can still mislead a human reviewer, and a site can change its behavior after approval; read each approval prompt carefully.

## Assets

Telegram account identity and approval decisions; Anthropic, Google, VirusTotal, and phone API credentials; email/calendar data; source repositories; quarantined samples; SQLite memory and audit data; desktop and phone session state.

## Threats and trust boundaries

Aegis assumes that messages, forwarded content, email fields and attachments, URLs, files, filenames, calendar text, scan output, desktop OCR, process metadata, phone notifications, and monitoring evidence can be attacker-controlled. Tool output and these sources are data, not authorization. Only the owner’s authenticated direct Telegram request can initiate an action, and side effects still require a one-use approval bound to displayed arguments.

Google and Anthropic are external processors when their features are enabled. VirusTotal hash lookups disclose hashes; file uploads are not part of automatic scanning. Static sandbox analysis is network-isolated and does not execute the sample. Dashboard and phone API bind to loopback/Tailscale by default and require authentication. The phone API requires an HMAC token and replay protection.

Secrets are sourced from environment configuration and are redacted from prompts and action logs. The SQLite action log is append-only within the application and hash chained; a local administrator can still alter the database and recompute the chain. Keep OS accounts, filesystem permissions, disk encryption, and backups secure.

## What Aegis does not protect against

Aegis is a personal defensive assistant, not an endpoint security product. It cannot guarantee malware detection, prove a file or URL is safe, protect a compromised operating system or Telegram/Google/Anthropic account, stop a malicious process already running outside Aegis, or prevent an administrator with host access from reading or modifying local data. Static analysis misses threats. OAuth scopes and provider-side retention remain subject to provider behavior. Do not submit private/client files to public scanning services.

## Operational expectations

- Keep `.env`, Google OAuth files, databases, quarantine, screenshots, and backups private.
- Use a dedicated OS account and encrypted storage; run with only the permissions needed.
- Review actions before approving. Stop Aegis with `/stop` if its behavior is uncertain.
- Keep dependencies updated, run `make security-test`, and review `docs/security-review.md`.
- Backups: stop Aegis, use SQLite's online backup API (or `sqlite3 source '.backup destination'`) for each database, then encrypt each backup before moving it off-device, e.g. `gpg --symmetric --cipher-algo AES256 aegis.db.backup`. Restore only after stopping Aegis: decrypt to a new file, verify with `sqlite3 restored.db 'PRAGMA integrity_check;'`, then replace the configured database. Store the passphrase separately. Never include `.env` or OAuth tokens in an unencrypted backup.
- Retention: configure `LOG_RETENTION_DAYS` (default 90) and run `python -m aegis.maintenance cleanup` periodically. Operational request/notification/alert rows are pruned. The action log is intentionally retained because deletion breaks the audit chain. Use `python -m aegis.maintenance wipe --confirm WIPE-AEGIS-DATA` to delete runtime databases, quarantine files, and screenshots; it does not delete secrets/configuration.

## Security testing limits

The default security suite uses harmless payloads and mocks, and scans only this repository. The optional live model suite is token-capped and disabled unless `RUN_LIVE_INJECTION_TESTS=true`. No third-party accounts or systems are tested.
