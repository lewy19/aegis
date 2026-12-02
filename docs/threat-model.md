# Threat model

See [the Phase 10 security review](security-review.md) for reviewed findings
and remaining risks. Aegis processes potentially hostile email, web pages,
files, scanner output, notifications, and model output. Primary threats include
prompt injection, unauthorized actions, credential exposure, unsafe file or URL
handling, local service exposure, dependency compromise, and compromised
integrations.

Controls include a Telegram owner allowlist, shared approval gate, action log,
kill switch, token/spend limits, untrusted-data delimiters, URL and file
validation, quarantine, restricted browser/network policies, local-first data
routing, and read-only local model tools. These controls reduce risk but do not
make Aegis a security boundary against the machine's administrator, guarantee
that malware is detected, or replace OS isolation and backups. External services
receive data when their feature is used. See `SECURITY.md` for reporting.

Every integration has its own risk. Email/calendar actions, browser interaction,
phone API/ADB, screen capture, desktop microphone, monitoring, and memory each
need explicit configuration and a separate review of permissions and retention.
