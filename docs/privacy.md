# Privacy and data handling

Aegis has no telemetry, analytics, advertising, or background phone-home
service. Integrations make requests only when their feature is used: Telegram,
Anthropic, Google APIs, VirusTotal, or a user-configured website. The optional
Ollama provider is restricted to loopback. `aegis doctor` does not contact
external services.

Local SQLite databases under `data/` hold action metadata, token usage,
monitoring findings, optional memory, and service state. Action logs can include
tool names, arguments, and bounded results; email bodies and secrets are
intended to be redacted, but treat the databases as sensitive. Quarantine files
are temporary and are deleted after scanning unless retained. Logs and database
retention/wipe commands are documented in README and `SECURITY.md`.

To remove local runtime data, stop Aegis, make any desired encrypted backup,
then use the explicit maintenance wipe command documented in README. Remove
your `.env`, OAuth `token.json`, browser profile, voice/model caches, and
external scanner caches separately. In Docker Compose deployments, runtime
databases are in the named `aegis_data` volume; after stopping the service,
`docker compose down -v` removes that volume and all its state. Deleting a local database does not remove
copies from backups or provider-side data already sent to a connected service.
No model weights, voice files, third-party YARA rules, or malware samples ship
with this repository.
