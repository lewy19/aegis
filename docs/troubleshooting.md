# Troubleshooting

- Run `python -m aegis.cli doctor` from the repository's parent directory.
- If Telegram is silent, check the bot token, numeric owner ID, and bot privacy
  settings; keep secrets out of issue reports.
- If Claude requests fail, confirm model IDs and budgets; use `ollama list` to
  check the selected local model. `aegis doctor` does not test provider access.
- If scans are unavailable, install the named scanner and ensure its executable
  is on `PATH`; missing scanners should be treated as unknown, not clean.
- For Google OAuth failures, check enabled APIs, consent test users, OAuth stage,
  and the local credential/token file paths.
- For browser or dashboard bind errors, use loopback and check local port use.
- Include the sanitized error and version information in bug reports. Never
  attach `.env`, tokens, email contents, databases, or private screenshots.
