# Changelog

All notable changes are documented here. This project follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-alpha] - Unreleased

### Added
- Initial assistant, defensive scanning, monitoring, Android, dashboard,
  voice, browser, model-routing, and local memory capabilities.
- Release preparation CLI and documentation are in progress.

### Security
- Verify action-log chains at startup and on schedule, with append-only SQLite
  anchors, Telegram off-box hash-prefix copies, retryable delivery, and critical
  findings on verification or anchor failures.
- Shorten approval expiry default to 300 seconds with fail-safe environment
  parsing and a 60-second minimum.
- Block archives, database files, and local dependency/cache directories in
  release checks; add a source archive target based only on committed `HEAD`.
- Pin monitoring alert tests against wall-clock quiet hours.
- This version is not approved for public release until the checklist in
  `docs/release-checklist.md` is complete.
