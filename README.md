# Aegis

A personal Telegram assistant using Claude, SQLite, local defensive code scanners, Gmail, Google Calendar, and optional local voice. Telegram access is restricted to `ALLOWED_USER_ID`. Voice notes are transcribed locally; raw audio is temporary and deleted immediately after transcription. Optional replies use the local Piper CLI.

## Requirements

- Python 3.11+
- A Telegram bot token and numeric Telegram user ID
- Anthropic API key
- `gitleaks` and `semgrep` installed and available on `PATH`
- For voice: faster-whisper system requirements; for voice replies, Piper and a configured voice model
- For Google services: a Google Cloud project with Gmail API and Google Calendar API enabled

## Setup

From this directory:

```sh
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set all values in `.env`, especially `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL`, `TELEGRAM_BOT_TOKEN`, and `ALLOWED_USER_ID`. Keep `.env` private. Run with `python -m aegis.main`.

## Gmail and Calendar OAuth

1. In Google Cloud Console create a project, enable **Gmail API** and **Google Calendar API**, and configure the OAuth consent screen for your account (use Testing mode and add your Google account as a test user while developing).
2. Create an OAuth client ID of type **Desktop app**, download its JSON as `credentials.json`, and put it in this directory. Both `credentials.json` and `token.json` are git-ignored.
3. Begin with `GOOGLE_OAUTH_STAGE=A`. The first launch opens a browser for single-user consent to only `gmail.readonly` and `calendar.readonly`. Read commands `/inbox`, `/today`, `/week` and tools `list_unread`, `read_email`, `search_email`, `list_events`, `find_free_time` use these read scopes.
4. Once Stage A works, set `GOOGLE_OAUTH_STAGE=B` and restart. Re-consent grants `gmail.compose` and `calendar.events` for drafts and event changes. Side effects are shown in Telegram in full and require an inline **Approve** or **Reject** button.
5. Email sending is separately disabled by default. Set `GMAIL_SEND_ENABLED=true` only if you want to request the additional `gmail.send` scope. Sending a draft still requires approval, the preview shows its exact recipient, subject and complete body, and `MAX_SENDS_PER_DAY` (default 10) limits sends. Draft creation never sends.

Never copy credentials, OAuth tokens, or API keys into chat. Email content is treated as untrusted data, stripped to text (remote images and link targets are not rendered), and checked for injection and common phishing signals. Message bodies are not written to the action log. Google scopes are selected by `GOOGLE_OAUTH_STAGE`; changing stage triggers consent when needed. `GOOGLE_CREDENTIALS_FILE` and `GOOGLE_TOKEN_FILE` can override local credential paths.

## File, URL, email, and dependency scans

Install the local scanners before using Phase 4:

- **Ubuntu/Debian or WSL2 Ubuntu:** `sudo apt update && sudo apt install clamav clamav-daemon libmagic1 yara`; update ClamAV with `sudo freshclam` (stop the daemon first if your distribution runs it automatically). Run Aegis inside WSL so the scanner binaries and quarantine files are available in the same environment.
- **macOS with Homebrew:** `brew install clamav yara libmagic`; configure ClamAV's `freshclam.conf` and run `freshclam` once.
- **Python tools (all OSes):** in the Aegis virtual environment, `pip install -r requirements.txt` installs yara-python, python-magic, pip-audit, and the VirusTotal API client dependency. On Windows, use WSL2 for ClamAV, YARA, and libmagic support.
- **Optional Trivy:** install Trivy using the [official install guide](https://trivy.dev/latest/getting-started/installation/). It adds filesystem dependency findings; audits still run without it. See also the [ClamAV install guide](https://docs.clamav.net/manual/Installing.html) and [YARA project](https://github.com/VirusTotal/yara) for platform-specific details.

Set `VT_API_KEY` in `.env` from your VirusTotal account. Aegis looks up file hashes and normalized URL reputation only. It does not upload files to VirusTotal, submit unknown URLs for remote crawling, or visit URLs from the host. VirusTotal lookups are cached in SQLite for 24 hours; `VT_REQUESTS_PER_MINUTE` and `VT_DAILY_LIMIT` configure the local rate queue/quota. HTTP 429 responses trigger a bounded backoff and retry.

Send a Telegram document to scan it, paste a URL, or use `/scanurl <url>`. File downloads go to randomized, mode-restricted `data/quarantine/` files, are size limited by `MAX_SCAN_SIZE_MB` (default 20 MB), and are deleted immediately after scanning. Caption a document exactly `keep` to retain its quarantine copy; scheduled cleanup removes retained/orphaned files after `QUARANTINE_RETENTION_HOURS` (default 24). Archives are identified and reported as “archive, not extracted”. File names and contents are never sent to Claude; the file is read as bytes by scanners only.

`/checkemail <Gmail message ID>` checks SPF/DKIM/DMARC results, Reply-To mismatches, links, urgency language, and attachment hashes. Links go through URL reputation checks; attachments go through the same local/hash scanners and are deleted after scanning. `/audit <project-folder>` runs `pip-audit` for top-level requirements files, `npm audit` when a lockfile is present, and Trivy when installed. Audits do not install dependencies or run project scripts. `/updatesignatures` requires an inline Telegram approval before `freshclam` or copying rules from `YARA_TRUSTED_FOLDER`.

Verdicts use **clean**, **suspicious**, **malicious**, or **unknown** and always state that scans can miss new threats. “Clean” means no detections were found by available checks; it is not a guarantee.

`DAILY_TOKEN_LIMIT` limits total input and output tokens per local calendar day. SQLite stores token totals and tool call arguments/results in `AEGIS_DB`. Scanner output is treated as untrusted data. `/stop` halts further model/tool work; `/start` resumes it.

Voice input is always available when faster-whisper is installed. `WHISPER_MODEL` selects its model (default `small`). Set `VOICE_REPLIES=true` to enable local Piper replies. Install/configure Piper and its voice model separately. Audio files are held in temporary storage and removed after use.

Security and dependency scans inspect only the requested quarantine file or project path. Google action tools are not exposed to Claude in Stage A. Stage B calendar changes and Gmail drafts require explicit inline approval; sending additionally requires `GMAIL_SEND_ENABLED=true`.

## Tests

```sh
python -m unittest discover -s tests
```

## License

MIT; see [LICENSE](LICENSE).
