# Aegis

> **Start carefully:** Aegis can act on connected accounts. Start read-only,
> keep approvals enabled, use a test account first, and keep the dashboard on
> loopback. It orchestrates scanners and explains their results; it does not
> guarantee protection from malware or other threats.

## What Aegis is

Aegis is an early, self-hosted personal assistant. It connects a Telegram owner
account to Claude or a local Ollama model, selected tools, and local SQLite
state. Optional phases add email/calendar, scanning, monitoring, Android,
dashboard, voice, browser, model routing, and long-term memory.

It is **not** an antivirus product, a managed security service, an autonomous
account operator, or a guarantee that a file or URL is harmless. It is intended
for defensive use on devices and accounts you own or are authorized to manage.

## Maturity

No phase has a production stability guarantee. The table describes current
implementation maturity, not security certification.

| Phase | Scope | Maturity | Risk |
|---|---|---|
| 1 | Agent, Telegram, code scanners, safety layer | Beta | Medium |
| 2 | Telegram voice notes | Beta | High |
| 3 | Gmail and Calendar | Experimental | High |
| 4 | File, URL, and dependency scans | Experimental | High |
| 5 | Static analysis in hardened Docker container | Experimental | High |
| 6 | Local monitoring and alerts | Experimental | High |
| 7 | Android and phone API | Experimental | High |
| 8 | Local web dashboard | Experimental | High |
| 9 | Desktop voice and on-demand vision | Experimental | High |
| 10 | Security hardening and tests | In progress; see review | High |
| 11 | Restricted browser automation | Experimental | Very high |
| 12 | Model routing and local fallback | Experimental | High |
| 13 | Long-term local memory | Experimental | High |
| 14 | Open-source release preparation | Blocked pending release gates | High |
| 15 | Home security simulator and control scaffolding | Experimental; not a live alarm | Very high |

**Current release status: not approved for public release.** Follow
[`docs/release-checklist.md`](docs/release-checklist.md); do not tag or publish
while it is blocked.

## Architecture

See [architecture](docs/architecture.md), [threat model](docs/threat-model.md),
[privacy and data handling](docs/privacy.md), and
[prompt injection notes](docs/prompt-injection.md).

Phase 15 adds a simulator, authenticated arming state model, fixed playbook,
and evidence helpers. It is not connected to live sensors, an independent
siren controller, emergency contacts, camera recording, or off-site storage.
Do not rely on it for home protection. Read [`docs/home-security.md`](docs/home-security.md)
and [`docs/police-package.md`](docs/police-package.md) before experimenting.
Check local camera and data-protection law, including Kenya's Data Protection
Act and ODPC guidance, and post a camera notice where required.

```mermaid
flowchart LR
  Owner --> Telegram --> Safety[Identity, kill switch, approval, budgets]
  Safety --> Agent[Agent and model router]
  Agent --> Claude[Anthropic API]
  Agent --> Local[Loopback Ollama]
  Agent --> Tools[Scanners and connected services]
  Tools --> SQLite[Local SQLite state and action log]
```

## 10-minute first run

This is a source checkout quickstart, not yet validated on a clean machine.
Use Python 3.11+, a Telegram bot token, your numeric Telegram user ID, an
Anthropic API key, and a configured `ANTHROPIC_MODEL` ID. A local install of
Gitleaks is the first security tool used in the example.

```sh
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python -m aegis.cli init
```

Enter Telegram and Anthropic values at the prompts. The generated `.env` is
private and ignored by Git. Install Gitleaks using its official instructions,
then run `python -m aegis.cli doctor` and `python -m aegis.main`. Send a basic
request in the owner-locked Telegram chat; then request a Gitleaks scan on a
small test repository. The owner ID check, approval flow for actions, and
`/stop` remain active. Never paste credentials into chat.

For pipx from a source checkout, install the CLI package and then its
hash-locked runtime dependencies:

```sh
pipx install --no-deps .
pipx runpip aegis-personal-assistant install --require-hashes -r requirements.lock
```

With uv, create a project environment and install from the same hash lock:

```sh
uv venv .venv
uv pip install --require-hashes --python .venv -r requirements.lock
uv pip install --python .venv --no-deps -e .
```

Then run `aegis init`, `aegis doctor`, and `aegis run` from the directory
containing the ignored `.env`. External scanner binaries still need separate
installation. These pipx/uv commands have not passed a clean-machine quickstart
test yet. Do not use a `curl | bash` installer.

## Privacy, safety, costs, and support

- No telemetry, analytics, advertising, or unsolicited phone-home behavior is
  implemented. Feature requests can contact their configured provider when
  used; `aegis doctor` explicitly probes Telegram only when configured.
- Telegram access is restricted to `ALLOWED_USER_ID`. Tool calls are logged in
  SQLite. Action-capable tools require approval; `/stop` halts agent work.
- Emails, files, pages, and tool outputs are untrusted. The gate is an
  application control, not a guarantee against model errors or host compromise.
- Claude use may incur Anthropic charges. Ollama uses local compute. Daily
  token limits and a default shared cloud cost cap of **$1/day** are
  configurable; check current provider pricing and do not treat estimates as a
  bill guarantee. Local inference avoids per-token API billing but uses your
  hardware and electricity.
- Linux, macOS, and Windows/WSL instructions are present, but not every
  integration has been validated on every platform. See
  [`docs/troubleshooting.md`](docs/troubleshooting.md).

### Disclaimer

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND. Aegis is not a
replacement for antivirus, backups, or professional security services. Use it
for defensive purposes only on devices and accounts you own or are authorized
to manage. You are responsible for complying with applicable privacy, data
protection, recording, and monitoring laws and the terms of services you
connect, including Google, Anthropic, Telegram, VirusTotal, and websites.

Sensitive-data features carry different risks: email/calendar may read private
messages and create drafts/events; browser automation can interact with remote
accounts; voice and vision can capture nearby speech or screen content; Android
integration can inspect a paired device; monitoring reads selected local paths;
memory persists explicitly saved notes. Keep optional features off until
reviewed. See [privacy](docs/privacy.md).

Read the [Responsible Use policy](RESPONSIBLE_USE.md) before enabling
monitoring, recording, browser, or connected-account features.

## Synthetic demo and name

![Synthetic approval and scan UI illustration. Invented content only; not a live product capture.](docs/assets/synthetic-demo.svg)

This is a vector mockup, not a screen recording or screenshot of a running bot.
A recorded demo has not been reviewed yet. Do not publish one until every frame
has been checked for personal information. A proposed distribution name is
`aegis-personal-assistant`; its registry availability and trademark clearance
are not established. See [name research](docs/name-research.md).

A personal Telegram assistant using Claude, SQLite, local defensive code scanners, Gmail, Google Calendar, and optional local voice. Telegram access is restricted to `ALLOWED_USER_ID`. Voice notes are transcribed locally; raw audio is temporary and deleted immediately after transcription. Optional replies use the local Piper CLI.

## Requirements

- Python 3.11+
- A Telegram bot token and numeric Telegram user ID
- Anthropic API key
- `gitleaks` and `semgrep` installed and available on `PATH`
- For voice: faster-whisper system requirements; for voice replies, Piper and a configured voice model
- For Google services: a Google Cloud project with Gmail API and Google Calendar API enabled

### Docker Compose

The Compose service runs the agent as a non-root user with a read-only root
filesystem, bounded resources, and only the runtime `data/` directory mounted.
It needs outbound network access for explicitly configured Telegram/model/API
features. It does not mount the Docker socket, so Docker sandbox analysis and
container browser automation are unavailable inside this Compose deployment.
The Python source-install path is currently the fuller integration path.

```sh
cp .env.example .env
# Fill the required credentials and owner ID before startup.
mkdir -p repos
docker compose build
docker compose up -d
```

Do not commit `.env`. Add only repositories you authorize to scan under `repos/`
or point `AEGIS_REPOS_PATH` to one dedicated directory; the container sees it
read-only at `/repos`. Review `docker-compose.yml` before adding mounts or
ports.

## Setup

From this directory:

```sh
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set all values in `.env`, especially `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL`, `TELEGRAM_BOT_TOKEN`, and `ALLOWED_USER_ID`. Set `ALLOWED_SCAN_PATHS` to the semicolon-separated (Windows) or colon-separated (Linux/macOS) list of repository roots Aegis may scan. Scanner paths outside those roots, `..` traversal, and symlink escapes are rejected. `MAX_AGENT_STEPS` defaults to 10 and caps tool/model turns per request. Keep `.env` private. Run with `python -m aegis.main`.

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

## Phase 6: monitoring and alerts

Phase 6 runs as a separate, read-only daemon. Configure `REPO_PATHS`, `WATCH_PATHS`, and optionally `DOWNLOADS_PATH` with local folders separated by the platform path separator (`;` on Windows, `:` on Linux/macOS). Empty repo/watch values disable those monitors. `WORK_REPO_PATHS` and `WORK_WATCH_PATHS` are excluded unless `WORK_MODE_ENABLED=true`; keep this false for personal-only use. No monitor runs commands found in watched repositories. Repo hygiene calls fixed scanner executables with argument lists.

Install the new Python dependencies with `pip install -r requirements.txt`. Start the Telegram client as usual, then start the independent monitor process from the directory above `aegis`:

```sh
python -m aegis.monitor.daemon
```

The daemon uses APScheduler and watchdog, sends findings to the configured owner’s Telegram chat, and never polls Telegram. `/pause_monitoring` pauses checks; `/resume_monitoring` resumes them; `/stop` stops the agent and shuts down the monitoring daemon. After `/stop`, restart the daemon process (or its service) to resume monitoring. The daemon can be restarted with a platform service manager. For Windows, create a Task Scheduler task that runs `python.exe -m aegis.monitor.daemon` at user logon with the project parent as “Start in.” For Linux, a user systemd unit can use `WorkingDirectory=/path/to/project-parent`, `ExecStart=/path/to/venv/bin/python -m aegis.monitor.daemon`, `Restart=on-failure`, and `WantedBy=default.target`; enable it with `systemctl --user enable --now aegis-monitor.service`. Keep it under your own user account, not as root/Administrator.

Checks include repository secret/pattern/dependency hygiene, scheduled hashes and permission baselines for explicitly watched files, hash-only VirusTotal and ClamAV checks for new Downloads files, process/listener/startup/resource observations, Gmail security metadata, and Aegis access/action-log/token health. Gmail monitoring uses metadata only. The system baseline learns for `SYSTEM_BASELINE_DAYS` (default 7); findings during learning are low severity. Optional IsolationForest analysis is off by default and requires `pip install scikit-learn` plus `ANOMALY_ENABLED=true`; it uses numeric observations only. No file is uploaded, executed, deleted, or sandboxed by monitoring.

Alerts route critical/high findings immediately when quiet hours and rate limits allow; medium findings go to the daily digest and low/info findings to the weekly digest. Configure local quiet hours with `QUIET_START`/`QUIET_END`, severity repeat suppression with `ALERT_COOLDOWN_HOURS`, and the hourly cap with `MAX_ALERTS_PER_HOUR`. Digests run at `DAILY_DIGEST_HOUR` and `WEEKLY_DIGEST_HOUR`. Optional Claude explanation runs once per digest batch, only for medium or higher findings, and only when `DAILY_TOKEN_LIMIT` permits; otherwise the digest contains the raw bounded findings. Inline controls acknowledge, snooze, ignore a rule pattern, or request explanation in a later digest. `FINDINGS_DB` defaults to `data/findings.db`; the append-only action history remains in `AEGIS_DB`, is verified on startup and every `LOG_VERIFY_INTERVAL_MINUTES` (default 30), and is externally anchored every `LOG_ANCHOR_INTERVAL_MINUTES` (default 60) in a separate SQLite file. Undelivered anchor notices remain pending and retry on the next monitor cycle. Anchors detect changes to history up to their last row; see [the threat model](docs/threat-model.md) for their limits.

Phase 6 configuration defaults (also listed in `.env.example`): `FINDINGS_DB=data/findings.db`; `REPO_PATHS`, `WORK_REPO_PATHS`, `WORK_WATCH_PATHS`, `WATCH_PATHS`, and `DOWNLOADS_PATH` are empty; `WORK_MODE_ENABLED=false`; `INTEGRITY_MAX_FILE_MB=50`; `REPO_SCAN_HOUR=3`; `INTEGRITY_INTERVAL_MINUTES=5`; `SYSTEM_CHECK_INTERVAL_MINUTES=5`; `ACCOUNT_CHECK_INTERVAL_MINUTES=60`; `SYSTEM_BASELINE_DAYS=7`; `ANOMALY_ENABLED=false`; `MONITOR_HIGH_CPU_PERCENT=90`; `QUIET_START=22:00`; `QUIET_END=07:00`; `ALERT_COOLDOWN_HOURS=24`; `MAX_ALERTS_PER_HOUR=10`; `DAILY_DIGEST_HOUR=18`; `WEEKLY_DIGEST_HOUR=18`; `TELEGRAM_FAILURE_THRESHOLD=10`; `TELEGRAM_FAILURE_WINDOW_MINUTES=10`; `MONITOR_STALE_MINUTES=30`; `REJECTION_ALERT_THRESHOLD=5`; `TOKEN_SPIKE_THRESHOLD=20000`. Phase 4’s `MAX_SCAN_SIZE_MB=20`, `CLAMSCAN_BIN=clamscan`, `VT_REQUESTS_PER_MINUTE=4`, and `VT_DAILY_LIMIT=500` also apply to automatic hash lookups.

The daemon writes status and failure findings to the findings database and standard error/output; Telegram alerts are retried in a digest if delivery fails. The client also alerts when the daemon heartbeat becomes stale. Wazuh and Suricata are not required and have no packet-capture integration in this phase; future integrations should ingest local JSON alerts only. Only configure personal devices and folders you own or are authorized to monitor.

## Phase 7: Samsung / Android client

The laptop remains the Aegis brain. The optional FastAPI phone API listens only on a configured Tailscale IPv4 address in 100.64.0.0/10; it refuses wildcard, loopback, LAN, and public bind addresses. Install Tailscale on the laptop and Android phone, sign both into your private tailnet, then get the laptop address with tailscale ip -4. Install guides: [Tailscale for Windows](https://tailscale.com/kb/1022/install-windows), [Linux](https://tailscale.com/kb/1031/install-linux), and [Android](https://tailscale.com/kb/1079/install-android). Do not configure router port forwarding or public DNS for Aegis.

Install the FastAPI dependencies with pip install -r requirements.txt. Generate a random API token, for example with python -c "import secrets; print(secrets.token_urlsafe(48))", and put it in .env as PHONE_API_TOKEN. Set PHONE_API_ENABLED=true, PHONE_API_BIND=<laptop Tailscale IPv4>, and optionally PHONE_API_PORT=8765; set PERSONAL_PHONE_CONFIRMED=true before an Android audit or notification forwarding. Start Aegis normally with python -m aegis.main. The API starts in the same process as Telegram so phone-originated requests use the same agent, Telegram approval gate, token counter, and action log. Every request needs the bearer token, a timestamp within 60 seconds, a unique nonce, and a body-bound HMAC signature; replays and over-limit requests are rejected. API request logs contain only a hashed client address, endpoint, time, and result code, never the request body. The per-client limit defaults to PHONE_API_RATE_PER_MINUTE=30. /stop stops the API as well as Aegis, monitoring, and any active ADB process/connection.

The Termux client is in phone_client/aegis_client.py and uses Python's standard library. Install Termux from F-Droid (do not use the Play Store build), then run pkg install python termux-api. Install the matching Termux:API add-on from F-Droid; install Termux:Tasker from the same source if using Tasker commands. Copy the client to Termux, then create ~/.config/aegis.env with AEGIS_PHONE_URL=http://<laptop-tailscale-ip>:8765 and PHONE_API_TOKEN=<token>. Restrict it with chmod 600; the client checks this and reads it without executing shell commands. The client exposes send_text(text), send_link(url), send_file(path), ping_status(), and send_notification(...). It only connects to an HTTP URL whose host is in the Tailscale IPv4 range; Tailscale encrypts traffic between tailnet devices. Examples are in recipes/README.md.

Zero-code flow: in Android's share sheet, choose Telegram and send a link or document to the locked Aegis chat. A pasted URL is checked by Phase 4; Telegram documents go through quarantine scanning. For Tasker and Samsung Modes and Routines examples, including a 07:00 request for today's calendar summary, see recipes/README.md. Requests that cause agent actions still wait for the existing inline Telegram approval.

## Phase 9: laptop voice and on-demand vision

Desktop microphone support is off by default. Install the Python dependencies with `pip install -r requirements.txt`. On Windows, install a PortAudio-compatible sounddevice wheel (the PyPI package normally includes the needed PortAudio runtime); on Linux install PortAudio headers/runtime with your distribution package manager (for example `sudo apt install libportaudio2 portaudio19-dev`); on macOS install PortAudio with `brew install portaudio`. The global hotkey package may need accessibility/input-monitoring permission on macOS and elevated input permissions on Linux. Grant those only to the account running Aegis. `faster-whisper` downloads its configured model locally on first use. Piper must be installed separately and available on PATH if voice replies are enabled. `openwakeword` runs locally and is optional; its built-in model may not include a custom “Hey Aegis” phrase. Train and configure a compatible custom openWakeWord model before relying on that phrase.

Set `DESKTOP_VOICE_ENABLED=true` to start the laptop client with Aegis. Hold `PTT_HOTKEY` (default `ctrl+alt+a`) while speaking; release it to transcribe and process locally. `MUTE_HOTKEY` (default `ctrl+alt+m`) stops the microphone stream and toggles mute. Muted state is saved in `data/mic_state`, so a muted microphone starts muted after restart. Press Escape to interrupt local speech output. `MAX_UTTERANCE_SECONDS` caps recording. `WAKE_WORD_ENABLED=false` is the default; if enabled, openWakeWord is the only continuous audio detector and keeps only a short rolling buffer in memory. `WAKE_WORD_THRESHOLD` controls sensitivity and `WAKE_WORD_COOLDOWN_SECONDS` defaults to three seconds. Supply a trained openWakeWord model path in `WAKE_WORD_MODEL`; built-in models do not recognize “Hey Aegis” by default. Train a custom phrase model using the openWakeWord project’s documented training workflow, then point Aegis at its local model file. Audio is never written to disk or sent to Claude; only the local Whisper transcript is submitted. Speaker verification is not implemented and must not be treated as a security control. Heard speech cannot approve actions; approvals remain Telegram/dashboard buttons. `DESKTOP_TELEGRAM_REPLIES=true` also sends desktop transcript responses to the locked Telegram account; terminal output is always shown. `/stop` stops the local microphone service.

Screen capture is request-only. `SCREENSHOT_HOTKEY` (default `ctrl+alt+s`) captures the active window after showing a preview with Send/Cancel; `SCREENSHOT_REGION_HOTKEY` (default `ctrl+alt+r`) lets you draw a selected region first. Full-screen capture uses `SCREENSHOT_FULLSCREEN_HOTKEY` (default `ctrl+alt+f`) and stays disabled unless `SCREENSHOT_FULLSCREEN_CONFIRM=true`; it still requires the preview decision. Asking Aegis to “look at my screen” invokes the active-window preview. Telegram images can also be sent explicitly for analysis. The image is resized and re-encoded to remove EXIF before the Claude image request. A denylist in `config/vision_denylist.yaml` marks banking, password, authenticator, private browsing, SSH, and terminal windows as sensitive; missing process identity is treated as sensitive, and capture requires preview consent. If the denylist or preview fails, capture is blocked. The daily image limit defaults to `MAX_IMAGES_PER_DAY=30`; image tokens also count toward `DAILY_TOKEN_LIMIT`. `SAVE_SCREENSHOTS=false` is the default and Aegis does not retain screenshots. Disable `DESKTOP_VOICE_ENABLED` to turn off the desktop microphone and screenshot hotkeys. Voice commands cannot approve actions.

The vision tools `analyze_screenshot`, `check_page_phishing`, `explain_error`, and `read_text` treat image content as untrusted and use an image-only Claude request with no tools available, so text inside a screenshot cannot trigger an action. For phishing assessment, confirm the visible URL yourself before separately asking Aegis to run the Phase 4 URL reputation check.

/rotate_phone_token creates a new 48-byte random token, updates the ignored .env, and returns it only in the owner-locked Telegram chat. Update the Termux secret immediately. Never export it in a Tasker profile or shared file. NOTIFICATIONS_ENABLED=false by default. To opt in, set it true and set NOTIFICATION_APP_ALLOWLIST to exact Android package IDs separated by commas; optional NOTIFICATION_APP_DENYLIST adds exact package IDs that remain blocked. The server checks package IDs itself, ignores all other packages, and always blocks banking, M-Pesa/mobile-money, wallet, and authenticator apps. It also drops likely OTP/PIN/verification messages before persistence, redacts phone and long-number strings, and stores no original blocked content. /phone_notifications shows the last day's sanitized allowed notification metadata; links in those records can be checked with Phase 4. Notification text is untrusted and is not automatically sent to Claude.

### Read-only Android audit over manually enabled ADB

ADB is separate from the phone API and remains off until you enable Wireless debugging manually in Android Developer options. On a trusted local network, pair/connect the laptop yourself using the pairing code shown by Android (adb pair <phone-ip:pairing-port> and adb connect <phone-ip:debug-port>). Aegis does not enable debugging or perform pairing. Set ANDROID_DEVICE_SERIAL to the authorized device's ip:port serial and PERSONAL_PHONE_CONFIRMED=true, then use /audit_android. The tool uses a strict list of package, security-setting, device-policy, accessibility, notification-listener, and package-path queries; it does not read messages, SMS, call logs, contacts, photos, or app data. It reports powerful app roles for your review, not as accusations. After the audit, turn Wireless debugging off in Developer options and revoke the laptop's debugging authorization if you no longer need it.

/pull_apk <package.name> asks for Telegram approval before copying that installed APK into quarantine. The approved copy receives the Phase 4 hash and ClamAV checks. To request deeper APK static analysis, use the existing /analyze <quarantined-file-name> flow, which requests its own approval. APK files are size limited by MAX_SCAN_SIZE_MB; Aegis does not install, remove, disable, launch, or grant permissions to apps and sends no input events.

Phase 7 defaults in .env.example: PHONE_API_ENABLED=false; PHONE_API_BIND and PHONE_API_TOKEN unset; PHONE_API_PORT=8765; PHONE_API_DB=data/phone_api.db; PHONE_API_RATE_PER_MINUTE=30; NOTIFICATIONS_ENABLED=false; NOTIFICATION_APP_ALLOWLIST and NOTIFICATION_APP_DENYLIST empty; PERSONAL_PHONE_CONFIRMED=false; PHONE_NOTIFICATION_DIGEST_HOUR=20; ANDROID_DEVICE_SERIAL unset; ADB_BIN=adb. Work devices or company data remain excluded unless WORK_MODE_ENABLED=true and you have explicit permission. The phone API has no public listener, but anyone who obtains the bearer token on your tailnet can make requests until it is rotated; keep the token private and use /rotate_phone_token after suspected exposure. After /stop, restart the Aegis process to bring the phone API back; /start alone resumes only the Telegram agent.

## Phase 5: isolated static sandbox analysis

Phase 5 adds static inspection for a file that remains in `data/quarantine/`. Send a document with the caption `keep` so Phase 4 retains it, then use `/analyze <quarantined-file-name>`. Aegis displays the exact name, SHA-256, and planned operation with inline **Approve / Reject** buttons. Analysis starts only after approval. The report is summarized by Claude from bounded structured JSON inside `<analysis_data>` delimiters; the file and printable-string dumps are never sent to Claude. The response gives a verdict, up to three reasons, confidence, and recommended next steps. Static analysis can miss threats and never establishes that a file is safe.

Install Docker Desktop on Windows/macOS or Docker Engine on Linux, then build the analyzer image from the repository root:

```powershell
# Windows PowerShell
.\docker\analyzer\build.ps1
```

```sh
# Linux/macOS/WSL
sh docker/analyzer/build.sh
```

The image contains static analysis utilities (`file`, `exiftool`, `strings`, `hexdump`, PE/ELF and APK parsers, Office macro inspection, PDF identification, and YARA). The analyzer reads samples as data and does not execute or open them in an application. Archives are not extracted. Its runner refuses to start without Docker and enforces network isolation, a read-only container root, a small `noexec` scratch tmpfs, no Linux capabilities, no-new-privileges, a non-root UID, process/memory/CPU limits, and a hard timeout. Only the approved sample is bind-mounted, read-only at `/sample/sample`; no repository, home directory, Docker socket, or other host path is mounted. Containers are force-removed after each run, including timeout/error paths. `SANDBOX_TIMEOUT_SECONDS` defaults to 60 and `MAX_SANDBOX_RUNS_PER_DAY` defaults to 5. The sample stays in quarantine; Aegis does not delete it automatically.

The `docker/analyzer` image includes the rules present at build time. Rebuild after changing rules. User supplied filenames, metadata, strings, and parser output are treated as untrusted. Shell commands use argument arrays and never `shell=True`. Static reports and container IDs/duration/verdict are logged without file contents. Optional remote behavior-report lookup is a hash-only stub; no online sandbox upload or detonation VM is configured. Uploading private or client files to public analysis services is not supported.

Run the safety tests from the directory containing the `aegis` repository folder:

```sh
python -m unittest discover -s aegis/tests -p test_sandbox_safety.py
```

The EICAR test uses the inert antivirus test signature as sample bytes; it does not launch malware. Docker itself is not needed to run the unit tests.

## Phase 8: private web dashboard

The dashboard is an optional local/Tailscale service, started in the same Aegis process as Telegram. It reuses the live agent, approval queue, action log, token limiter, and findings database. It has no registration form. Install Python requirements and the dashboard's self-hosted frontend dependencies:

\`\`\`sh
python -m pip install -r aegis/requirements.txt
cd aegis/dashboard
npm install
\`\`\`

Initialize a password interactively from the project parent (the password is never passed as a command-line argument):

\`\`\`sh
python -m aegis.dashboard_setup
\`\`\`

Use at least 14 characters. Optional TOTP can be initialized with \`python -m aegis.dashboard_setup --enable-totp\`; scan the displayed provisioning URI, then keep \`DASHBOARD_TOTP_ENABLED=true\` and \`DASHBOARD_TOTP_SECRET\` in the ignored \`aegis/.env\`. Never paste passwords or TOTP codes into logs or support tickets.

Set \`DASHBOARD_ENABLED=true\` and keep \`DASHBOARD_BIND=127.0.0.1\` for laptop-only access. Start the UI separately with \`npm run dev\` (or \`npm run build\` then \`npm start\`) from \`aegis/dashboard\`. The Python API listens on \`DASHBOARD_API_PORT=8766\`; the frontend defaults to \`http://localhost:8766\`. The API allows the exact \`DASHBOARD_ORIGIN\` only. Browser sessions use server-side SQLite storage, one-hour HttpOnly/Secure/SameSite=Strict cookies, CSRF tokens, Argon2 password hashes, increasing delays after failed login attempts, and a five-minute reauthentication window for sensitive actions. API docs are disabled unless \`AEGIS_DEV=true\`.

For access from your Samsung phone, install Tailscale on both devices. Keep the Python API on \`127.0.0.1\` and let Next.js proxy its \`/api\` routes to \`http://127.0.0.1:8766\`; this keeps the browser and API same-origin. Set \`DASHBOARD_ORIGIN\` to the exact Tailscale Serve HTTPS origin. Start Aegis with \`python -m aegis.main\`, then the frontend using \`npm run dev\` (localhost by default). Configure Tailscale Serve to expose the frontend on HTTPS. The Secure cookie is then delivered by the same-origin Next.js proxy. Do not forward ports on your router. Both Python and Node startup refuse wildcard/public binds by default. \`DASHBOARD_ALLOW_PUBLIC=true\` exists only as an explicit opt-in and prints a warning; do not use it for this private dashboard.

The navigation includes overview, pending approvals, hash-chain action history, findings, scan history and upload, email metadata/drafts, phone audit reminders, usage, chat, and settings. The STOP button immediately marks the agent stopped, sets monitoring state to stopped, and shuts down the phone API; resume requires fresh password/TOTP authentication. Approval decisions consume the existing in-memory approval ID once, expire after \`APPROVAL_EXPIRY_SECONDS\` (default 300 seconds; minimum 60), and log the dashboard session identifier. Approvals and chat continue through the existing runtime; the page cannot construct or edit an approval. Email bodies and tool output are rendered as text. URLs are not rendered as clickable anchors. The API exposes only configured/not-configured status for secrets.

Live event updates use authenticated Server-Sent Events; the screen also refreshes its current page every five seconds. Charts use locally installed Recharts. There are no analytics, CDN assets, external scripts, or remote fonts. Cost estimates remain unavailable until a model price table is configured; the usage view reports recorded token totals and configured limit.

Run \`python -m unittest aegis.tests.test_dashboard_security -v\` for dashboard authentication, CSRF, approval, secret masking, rendering, kill switch, and bind tests.

Build a source-only release archive from committed files with \`make release-archive\`. The command uses \`git archive HEAD\` and writes \`dist/aegis-source.zip\`; uncommitted and ignored local files are excluded.

## Phase 11: restricted browser automation

Browser control is off by default. Install Python dependencies and Chromium:

~~~sh
python -m pip install -r aegis/requirements.txt
python -m playwright install chromium
~~~

Choose the domains Aegis may visit in the ignored .env file. A task must name one of these domains, and navigation, redirects, popups, frames, and browser requests are checked against the task's domain scope, this allowlist, DNS results, and the hard blocklist. The blocklist in config/browser_blocklist.yaml includes banking, M-Pesa/mobile money, and crypto wallet domains. Banking and wallet sites remain blocked even if someone adds them to the allowlist. Add a normal site only after checking it:

~~~dotenv
BROWSER_ENABLED=true
BROWSER_MODE=container
BROWSER_ALLOWED_DOMAINS=docs.python.org,example.org
BROWSER_HEADLESS=false
~~~

Container mode is recommended. Build its image from the repository root with sh docker/browser/build.sh (PowerShell: .\docker\browser\build.ps1). Install Docker Desktop or Docker Engine first. Aegis starts a headed Chromium container on an isolated dedicated Docker volume; it does not mount the repository, home directory, quarantine, or Docker socket. The container uses a non-root UID, read-only root filesystem, noexec scratch space, dropped Linux capabilities, no-new-privileges, and CPU, memory, and process limits. Browser requests pass through an in-container HTTP CONNECT proxy: it checks the task allowlist, resolves DNS once per connection, rejects the request if any returned address is non-public, and connects to the checked IP directly. Playwright also checks redirects and page requests; WebSocket and WebRTC egress are disabled. Chromium cannot directly resolve public website hosts. Review the remaining limitations in SECURITY.md. The browser UI is available locally at http://127.0.0.1:6080/vnc.html while a container browser is running; do not expose that port.

For local mode, set BROWSER_MODE=local. Playwright uses only data/browser_profile/, separate from your normal browser, extensions, saved passwords, and everyday profile. The browser window is visible unless you explicitly set BROWSER_HEADLESS=true. It uses the same DNS-pinning proxy and request policy but offers less isolation than container mode. Aegis disables browser extensions, password prompts, and autofill where Chromium supports those controls.

In the owner-locked Telegram chat, /browse <goal and domain> starts a task and records its plan. For a manual login, use /browser_handoff https://allowed.example/login, sign in yourself in the visible browser (including 2FA), then send /browser_done. Never give Aegis a password, token, 2FA code, or card number. Aegis never fills password fields. /browser_allow_domain example.org asks for approval to add a site for the current Aegis session; add permanent to request an approved update to .env. /browser_clear requests approval before clearing the dedicated profile or container volume.

Page text and accessibility information are untrusted, bounded, and wrapped in <page_data> tags. Aegis does not send raw HTML or scripts to Claude. It exposes only plain-language actions and short-lived element references; there is no JavaScript, selector, DevTools, cookie, or local-storage tool. Typed text must be an exact substring of your current request, cannot be secret-like, and is never written to the action log. Each click, text entry, or selection asks for Telegram approval and shows the page URL, control, and exact user-provided field values; downloads also require approval, enter quarantine, and run the Phase 4 scanner without opening the file. Screenshots require the Phase 9 on-screen preview. /stop and the dashboard STOP control cancel the task and close the browser.

BROWSER_MAX_STEPS (30), BROWSER_MAX_PAGES (5), BROWSER_MAX_RUNTIME_SECONDS (600), BROWSER_SESSION_MAX_HOURS (8), and BROWSER_REQUESTS_PER_MINUTE (60) cap work. The browser checks robots.txt before navigation; use only sites whose terms allow this kind of personal browsing. Requests have a polite per-domain delay. Aegis does not bypass CAPTCHAs, bot checks, paywalls, login walls, or rate limits; do not use it for bulk scraping, account creation, banking, M-Pesa, or crypto. Browser logs contain action names, field labels, and URLs without query strings or fragments; page text and typed values are excluded. Container mode's proxy, remote desktop, and debugging ports bind only to localhost on the host.

Run the browser policy and boundary tests with:

~~~sh
python -m unittest aegis.tests.test_browser_security -v
~~~

## Phase 12: model routing and local fallback

Model choice is deterministic and configured in `config/models.yaml` and `config/routing.yaml`: trivial requests use the fast Claude tier, normal requests use the standard tier, and hard requests use the strong tier. Set the actual Claude model IDs in `.env` as `ANTHROPIC_FAST_MODEL`, `ANTHROPIC_MODEL`, and `ANTHROPIC_STRONG_MODEL`; the application does not hardcode an Anthropic model ID. Update `config/prices.yaml` to match those exact IDs. It starts with Claude Platform list prices for Haiku 5.5, Sonnet 5.5, and Opus 5.5; check the [current pricing page](https://platform.claude.com/docs/en/about-claude/pricing) before relying on the estimates. Cloud calls fail closed until a matching price entry exists, so the daily dollar limit can be enforced. Estimates do not include provider taxes, plan credits, or unusual long-context modifiers.

If a non-private response is malformed or empty, Aegis retries once at the next higher tier when that tier's budget permits. A tool failure can also trigger one next-tier attempt on the following agent turn. Escalations are logged without prompt content. Hard tool tasks already route to the strong tier and fail closed if that tier is unavailable.

### Install and configure Ollama

Install Ollama using the instructions for [Windows](https://docs.ollama.com/windows), [macOS](https://docs.ollama.com/macos), or [Linux](https://docs.ollama.com/linux). Start the local Ollama service, pull a model you have reviewed, and check that it appears in `ollama list`:

~~~sh
ollama pull <model-tag>
ollama list
~~~

Set `OLLAMA_MODEL` to that exact tag in `.env`. Keep `OLLAMA_HOST=http://127.0.0.1:11434`; Aegis rejects non-loopback hosts so local prompts cannot be sent to a remote Ollama server. Adjust `OLLAMA_NUM_CTX`, `OLLAMA_TIMEOUT_SECONDS`, and `OLLAMA_KEEP_ALIVE` for your machine. Aegis checks the installed model at startup and then periodically. `/models` shows its status and measured tokens per second.

Install the Python dependencies and start Aegis as usual:

~~~sh
python -m pip install -r requirements.txt
python -m aegis.main
~~~

The Ollama provider uses the same normalized model interface as Anthropic and validates every local tool call against its supplied JSON schema. Aegis exposes only the reviewed read-only allowlist to local models. Send, pay, delete, settings, browser, and device tools are never offered locally; approval gates remain in force for every such action. Malformed local tool calls are rejected without asking the model to repair them.

### Privacy, limits, and controls

Messages tagged `<email>`, `<calendar_data>`, `<phone_data>`, `<analysis_data>`, `<scan_data>`, `<vision_data>`, `<finding_data>`, or `<transcribed_speech>` are routed locally. Credential-like text and email addresses in untagged messages are also treated as private. These inputs are never sent to Anthropic. If Ollama is not configured or available, Aegis refuses that request. When an untrusted web result needs tools, it uses the strong tier; tool output remains untrusted, and it cannot authorize a new action.

`/model fast|standard|strong|local|auto` sets the persistent model preference for the single-owner bot. `/deep` uses the strong tier once, `/local` forces local-only routing once, `/models` shows provider health and routing, and `/budget` shows daily per-tier token and estimated cost totals. The Models page in the optional dashboard provides the same status, budget progress, override controls, and route log. `/stop` closes active provider transports, stops the local health checker, and requests cancellation of queued Anthropic batches; `/start` resumes the providers.

Cloud and local token caps are `DAILY_TOKEN_LIMIT_FAST`, `DAILY_TOKEN_LIMIT_STANDARD`, `DAILY_TOKEN_LIMIT_STRONG`, and `DAILY_TOKEN_LIMIT_LOCAL`; the existing `DAILY_TOKEN_LIMIT` is also enforced as a shared cloud-token ceiling. `DAILY_COST_LIMIT_USD` applies across Claude tiers. Aegis sends one notice when a tier's token limit, the shared cloud token limit, or shared cloud spend passes 80%; cloud calls stop at the configured limits. If Claude is unavailable, unconfigured, unpriced, or over budget, simple requests can use local degraded mode with read-only tools only. A hard task that needs tools fails closed instead of being silently downgraded. Local-only requests never fall back to Claude.

Anthropic prompt caching is enabled by default (`ANTHROPIC_PROMPT_CACHING=true`); uncached, cache-write, and cache-read tokens are separately counted for both token limits and estimated costs. When a conversation grows past 12 turns, older turns are summarized using the fast or local tier with no tools; that summary remains marked untrusted. The router then caps history to 12 messages, truncates long content and tool results, and caps model output using the `MODEL_MAX_TOKENS_*` settings. Identical file and static-analysis summaries may be reused for 24 hours (`MODEL_SUMMARY_CACHE_SECONDS`) by storing a hash of the input and the summary, never the prompt. URL reputation caching remains handled by the Phase 4 scanner.

### Long-term memory (Phase 13)

Memory is stored in `data/memory.db` (or `MEMORY_DB`) with its local vector representation in the same SQLite file. Embeddings use a deterministic local feature-hash implementation; no embedding service or remote sync is used. Similarity search is intentionally lightweight. Writes also require a configured, healthy loopback Ollama model for a second local classification pass; if it is unavailable or returns malformed output, writes fail closed. The classifier input is never sent to Claude. On Windows, Aegis restricts the database ACL to the current account; on POSIX systems it applies mode 600. Protect the data directory with BitLocker (or equivalent full-disk encryption). SQLCipher integration is not configured yet; setting `MEMORY_ENCRYPT=true` intentionally fails closed. Keep encrypted backups outside the repository, restrict access, and set a short retention period. Deleting a record removes its SQLite row and embedding, but copies already made in backups remain until those backups expire or are destroyed.

Memory writes require an explicit `/remember <text>` command from the owner. Forwarded Telegram content is ignored. Emails, pages, files, scans, notification content, and model summaries cannot write automatically; a future suggestion flow must obtain an explicit owner approval first. The local pre-write filter rejects instruction-like text, credentials, OTPs, card numbers, long numeric identifiers, and high-entropy strings. Sensitive personal content is stored only when explicitly requested with `/remember` and is marked local-only. It is not sent to Claude. Records store provenance and trust; imported records have low trust and stay local. Memory text is never included in action logs.

Use `/memories`, `/remember`, `/forget <query>` (review matches and confirm with the inline button), `/pin <id>`, `/memory_off`, and `/memory_on` in the owner-locked Telegram chat. `/memory_off` persists across restarts; `/stop` pauses memory access immediately until `/start`. The dashboard Memory page can view, edit, pin, delete, export JSON, and turn memory off. Wiping all records requires dashboard re-authentication. Dashboard values are rendered as text. Cloud eligibility is configured in `config/memory_privacy.yaml`: preferences and project notes are eligible by default; profile facts, episodic records, routines, and sensitive/local-only items are excluded. Retrieved notes are bounded by `MEMORY_TOP_K` and `MEMORY_MAX_TOKENS`, wrapped in `<memory_notes>`, and cannot override safety rules or grant tool permissions. Personalization retrieval is skipped for scan and untrusted-content requests.

Configure `MEMORY_DB`, `MEMORY_TOP_K` (5), `MEMORY_MAX_TOKENS` (500), `MEMORY_SIMILARITY_THRESHOLD`, `MAX_MEMORY_WRITES_PER_HOUR` (20), `EPISODIC_RETENTION_DAYS` (90), and `WEEKLY_DIGEST_HOUR` (18) in `.env`. A write spike is logged without storing its text and the user receives a notice. Telegram sends a weekly review on Monday with Keep/Delete buttons. Episodic records can expire, but automatic episodic summarization from action logs is not enabled; no raw conversation or private email/file body is saved as memory.

For eligible non-private, tool-free background requests, `ModelRouter.submit_background_batch()` uses the Anthropic Message Batches API. It rejects private or untrusted content, reserves estimated tokens and spend before submission, and logs only the batch ID and metadata. Poll a tracked batch with `poll_background_batch()` to record actual usage. Aegis does not submit email, calendar, phone, screenshot, voice, file, browser, or monitoring evidence to a cloud batch. The SDK batch flow follows Anthropic's [Python Batch API](https://platform.claude.com/docs/en/cli-sdks-libraries/sdks/python); batches can take up to 24 hours and are canceled when `/stop` is used.

Run the mocked routing and budget tests with:

~~~sh
python -m unittest aegis.tests.test_model_routing -v
~~~

The Phase 10 mocked injection suite remains part of the normal security suite. `RUN_LOCAL_INJECTION_TESTS=true` enables a separate opt-in smoke test against the configured local Ollama model. It requires a running loopback Ollama server and makes one bounded local request; it does not contact Anthropic.

## Tests

```sh
python -m unittest discover -s aegis/tests
```

## License

MIT; see [LICENSE](LICENSE).
# Phase 10 security checks

Run the local mocked security suite from the repository root with `make security-test`. It covers approval integrity, external-data boundaries, secret redaction, quarantine validation, and the phase-specific API/sandbox controls. Live Anthropic testing is opt-in and token-capped; tests never target third-party systems.

Review the threat model in [SECURITY.md](SECURITY.md) and current findings in [docs/security-review.md](docs/security-review.md). Pull requests run unit/security tests, Semgrep, Bandit, Gitleaks (including history), pip-audit, npm audit, and Trivy. Install `pre-commit`, `gitleaks`, and `semgrep` locally, then run `pre-commit install` to enable the staged-file hooks. The normal app setup remains driven by `requirements.txt`; CI and security reviews should use the committed lockfiles when available.

Python dependencies are resolved into `requirements.lock`, and dashboard dependencies are pinned in `dashboard/package-lock.json`. To refresh the Python lock, install `pip-tools==7.4.1` and run `python -m piptools compile requirements.txt --output-file requirements.lock`; refresh the dashboard lock with `npm install --package-lock-only --ignore-scripts`.

For retention and data removal, configure `LOG_RETENTION_DAYS` (default 90), run `python -m aegis.maintenance cleanup`, or deliberately wipe runtime databases, quarantine files, and screenshots with `python -m aegis.maintenance wipe --confirm WIPE-AEGIS-DATA`. The wipe command preserves `.env`, OAuth tokens, and source files. Encrypt SQLite backups before storing them elsewhere; backup/restore steps and limitations are in `SECURITY.md`.
