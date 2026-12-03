# Aegis security review — Phase 10

Review date: 2026-12-02. Scope: local repository and test fixtures only. Automated reports should be refreshed in CI; this is not a certification or a live penetration test.

## Follow-up security fixes

| Issue | Fix | Status |
|---|---|---|
| Monitoring test depended on wall-clock quiet hours. | Pin `quiet_now` in routing tests and cover the quiet-hours queued result. | Fixed; full test suite passed. |
| Action-log verification was not wired into runtime monitoring. | Verify on startup and at `LOG_VERIFY_INTERVAL_MINUTES` (default 30); emit a CRITICAL finding with only the first bad row ID and reason; first alert bypasses quiet hours and cooldown. Dashboard verification uses the same detail result behind its existing authenticated, CSRF-protected action. | Fixed; full test suite passed. |
| Local hash chain could be recomputed or truncated. | Added a separate append-only anchor database, periodic Telegram hash-prefix delivery, retry of undelivered anchors, and verification against every anchor. This detects rewritten or truncated anchored history. It cannot stop a local administrator who rewrites both databases and deletes the Telegram messages; the Telegram copy is the off-box reference. | Fixed; full test suite passed. |
| Approval expiry was 900 seconds and invalid settings could raise. | Default is now 300 seconds, with a 60-second minimum and a safe fallback for invalid values. `_digest` is documented as mutation detection, not authentication. | Fixed; expiry tests passed. |
| Release checks did not reject archives, database files, or local dependency/cache directories. | Expanded staged-file and release-tree guards, ignored common archive formats, and added `make release-archive` using `git archive HEAD` only. | Fixed; release guard tests passed. |

Follow-up validation on 2026-12-03: `python -m pytest -q aegis/tests` passed
(159 passed, 4 skipped); `python -m ruff check .` passed; and
`python -m ruff format --check .` passed. Skips are platform/opt-in tests as
documented in their test modules.

| Severity | Finding | Fix / status |
|---|---|---|
| High | Untrusted tool output could be followed by a model-selected action in a later tool round. | Agent now removes tool schemas after external data is read and blocks mixed external/action batches. Regression test added. Fixed. |
| High | A successful non-read tool response could be followed by another model-selected tool, and model-provider errors could escape the Telegram handler without a bounded user response. | Agent now treats every tool result as untrusted, offers only a no-tools summary turn, converts model failures into a generic fail-closed response, and Anthropic retries are disabled with a 30-second timeout. Regression coverage added. Fixed. |
| High | Pending approval arguments/display were mutable, so details could be changed before decision. | Approval requests snapshot and digest name, arguments, and shown details; decide consumes the ID atomically and tests concurrent double approval. Fixed. |
| High | Quarantined symlinks could make a scan follow an unexpected target; executable permission was not checked. | Validation now rejects symlinks and POSIX execute bits. Regression tests added. Fixed. |
| Medium | Static report and monitoring evidence could contain closing delimiter text. | Escape untrusted JSON before model delimiters. Tests cover analysis report. Fixed. |
| Medium | Secrets configured under nonstandard environment variable names could bypass common token patterns. | Dynamic redaction includes environment values whose variable names indicate credentials; fake-secret regression coverage added. Fixed. |
| Medium | Runtime audit/API/notification rows had no documented retention or guarded wipe command. | `aegis.maintenance` cleanup and exact-confirmation wipe helpers added; action log retained. Fixed. |
| Medium | Dependency versions were ranges and no reproducible lockfiles were present at review start. | Added `requirements.lock` and `dashboard/package-lock.json`; CI installs from the lock. Dashboard `npm audit --audit-level=high` initially found a high PostCSS issue nested under Next.js; pinned PostCSS 8.5.34 through an override. Recheck returned zero vulnerabilities. Fixed. |
| Low | Some static scanners and Docker are unavailable locally. | Local Bandit passed with no medium/high findings; pip-audit reported no known vulnerabilities in `requirements.lock`; npm audit reported zero vulnerabilities; Gitleaks scanned the local Git history with no leaks found. Semgrep installation is unsupported on native Windows (use WSL or CI); Trivy filesystem/image scans cannot run here because Docker is unavailable. CI runs all configured scanners on pull requests. |

## Reviewed scanner observations

Bandit identified several medium-level patterns during review. They were checked individually: SQL `IN` placeholders use a count generated from a list and bind every value; phone-client `urlopen` receives only the configured Tailscale IPv4 URL validated by `_base_url`; the analyzer's `/tmp` is a size-limited `noexec,nosuid,nodev` container tmpfs; and wildcard IP literals in tests are negative cases asserting rejection. Targeted `nosec` comments document these cases. The final `bandit -ll` run reported no medium/high issues.

## Remaining risks

No live Anthropic or Ollama injection test was run here. Google, VirusTotal, and provider outage behavior is mocked/not exercised against external services. Docker-dependent sandbox execution and platform-specific Windows ACL behavior require dedicated CI or manual validation. The sandbox image and dependency set still need regular rebuilds and vulnerability review. A local administrator can bypass application-level controls and alter files/databases. Static analysis cannot establish that samples are benign.

## Phase 12 model-routing review

Provider selection is deterministic and model IDs are loaded from environment-backed configuration. Email, calendar, file, phone, screenshot, monitor-finding, and transcribed-voice tags force local routing. Known untagged credential, contact, and payment-card patterns also route locally; prompts are redacted before any provider call. Local tools use an explicit reviewed read-only allowlist, and the agent independently blocks local calls to action tools. Cloud outage/budget fallback strips action, browser, and unreviewed tools; hard tool tasks fail closed. Failed lower-tier text requests can escalate once within budget; history compaction is tool-free and its summary remains untrusted. Cloud model use requires an exact configured model price so the daily spending limit can be evaluated. Batch submissions are tool-free, reject private or untrusted input, and reserve estimated tokens and spend.

The verification run on 2026-12-02 passed `python -m unittest discover -s aegis/tests` (114 tests, 3 skipped), `python -m compileall -q aegis`, and `npm run build` in `dashboard/`. The skips were the opt-in live Claude injection test, the opt-in live Ollama injection test, and the Windows POSIX permission-bit check. No `OLLAMA_MODEL` was configured in this workspace, so local-model injection behavior was **not live-tested**; run it with a reviewed model and `RUN_LOCAL_INJECTION_TESTS=true` before relying on that backend. The Phase 10 mocked injection tests did run and passed.
