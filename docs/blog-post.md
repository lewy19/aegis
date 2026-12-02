# Building Aegis: a safety-first personal assistant (draft)

Aegis began as a personal experiment in combining a conversational assistant
with defensive scanners and everyday account workflows. The project is an
orchestrator for tools such as ClamAV, YARA, Gitleaks, and Semgrep; it does not
certify files as harmless or replace endpoint security.

The main design lesson so far is that model judgment is not an authorization
system. Email, pages, files, and scanner output are untrusted input. Sensitive
actions need a separate approval step that shows the complete effect. The
project also keeps local-only data away from cloud model calls where configured.

This is an early alpha with substantial operational limits: platform-specific
hardening needs independent verification, static scans miss threats, local
models vary, and the many integrations increase the attack surface. The release
will remain blocked until history scanning, dependency licensing, and the
security checklist are complete. This draft should be reviewed and personalized
by the project author before publication.
