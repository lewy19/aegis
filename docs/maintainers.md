# Maintainer release and GitHub settings

Before public launch, configure the repository in GitHub:

- Enable private vulnerability reporting and Security Advisories.
- Enable secret scanning and push protection (where available for the plan).
- Enable Dependabot alerts, security updates, and grouped version updates.
- Protect `main`: require CI checks and review, disallow force pushes/deletion,
  and require signed commits or signed release tags.
- Enable 2FA on maintainer accounts and use least-privilege GitHub tokens.
- Set a concise repository description and relevant GitHub topics; do not claim
  threat prevention or certification.
- Add a social preview only after preparing synthetic art and checking the
  exported image for accidental personal information.
- Review workflow permissions; never use `pull_request_target` with untrusted
  pull-request code.

The repo-specific settings are manual and are not inferred from workflow files.
Record verification in `docs/release-checklist.md` before tagging.

## Suggested `good first issue` queue

Create the `good first issue` label and add these as issues only after the
repository is public and the scope has been checked:

1. Add a Windows-specific ClamAV and YARA setup smoke test.
2. Improve configuration validation messages for missing model prices.
3. Add a synthetic Telegram approval-flow demo fixture.
4. Document SQLite backup restore and retention for each database.
5. Add a clean-container quickstart job with mocked Telegram and model clients.

These are suggestions; no GitHub issues or labels have been created by the
local release preparation.
