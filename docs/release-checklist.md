# v0.1.0-alpha release checklist

**Status: BLOCKED. Do not tag or publish until every required item is verified.**

## Repository sanitization

- [ ] Run Gitleaks across every branch and tag with redaction enabled; retain a
  count-only report. Rotate every exposed credential and rebuild sanitized
  history if required.
- [ ] Run TruffleHog across all refs/history; resolve every finding.
- [ ] Review every tracked file and all refs for owner IDs, contacts, real paths,
  account data, screenshots, logs, databases, and private domains.
- [ ] Verify ignore rules and the pre-commit block list against ignored and
  staged files.
- [ ] Review fixtures; allow only synthetic data and inert EICAR test content.
- [ ] Confirm Phase 10 findings are fixed and link the final review report.

## Legal, name, and packaging

- [ ] Set copyright holder after the author chooses the legal name to publish.
- [ ] Generate Python and npm dependency license reports; review each license,
  including scanner tools and any separately downloaded model/voice assets.
- [ ] Complete GitHub, PyPI, npm, and relevant trademark clearance for the
  selected name. Current name research found existing Aegis software projects;
  this is not legal clearance.
- [ ] Build and test `aegis init`, `aegis doctor`, container setup, and the
  documented quickstart on a clean machine.
- [ ] Verify no telemetry or undocumented network requests.
- [ ] Review synthetic demo frames for accidental personal data.
- [ ] Set the public repository description/topics and add a reviewed synthetic
  social preview; verify all five starter issues and the `good first issue` label.

## Release security

- [ ] CI passes tests, lint, types, Semgrep, Bandit, secret scans, dependency
  audits, license scan, docs-link scan, and container scans.
- [ ] Generate and inspect SBOM and checksums from the tagged source.
- [ ] Sign release artifacts and container image where supported; verify them.
- [ ] Confirm GitHub private vulnerability reporting, secret scanning and push
  protection, Dependabot, protected main branch, required checks, signed tags,
  and account 2FA.
- [ ] Rotate any credentials ever found in Git history.
- [ ] Publish only GitHub Release artifacts. PyPI publishing remains disabled
  until trusted publishing is explicitly configured.

Do not check an item based only on a previous phase report. Save tool versions,
scan scope, commit ID, and redacted results with the release record.
