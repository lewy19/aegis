# Contributing

## Development

Use Python 3.11+, create a virtual environment, install `requirements-dev.lock`
with `--require-hashes`, and install dashboard dependencies with `npm ci` in
`dashboard/` if editing the UI. Run `make security-test`, `ruff check .`,
`ruff format --check .`, and the dashboard lint/build commands relevant to your
change. CI is authoritative.

Every new tool must declare whether it is read-only or action-capable. For each
tool, review least privilege, approval classification, external-data wrapping,
logging/redaction, failure behavior, and add tests including prompt-injection
cases. Model output or file/web/email content is never authorization.
Action-capable tools must use the shared approval gate and show exact effects.

Do not add telemetry, analytics, remote fonts/CDNs, secret-bearing fixtures,
real personal data, malware samples, or real phishing pages. Tests should use
synthetic content and the inert EICAR test string only. Do not disable a failing
security check to make CI pass.

## Pull requests

Use the pull request template and sign commits with the Developer Certificate
of Origin (`git commit -s`). There is no CLA. By submitting, you certify the
contribution is yours or you have the right to submit it under the project
license. Keep changes focused and document user-visible risks and limitations.
