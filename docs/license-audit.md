# Third-party license audit

The Python and dashboard dependency reports must be generated from the exact
release lockfiles, reviewed, and attached to the release. Generate them with:

```sh
python -m pip install -r requirements.lock pip-licenses==5.0.0
pip-licenses --format=markdown --with-license-file --output-file=PYTHON_LICENSES.md
cd dashboard
npm ci --ignore-scripts
npx --yes license-checker@25.0.1 --production --csv --out NPM_LICENSES.csv
```

CI regenerates both inventories for the tagged release. Maintainers must review
all direct and transitive dependency licenses, including unknown/custom entries,
before enabling the release workflow. Reports are not a substitute for checking
the actual license texts and notices.

ClamAV, YARA, Gitleaks, Semgrep, Docker, and Trivy are external executables or
container components; they are not redistributed as part of the source Python
package. The Compose image includes operating-system scanner packages and a
version-pinned Gitleaks build, so its image SBOM/license inventory also needs
review. No third-party YARA rules, Whisper weights, openWakeWord models, Piper
voice models, or other model weights are bundled. Their licenses vary by
project, model, and voice: users must check the license and service terms for
each asset they download before use or redistribution. `NOTICE` is provisional
until this review is complete.
