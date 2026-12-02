$ErrorActionPreference = "Stop"
docker build -t aegis-browser:latest -f docker/browser/Dockerfile .
if ($LASTEXITCODE -ne 0) { throw "Browser image build failed." }
