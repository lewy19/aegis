$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
docker build --file (Join-Path $PSScriptRoot "Dockerfile") --tag aegis-static-analyzer:latest $RepoRoot
if ($LASTEXITCODE -ne 0) { throw "Analyzer image build failed." }
