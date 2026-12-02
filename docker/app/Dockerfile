FROM golang:1.23-bookworm AS gitleaks-builder
RUN GOBIN=/out go install github.com/gitleaks/gitleaks/v8@v8.24.2

FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      libmagic1 libyara9 libsndfile1 yara clamav git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app-parent/aegis
COPY requirements.lock pyproject.toml README.md LICENSE ./
COPY . .
COPY --from=gitleaks-builder /out/gitleaks /usr/local/bin/gitleaks
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.lock \
    && python -m pip install --no-cache-dir semgrep==1.100.0 \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin aegis \
    && mkdir -p /app-parent/data \
    && chown 10001:10001 /app-parent/data

USER 10001:10001
WORKDIR /app-parent
CMD ["python", "-m", "aegis.main"]
