FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils file libimage-exiftool-perl yara ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    pip install --no-cache-dir pefile lief androguard oletools && \
    curl -fsSL https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/7d625d0b05c4638b981a2a2cc9a8481d7b73e56d/pdfid.py -o /opt/pdfid.py && \
    curl -fsSL https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/7d625d0b05c4638b981a2a2cc9a8481d7b73e56d/pdf-parser.py -o /opt/pdf-parser.py && \
    chmod 0555 /opt/pdfid.py /opt/pdf-parser.py
RUN useradd --uid 65534 --no-create-home --shell /usr/sbin/nologin analyzer
WORKDIR /opt/analyzer
COPY tools/static_report.py /opt/analyzer/static_report.py
COPY rules/ /opt/analyzer/rules/
USER 65534:65534
ENTRYPOINT ["python", "/opt/analyzer/static_report.py", "/sample/sample"]
