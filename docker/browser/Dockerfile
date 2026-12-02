FROM mcr.microsoft.com/playwright/python:v1.64.1-noble

USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
    xvfb openbox x11vnc novnc websockify \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 aegis \
    && mkdir -p /home/aegis/profile \
    && chown -R 1000:1000 /home/aegis

RUN python -m pip install --no-cache-dir playwright==1.64.1 PyYAML==6.0.4
WORKDIR /opt
COPY __init__.py /opt/aegis/__init__.py
COPY browser/ /opt/aegis/browser/
COPY tools/__init__.py /opt/aegis/tools/__init__.py
COPY tools/browser_proxy.py tools/browser_proxy_server.py /opt/aegis/tools/
COPY config/browser_blocklist.yaml /opt/aegis/config/browser_blocklist.yaml

COPY entrypoint.sh /usr/local/bin/aegis-browser-entrypoint
RUN chmod 0555 /usr/local/bin/aegis-browser-entrypoint
ENV DISPLAY=:99 TMPDIR=/tmp XDG_CACHE_HOME=/tmp/cache PYTHONPATH=/opt \
    BROWSER_BLOCKLIST_FILE=/opt/aegis/config/browser_blocklist.yaml
USER 1000:1000
EXPOSE 6080 9222
ENTRYPOINT ["/usr/local/bin/aegis-browser-entrypoint"]
