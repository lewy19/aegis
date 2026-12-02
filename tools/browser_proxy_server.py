"""Container entrypoint for the restricted browser egress proxy."""

import time
from pathlib import Path

from aegis.browser.policy import load_policy
from aegis.tools.browser_proxy import BrowserEgressProxy


def main():
    allowed, blocked = load_policy(
        config_path=Path("/opt/aegis/config/browser_blocklist.yaml")
    )
    proxy = BrowserEgressProxy(allowed, blocked, bind_host="0.0.0.0", port=8899)
    try:
        while True:
            time.sleep(3600)
    finally:
        proxy.close()


if __name__ == "__main__":
    main()
