#!/bin/sh
set -eu
Xvfb :99 -screen 0 1440x900x24 -nolisten tcp &
openbox &
x11vnc -display :99 -forever -shared -nopw -listen 0.0.0.0 -rfbport 5900 &
websockify --web=/usr/share/novnc/ 0.0.0.0:6080 127.0.0.1:5900 &
sleep 1
python -m aegis.tools.browser_proxy_server &
proxy_ready=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if python -c 'import socket; s=socket.socket(); s.settimeout(.2); s.connect(("127.0.0.1", 8899)); s.close()' 2>/dev/null; then proxy_ready=1; break; fi
  sleep 0.2
done
[ "$proxy_ready" -eq 1 ] || exit 1
"$(python -c 'from playwright.sync_api import sync_playwright; p=sync_playwright().start(); print(p.chromium.executable_path); p.stop()')" \
  --no-first-run --no-default-browser-check \
  --remote-debugging-address=0.0.0.0 --remote-debugging-port=9222 \
  --user-data-dir=/home/aegis/profile --disable-extensions \
  --disable-save-password-bubble --password-store=basic --disable-autofill \
  --disable-quic --disable-webrtc \
  --host-resolver-rules="MAP * ~NOTFOUND" \
  --proxy-server="http://127.0.0.1:8899" --proxy-bypass-list="<-loopback>" \
  --disable-features=PasswordManagerOnboarding,AutofillServerCommunication,AsyncDns,ServiceWorker \
  about:blank &
wait
