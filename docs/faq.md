# FAQ

## Does Aegis guarantee that a file is safe?

No. It orchestrates installed scanners and explains their output. A clean scan
means only that the configured checks found no detection; new threats can be
missed.

## Does Aegis send data to a cloud model?

Depending on routing and configuration, ordinary requests may go to Anthropic.
Private and marked-untrusted content is routed locally or refused when a local
provider is unavailable. Review the model-routing section and privacy document.

## Does it send email or make calendar changes automatically?

No. Sending and changes require the shared approval flow. Email sending is
disabled unless separately enabled.

## Can I expose the dashboard to the internet?

That is not a supported default. Keep it on loopback or a private authenticated
tailnet and never forward a router port.
