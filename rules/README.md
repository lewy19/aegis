# YARA rules

Place trusted `.yar` or `.yara` rule files in this directory. Aegis compiles these local rules and applies them to quarantined file paths through yara-python; it never executes the scanned file.

To manage updates separately, point `YARA_TRUSTED_FOLDER` at a folder you control. `/updatesignatures` asks for Telegram approval before running `freshclam` and copying `.yar`/`.yara` files from that trusted folder. Rules from a user supplied archive or email are never installed automatically.
