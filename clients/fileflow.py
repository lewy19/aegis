"""Small, Claude-free Telegram scan flow helpers."""

from aegis.tools.filescan import scan_file, verdict_text


def validate_upload_size(size_bytes, max_size_mb=20):
    if size_bytes is None or size_bytes < 0:
        raise ValueError("Telegram did not provide a valid file size.")
    limit = int(max_size_mb) * 1024 * 1024
    if size_bytes > limit:
        raise ValueError(f"File exceeds the {int(max_size_mb)} MB scan limit.")
    return True


def scan_telegram_file(path, original_filename, scanner=scan_file):
    """The untrusted filename is deliberately ignored and never sent to a model."""
    result = scanner(path)
    return result


def render_result(result):
    return f"{verdict_text(result.get('verdict', 'unknown'))}\nDetails: " + str(
        {key: value for key, value in result.items() if key not in {"summary"}}
    )
