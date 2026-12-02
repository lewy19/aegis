"""Swappable local speech interfaces. Audio is transient and never persisted."""

import os
from pathlib import Path


def transcribe(path: str | Path) -> str:
    from faster_whisper import WhisperModel

    model = WhisperModel(
        os.getenv("WHISPER_MODEL", "small"), device="cpu", compute_type="int8"
    )
    segments, _ = model.transcribe(str(path))
    return " ".join(segment.text.strip() for segment in segments).strip()


def speak(text: str) -> bytes:
    """Use Piper CLI; returns WAV bytes for Telegram's voice upload."""
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory() as temp:
        target = Path(temp) / "reply.wav"
        subprocess.run(
            ["piper", "--output_file", str(target)],
            input=text,
            text=True,
            check=True,
            capture_output=True,
            timeout=60,
        )
        return target.read_bytes()
