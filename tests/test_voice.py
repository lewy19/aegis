import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import sys
import types

from aegis.core import voice


class VoiceTests(unittest.TestCase):
    def test_transcribe_interface(self):
        class Segment:
            text = "hello aegis"

        class Whisper:
            def __init__(self, *args, **kwargs):
                pass

            def transcribe(self, path):
                assert Path(path).is_file()
                return [Segment()], None

        fake_module = types.SimpleNamespace(WhisperModel=Whisper)
        with (
            tempfile.NamedTemporaryFile(suffix=".ogg") as sample,
            patch.dict(sys.modules, {"faster_whisper": fake_module}),
        ):
            self.assertEqual(voice.transcribe(sample.name), "hello aegis")

    def test_speak_interface(self):
        with (
            patch("subprocess.run") as run,
            patch("pathlib.Path.read_bytes", return_value=b"wav"),
        ):
            self.assertEqual(voice.speak("hello"), b"wav")
            run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
