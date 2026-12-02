import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import sys
import types
import numpy as np

from aegis.clients.desktop_voice import DesktopVoice
from aegis.core.wakeword import WakeWordDetector


class DesktopVoiceTests(unittest.TestCase):
    def test_mute_stops_stream_and_clears_audio_buffer(self):
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.dict("os.environ", {"AEGIS_MIC_STATE": str(Path(temp) / "state")}),
        ):
            client = DesktopVoice(Mock())
            client.stream = Mock(active=True)
            client.frames = [b"audio"]
            client.recording = True
            client.set_muted(True)
            client.stream.stop.assert_called_once()
            self.assertFalse(client.frames)
            self.assertFalse(client.recording)
            self.assertEqual(Path(temp, "state").read_text(), "muted")

    def test_kill_switch_closes_stream_and_unhooks_hotkeys(self):
        client = DesktopVoice(Mock())
        client.stream = Mock()
        client._keyboard = Mock()
        client._hotkeys = ["registered"]
        client.frames = [b"transient"]
        stream = client.stream
        client.stop()
        stream.stop.assert_called_once()
        stream.close.assert_called_once()
        client._keyboard.remove_hotkey.assert_called()
        self.assertFalse(client.frames)

    def test_hotkey_records_only_in_memory_and_spoken_approve_is_not_a_gate_callback(
        self,
    ):
        class Keyboard:
            def __init__(self):
                self.callbacks = {}
                self.handles = []

            def add_hotkey(self, key, callback, **kwargs):
                self.callbacks[key] = callback
                self.handles.append(key)
                return key

            def on_release_key(self, key, callback):
                self.callbacks["release:" + key] = callback
                self.handles.append(key)
                return key

            def remove_hotkey(self, handle):
                pass

            def unhook(self, handle):
                pass

        class Stream:
            active = False

            def __init__(self, **kwargs):
                self.callback = kwargs["callback"]

            def start(self):
                self.active = True

            def stop(self):
                self.active = False

            def close(self):
                self.active = False

        keyboard = Keyboard()
        sd = types.SimpleNamespace(InputStream=Stream, stop=Mock())
        agent = Mock(stopped=False, run=Mock(return_value="spoken command processed"))
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.dict("os.environ", {"AEGIS_MIC_STATE": str(Path(temp) / "state")}),
            patch.dict(sys.modules, {"keyboard": keyboard, "sounddevice": sd}),
            patch("aegis.core.voice.transcribe", return_value="approve"),
        ):
            client = DesktopVoice(agent)
            client.start()
            keyboard.callbacks["ctrl+alt+a"]()
            client.stream.callback(
                np.ones((1024, 1), dtype=np.float32) * 0.1, 1024, None, None
            )
            keyboard.callbacks["release:a"](None)
            self.assertEqual(agent.run.call_count, 1)
            self.assertFalse(list(Path(temp).glob("*.wav")))
            client.set_muted(True)
            self.assertFalse(client.stream.active)
            client.stop()

    def test_reply_cooldown_and_speaking_state_block_wake_echo(self):
        class Model:
            def __init__(self, **kwargs):
                pass

            def predict(self, frame):
                return {"hey_aegis": 0.99}

        with (
            patch.dict(
                sys.modules,
                {
                    "openwakeword": types.ModuleType("openwakeword"),
                    "openwakeword.model": types.SimpleNamespace(Model=Model),
                },
            ),
            patch("aegis.core.wakeword.time.monotonic", side_effect=[10.0, 10.5, 14.1]),
        ):
            detector = WakeWordDetector(threshold=0.5, cooldown_seconds=3)
            frame = np.zeros(1280, dtype=np.int16)
            self.assertTrue(detector.feed(frame))
            self.assertFalse(detector.feed(frame))  # Cooldown blocks an immediate echo.
            detector.set_speaking(True)
            self.assertFalse(
                detector.feed(frame)
            )  # Aegis output is ignored after cooldown.
            detector.set_speaking(False)
            self.assertTrue(detector.feed(frame))


if __name__ == "__main__":
    unittest.main()
