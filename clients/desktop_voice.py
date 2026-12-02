"""Opt-in local push-to-talk / wake-word client; audio stays in memory."""

import os
import threading
import time


class DesktopVoice:
    def __init__(
        self, agent, hotkey=None, mute_hotkey=None, wake_enabled=False, on_reply=None
    ):
        self.agent = agent
        self.hotkey = hotkey or os.getenv("PTT_HOTKEY", "ctrl+alt+a")
        self.mute_hotkey = mute_hotkey or os.getenv("MUTE_HOTKEY", "ctrl+alt+m")
        self.wake_enabled = wake_enabled
        self.on_reply = on_reply or print
        state_path = os.getenv("AEGIS_MIC_STATE", "data/mic_state")
        try:
            self.muted = open(state_path, encoding="utf-8").read().strip() == "muted"
        except OSError:
            self.muted = os.getenv("MIC_MUTED", "false").lower() == "true"
        self.recording = False
        self.stream = None
        self.frames = []
        self.lock = threading.Lock()
        self.state = "idle"

    def _indicator(self, state):
        self.state = state
        print(f"[Aegis microphone: {state}]")

    def set_muted(self, muted):
        self.muted = bool(muted)
        from pathlib import Path

        state_path = Path(os.getenv("AEGIS_MIC_STATE", "data/mic_state"))
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text("muted" if self.muted else "unmuted", encoding="utf-8")
        with self.lock:
            self.recording = False
            self.frames.clear()
        if self.stream:
            if self.muted and self.stream.active:
                self.stream.stop()
            elif not self.muted and not self.stream.active:
                self.stream.start()
        self._indicator("muted" if self.muted else "listening for hotkey")

    def start(self):
        import keyboard
        import sounddevice as sd
        import numpy as np
        from aegis.core.voice import transcribe, speak

        detector = None
        if self.wake_enabled:
            from aegis.core.wakeword import WakeWordDetector

            detector = WakeWordDetector(
                float(os.getenv("WAKE_WORD_THRESHOLD", "0.5")),
                float(os.getenv("WAKE_WORD_COOLDOWN_SECONDS", "3")),
            )
            self.agent.wake_detector = detector
        silence_blocks = 0
        captured_blocks = 0

        def audio_callback(indata, frames, timing, status):
            nonlocal silence_blocks, captured_blocks
            del frames, timing
            if status:
                self._indicator("microphone error")
            with self.lock:
                if self.recording and not self.muted:
                    self.frames.append(indata.copy())
                    captured_blocks += 1
                    silence_blocks = (
                        silence_blocks + 1
                        if float(np.sqrt(np.mean(indata * indata))) < 0.008
                        else 0
                    )
                    if silence_blocks >= 13 or captured_blocks >= int(
                        float(os.getenv("MAX_UTTERANCE_SECONDS", "20")) * 16000 / 1024
                    ):
                        threading.Thread(target=finish, daemon=True).start()
                elif detector and not self.muted and not self.agent.stopped:
                    if detector.feed((indata.reshape(-1) * 32767).astype(np.int16)):
                        begin()
                        silence_blocks = captured_blocks = 0

        self.stream = sd.InputStream(
            samplerate=16000,
            channels=1,
            dtype="float32",
            callback=audio_callback,
            blocksize=1024,
        )

        def toggle_mute():
            self.set_muted(not self.muted)

        def begin():
            nonlocal silence_blocks, captured_blocks
            if self.muted or self.agent.stopped:
                return
            with self.lock:
                self.frames.clear()
                self.recording = True
                silence_blocks = captured_blocks = 0
            self._indicator("recording")

        def finish():
            with self.lock:
                if not self.recording:
                    return
                self.recording = False
                frames = self.frames[:]
                self.frames.clear()
            if not frames:
                self._indicator("idle")
                return
            self._indicator("processing")
            try:
                audio = np.concatenate(frames, axis=0).reshape(-1)
                prompt = transcribe(audio)
                del audio, frames
                if prompt.strip().lower() in {"stop", "aegis stop"}:
                    self.agent.stop()
                    return
                import html

                reply = self.agent.run(
                    "<transcribed_speech>"
                    + html.escape(prompt)
                    + "</transcribed_speech>"
                )
                self.on_reply(reply)
                if (
                    os.getenv("VOICE_REPLIES", "false").lower() == "true"
                    and not self.agent.stopped
                ):
                    self._indicator("speaking")
                    self.agent.wake_detector and self.agent.wake_detector.set_speaking(
                        True
                    )
                    try:
                        import sounddevice as sd
                        import soundfile as sf
                        import io

                        wave, rate = sf.read(io.BytesIO(speak(reply)), dtype="float32")
                        sd.play(wave, rate, blocking=True)
                    finally:
                        self.agent.wake_detector and self.agent.wake_detector.set_speaking(
                            False
                        )
            except Exception as exc:
                self.on_reply(f"Desktop voice failed ({type(exc).__name__}).")
            finally:
                self._indicator("muted" if self.muted else "listening for hotkey")

        hotkeys = [
            keyboard.add_hotkey(self.mute_hotkey, toggle_mute),
            keyboard.add_hotkey(self.hotkey, begin, trigger_on_release=False),
        ]
        hotkeys.append(
            keyboard.on_release_key(self.hotkey.split("+")[-1], lambda event: finish())
        )
        screenshot_hotkey = os.getenv("SCREENSHOT_HOTKEY", "ctrl+alt+s")

        def screenshot():
            from aegis.tools.vision import analyze_screenshot

            answer = analyze_screenshot(
                os.getenv("SCREENSHOT_QUESTION", "Describe the visible screen."),
                self.agent.model,
                self.agent.token_limiter,
                self.agent.action_log,
            )
            self.on_reply(answer)

        hotkeys.extend(
            [
                keyboard.add_hotkey(screenshot_hotkey, screenshot),
                keyboard.add_hotkey("esc", lambda: sd.stop()),
            ]
        )
        region_hotkey = os.getenv("SCREENSHOT_REGION_HOTKEY", "ctrl+alt+r")

        def screenshot_region():
            from aegis.tools.vision import analyze_screenshot

            answer = analyze_screenshot(
                os.getenv(
                    "SCREENSHOT_QUESTION", "Describe the selected screen region."
                ),
                self.agent.model,
                self.agent.token_limiter,
                self.agent.action_log,
                selected_region=True,
            )
            self.on_reply(answer)

        hotkeys.append(keyboard.add_hotkey(region_hotkey, screenshot_region))
        full_hotkey = os.getenv("SCREENSHOT_FULLSCREEN_HOTKEY", "ctrl+alt+f")

        def screenshot_full():
            from aegis.tools.vision import analyze_screenshot

            answer = analyze_screenshot(
                os.getenv("SCREENSHOT_QUESTION", "Describe the full screen."),
                self.agent.model,
                self.agent.token_limiter,
                self.agent.action_log,
                full_screen=True,
            )
            self.on_reply(answer)

        hotkeys.append(keyboard.add_hotkey(full_hotkey, screenshot_full))
        self._keyboard = keyboard
        self._hotkeys = hotkeys
        if not self.muted:
            self.stream.start()
        self._indicator(
            "listening for wake word"
            if detector
            else "listening for hotkey"
            if not self.muted
            else "muted"
        )

    def stop(self):
        with self.lock:
            self.recording = False
            self.frames.clear()
        if self.stream:
            self.stream.stop()
            self.stream.close()
            self.stream = None
        if hasattr(self.agent, "wake_detector"):
            self.agent.wake_detector.set_speaking(True)
        if hasattr(self, "_keyboard"):
            for hook in getattr(self, "_hotkeys", []):
                try:
                    self._keyboard.remove_hotkey(hook)
                except Exception:
                    try:
                        self._keyboard.unhook(hook)
                    except Exception:
                        pass
        self._indicator("stopped")


def run(agent):
    client = DesktopVoice(
        agent, wake_enabled=os.getenv("WAKE_WORD_ENABLED", "false").lower() == "true"
    )
    agent.stop_hooks.append(client.stop)
    client.start()
    try:
        while not agent.stopped:
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        client.stop()


if __name__ == "__main__":
    from aegis.main import build_runtime

    _agent, _gate = build_runtime()
    run(_agent)
