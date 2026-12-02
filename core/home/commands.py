"""Authenticated command adapters for Telegram/dashboard integrations."""

from .state_machine import HomeController, Mode


def handle_command(
    controller: HomeController,
    command: str,
    *,
    pin=None,
    reauthenticated=False,
    source="telegram",
):
    if command == "/stop":
        controller.stop_ai()
        return "AI features stopped; local alarm remains active."
    if command == "/panic":
        controller.trigger(True, panic=True)
        return "Alarm playbook activated. Do not confront. Stay safe. Emergency: 999 or 112."
    if command == "/disarm":
        controller.disarm(pin=pin, reauthenticated=reauthenticated, source=source)
        return "Disarmed."
    modes = {
        "/home": Mode.HOME,
        "/away": Mode.AWAY,
        "/night": Mode.NIGHT,
        "/arm": Mode.AWAY,
    }
    if command in modes:
        controller.arm(modes[command], authenticated=reauthenticated or bool(pin))
        return f"Arming {modes[command].value}; exit delay active."
    if command == "/status":
        return f"Mode: {controller.mode.value}; state: {controller.state.value}."
    raise ValueError("unsupported home-security command")
