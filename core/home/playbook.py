"""Pre-authorized, fixed action playbook. No model-provided actions are accepted."""

from pathlib import Path

ALLOWED = frozenset(
    {
        "siren_on",
        "lights_on",
        "telegram_alert",
        "contact_fixed_message",
        "record_clip",
        "upload_evidence",
        "dashboard_state",
    }
)


def load_playbook(path: str | Path) -> tuple[str, ...]:
    try:
        import yaml

        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError("cannot load alarm playbook") from exc
    if (
        not isinstance(data, dict)
        or set(data) != {"version", "actions"}
        or data["version"] != 1
    ):
        raise ValueError("invalid playbook format")
    actions = data["actions"]
    if (
        not isinstance(actions, list)
        or not actions
        or any(not isinstance(a, str) or a not in ALLOWED for a in actions)
    ):
        raise ValueError("playbook contains an unsupported action")
    return tuple(actions)


def edit_playbook(
    *_args, actor: str = "", reauthenticated: bool = False, action_log=None, **_kwargs
):
    if actor == "model":
        raise PermissionError("the model cannot edit the playbook")
    if not reauthenticated:
        raise PermissionError("re-authentication required to edit the playbook")
    if action_log:
        action_log.record(
            "home_playbook_edit", {"actor": actor}, {"status": "requested"}
        )
    raise NotImplementedError("edit the YAML file locally, review it, then reload")


def run_playbook(actions, handlers, *, action_log=None, incident_id=""):
    """Run only preconfigured allowlisted callbacks; callbacks receive no model data."""
    if (
        not isinstance(actions, (tuple, list))
        or not actions
        or any(a not in ALLOWED for a in actions)
    ):
        raise ValueError("unsupported playbook action")
    results = []
    for action in actions:
        handler = handlers.get(action)
        if not callable(handler):
            raise RuntimeError(f"playbook handler is not configured: {action}")
        result = handler()
        results.append(action)
        if action_log:
            action_log.record(
                "home_playbook:" + action,
                {"incident_id": incident_id},
                {"status": "completed" if result is not False else "failed"},
            )
        if result is False:
            raise RuntimeError(f"playbook action failed: {action}")
    return results
