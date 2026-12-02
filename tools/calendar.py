"""Google Calendar read and event mutation tools."""

from datetime import datetime, timedelta

from aegis.tools.google_auth import service


def _now():
    return datetime.now().astimezone()


def list_events(days_ahead=7):
    current = _now()
    start = current.replace(hour=0, minute=0, second=0, microsecond=0)
    end = start + timedelta(days=max(1, min(int(days_ahead), 90)))
    result = (
        service("calendar", "v3")
        .events()
        .list(
            calendarId="primary",
            timeMin=start.isoformat(),
            timeMax=end.isoformat(),
            singleEvents=True,
            orderBy="startTime",
            maxResults=100,
        )
        .execute()
    )
    return [
        {
            "event_id": e["id"],
            "title": e.get("summary", "(untitled)"),
            "start": e.get("start", {}).get("dateTime", e.get("start", {}).get("date")),
            "end": e.get("end", {}).get("dateTime", e.get("end", {}).get("date")),
            "attendees": [a.get("email") for a in e.get("attendees", [])],
        }
        for e in result.get("items", [])
    ]


def find_free_time(duration, days_ahead=7):
    minutes = max(1, min(int(duration), 1440))
    events = list_events(days_ahead)
    now = _now()
    horizon = now + timedelta(days=max(1, min(int(days_ahead), 90)))
    cursor = now.replace(second=0, microsecond=0)
    slots = []
    for event in sorted(events, key=lambda e: e["start"]):
        try:
            start = datetime.fromisoformat(
                event["start"].replace("Z", "+00:00")
            ).astimezone(now.tzinfo)
            end = datetime.fromisoformat(
                event["end"].replace("Z", "+00:00")
            ).astimezone(now.tzinfo)
        except (ValueError, AttributeError):
            continue
        if start - cursor >= timedelta(minutes=minutes):
            slots.append({"start": cursor.isoformat(), "end": start.isoformat()})
        cursor = max(cursor, end)
    if horizon - cursor >= timedelta(minutes=minutes):
        slots.append({"start": cursor.isoformat(), "end": horizon.isoformat()})
    return slots[:10]


def create_event(title, start, end, attendees=None):
    event = {
        "summary": title,
        "start": {"dateTime": start},
        "end": {"dateTime": end},
        "attendees": [{"email": email} for email in (attendees or [])],
    }
    return (
        service("calendar", "v3")
        .events()
        .insert(calendarId="primary", body=event, sendUpdates="none")
        .execute()["id"]
    )


def update_event(event_id, changes):
    allowed = {"summary", "description", "location", "start", "end", "attendees"}
    if not isinstance(changes, dict) or set(changes) - allowed:
        raise ValueError("Unsupported event fields")
    svc = service("calendar", "v3")
    old = svc.events().get(calendarId="primary", eventId=event_id).execute()
    old.update(changes)
    return (
        svc.events()
        .update(calendarId="primary", eventId=event_id, body=old, sendUpdates="none")
        .execute()["id"]
    )


def delete_event(event_id):
    service("calendar", "v3").events().delete(
        calendarId="primary", eventId=event_id, sendUpdates="none"
    ).execute()
    return "deleted"
