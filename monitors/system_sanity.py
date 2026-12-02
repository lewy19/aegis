"""Read-only process, port, startup, and basic resource observations."""

import hashlib
import json
import os
import platform
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from aegis.monitor.findings import Finding
from aegis.monitors.common import configured_paths


def _startup_entries():
    entries = set()
    system = platform.system()
    candidates = []
    if system == "Windows":
        try:
            import winreg

            keys = (
                (
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Run",
                ),
                (
                    winreg.HKEY_LOCAL_MACHINE,
                    r"Software\Microsoft\Windows\CurrentVersion\Run",
                ),
            )
            for hive, key_path in keys:
                try:
                    with winreg.OpenKey(hive, key_path) as key:
                        for index in range(winreg.QueryInfoKey(key)[1]):
                            name, value, _ = winreg.EnumValue(key, index)
                            digest = hashlib.sha256(
                                str(value).encode("utf-8", "replace")
                            ).hexdigest()
                            entries.add(f"registry:{key_path}:{name}:{digest}")
                except OSError:
                    pass
            candidates = [
                Path(os.getenv("APPDATA", ""))
                / "Microsoft/Windows/Start Menu/Programs/Startup",
                Path(os.getenv("PROGRAMDATA", ""))
                / "Microsoft/Windows/Start Menu/Programs/Startup",
            ]
        except ImportError:
            pass
    elif system == "Darwin":
        candidates = [Path.home() / "Library/LaunchAgents"]
    else:
        candidates = [
            Path.home() / ".config/autostart",
            Path.home() / ".config/systemd/user",
        ]
    for root in candidates:
        if not str(root) or not root.is_dir():
            continue
        try:
            for item in root.iterdir():
                if item.is_file() and not item.is_symlink():
                    with item.open("rb") as source:
                        data = source.read(1024 * 1024)
                    digest = hashlib.sha256(data).hexdigest()
                    entries.add(f"file:{item}:{digest}")
        except OSError:
            continue
    return entries


def _temporary_executable(exe, downloads):
    if not exe:
        return False
    try:
        path = Path(exe).resolve()
    except OSError:
        return False
    roots = [Path(tempfile.gettempdir()).resolve(), *downloads]
    return any(path == root or root in path.parents for root in roots)


def _save_baseline(store, value, learned_at=None):
    with store._connect() as db:
        with db:
            db.execute(
                "INSERT OR REPLACE INTO monitor_baselines(name,value,learned_at) VALUES('system',?,?)",
                (
                    json.dumps(value, sort_keys=True),
                    (learned_at or datetime.now(timezone.utc)).isoformat(),
                ),
            )


def _load_baseline(store):
    with store._connect() as db:
        row = db.execute(
            "SELECT value,learned_at FROM monitor_baselines WHERE name='system'"
        ).fetchone()
    if not row:
        return None
    try:
        return json.loads(row[0]), datetime.fromisoformat(row[1])
    except (ValueError, TypeError):
        return None


def _anomaly(store, at, features):
    if os.getenv("ANOMALY_ENABLED", "false").lower() != "true":
        return []
    try:
        from sklearn.ensemble import IsolationForest
        import numpy as np

        with store._connect() as db:
            with db:
                for name, value in features.items():
                    db.execute(
                        "INSERT INTO numeric_samples(at,feature,value) VALUES(?,?,?)",
                        (at, name, value),
                    )
            history = db.execute(
                "SELECT at,feature,value FROM numeric_samples ORDER BY at DESC LIMIT 600"
            ).fetchall()
        rows = {}
        for timestamp, name, value in history:
            rows.setdefault(timestamp, {})[name] = value
        names = list(features)
        matrix = [
            [row.get(name, 0) for name in names] for row in list(rows.values())[:100]
        ]
        if len(matrix) < 50:
            return []
        model = IsolationForest(contamination=0.05, random_state=9, n_estimators=50)
        model.fit(np.asarray(matrix))
        if model.predict([list(features.values())])[0] == -1:
            return [
                Finding(
                    "system_sanity",
                    "numeric_anomaly",
                    "medium",
                    "Unusual system activity pattern",
                    "Optional anomaly analysis found numeric activity outside recent patterns; this alone does not indicate compromise.",
                    {"features": features},
                    identity=["numeric-anomaly", at[:13]],
                )
            ]
    except Exception:
        return [
            Finding(
                "system_sanity",
                "anomaly_error",
                "low",
                "Optional anomaly analysis unavailable",
                "Anomaly detection was enabled but could not run; rule-based monitoring remains active.",
                {"error": "anomaly detector unavailable"},
                identity=["anomaly-error", datetime.now().date().isoformat()],
            )
        ]
    return []


def check_system(store):
    import psutil

    now = datetime.now(timezone.utc)
    at = now.isoformat()
    processes, high_cpu, temp_processes = 0, [], []
    for proc in psutil.process_iter(["pid", "name", "exe", "cpu_percent"]):
        try:
            processes += 1
            info = proc.info
            cpu = float(info.get("cpu_percent") or 0)
            if cpu >= float(os.getenv("MONITOR_HIGH_CPU_PERCENT", "90")):
                high_cpu.append(
                    {
                        "pid": info.get("pid"),
                        "name": str(info.get("name") or "")[:100],
                        "cpu_percent": round(cpu, 1),
                    }
                )
            exe = info.get("exe")
            downloads = configured_paths("DOWNLOADS_PATH") or [
                Path.home() / "Downloads"
            ]
            if _temporary_executable(exe, downloads):
                temp_processes.append(
                    {
                        "pid": info.get("pid"),
                        "name": str(info.get("name") or "")[:100],
                        "path": str(Path(exe).resolve())[:300],
                    }
                )
        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            OSError,
        ):
            continue
    try:
        listeners = {
            f"{conn.laddr.ip}:{conn.laddr.port}:{conn.pid or 0}"
            for conn in psutil.net_connections(kind="inet")
            if conn.status == psutil.CONN_LISTEN and conn.laddr
        }
    except (psutil.AccessDenied, OSError):
        listeners = set()
    startup = _startup_entries()
    loaded = _load_baseline(store)
    learning_days = max(1, int(os.getenv("SYSTEM_BASELINE_DAYS", "7")))
    learning = (
        loaded is None or (now - loaded[1]).total_seconds() < learning_days * 86400
    )
    previous = loaded[0] if loaded else {"listeners": [], "startup": []}
    findings = []
    for listener in listeners - set(previous.get("listeners", [])):
        ip, port, pid = listener.rsplit(":", 2)
        findings.append(
            Finding(
                "system_sanity",
                "new_listener",
                "low" if learning else "high",
                "New listening port observed",
                "A process started listening on a port not present in the saved baseline.",
                {"address": ip[:80], "port": port, "pid": pid},
                identity=[listener, "listener"],
            )
        )
    for entry in startup - set(previous.get("startup", [])):
        findings.append(
            Finding(
                "system_sanity",
                "startup_changed",
                "low" if learning else "high",
                "New startup entry observed",
                "A user startup or autorun entry is not in the saved baseline.",
                {"entry_id": entry[:300]},
                identity=[entry, "startup"],
            )
        )
    for item in temp_processes:
        findings.append(
            Finding(
                "system_sanity",
                "process_from_temp",
                "low" if learning else "high",
                "Process launched from a temporary or Downloads location",
                "A running process executable is located under a temporary or Downloads folder.",
                item,
                identity=[item["pid"], item["path"]],
            )
        )
    for item in high_cpu:
        findings.append(
            Finding(
                "system_sanity",
                "high_cpu",
                "low" if learning else "medium",
                "Process has unusually high CPU use",
                "A process exceeded the configured CPU threshold.",
                item,
                identity=[item["pid"], item["name"]],
            )
        )
    if learning:
        merged = {
            "listeners": sorted(set(previous.get("listeners", [])) | listeners),
            "startup": sorted(set(previous.get("startup", [])) | startup),
        }
        _save_baseline(store, merged, loaded[1] if loaded else now)
    numeric = {
        "process_count": processes,
        "listener_count": len(listeners),
        "high_cpu_count": len(high_cpu),
    }
    findings.extend(_anomaly(store, at, numeric))
    if learning:
        for finding in findings:
            if finding.severity in {"medium", "high", "critical"}:
                finding.severity = "low"
    return findings
