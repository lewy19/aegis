"""Hash and permission baselines for user-selected files and folders."""

import hashlib
import os
import stat
import threading
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from aegis.monitor.findings import Finding, now_utc
from aegis.monitors.common import configured_paths

IMPORTANT = {
    ".env",
    ".ssh",
    "config",
    "credentials.json",
    "token.json",
    ".bashrc",
    ".zshrc",
    ".profile",
    "authorized_keys",
}
EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".com",
    ".scr",
    ".msi",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".sh",
    ".py",
}


def watched_paths():
    paths = configured_paths("WATCH_PATHS")
    work_paths = configured_paths("WORK_WATCH_PATHS")
    if os.getenv("WORK_MODE_ENABLED", "false").lower() != "true":
        paths = [
            path
            for path in paths
            if not any(
                path == work or work in path.parents or path in work.parents
                for work in work_paths
            )
        ]
    return [path for path in paths if path.exists() and path.is_dir()]


def _digest(path):
    limit = max(1, int(os.getenv("INTEGRITY_MAX_FILE_MB", "50"))) * 1024 * 1024
    if path.stat().st_size > limit:
        return None
    h = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _important(path):
    return any(part.lower() in IMPORTANT for part in (path.name, *path.parts))


def _files(roots):
    for root in roots:
        for directory, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [
                name for name in dirs if not (Path(directory) / name).is_symlink()
            ]
            for name in files:
                candidate = Path(directory) / name
                try:
                    if candidate.is_file() and not candidate.is_symlink():
                        yield candidate.resolve()
                except OSError:
                    continue


def scan_integrity(store, paths=None):
    roots = paths if paths is not None else watched_paths()
    current = {}
    for path in _files(roots):
        try:
            info = path.stat()
            digest = _digest(path)
            if digest is None:
                continue
            current[str(path)] = (digest, stat.S_IMODE(info.st_mode), info.st_size)
        except (OSError, PermissionError):
            continue
    with store._connect() as db:
        initialized = db.execute(
            "SELECT value FROM monitor_baselines WHERE name='integrity_initialized'"
        ).fetchone()
        previous = {
            row[0]: (row[1], row[2], row[3], row[4])
            for row in db.execute(
                "SELECT path,sha256,mode,size,exists_now FROM file_baselines"
            ).fetchall()
        }
    if not initialized:
        with store._connect() as db:
            with db:
                for path, (digest, mode, size) in current.items():
                    db.execute(
                        "INSERT OR IGNORE INTO file_baselines(path,sha256,mode,size,seen_at,exists_now) VALUES(?,?,?,?,?,1)",
                        (path, digest, mode, size, now_utc()),
                    )
                db.execute(
                    "INSERT OR REPLACE INTO monitor_baselines(name,value,learned_at) VALUES('integrity_initialized','true',?)",
                    (now_utc(),),
                )
        return []
    findings = []
    for path, (digest, mode, size) in current.items():
        old = previous.get(path)
        if old is None:
            is_executable = Path(path).suffix.lower() in EXECUTABLE_EXTENSIONS or bool(
                mode & 0o111
            )
            severity = (
                "high"
                if is_executable
                else ("high" if _important(Path(path)) else "medium")
            )
            findings.append(
                Finding(
                    "file_integrity",
                    "new_file",
                    severity,
                    "New file in watched folder",
                    "A file appeared in a monitored location.",
                    {
                        "path": path,
                        "sha256": digest,
                        "size_bytes": size,
                        "executable": is_executable,
                    },
                    identity=[path, "created", digest],
                )
            )
            with store._connect() as db:
                with db:
                    db.execute(
                        "INSERT OR REPLACE INTO file_baselines(path,sha256,mode,size,seen_at,exists_now) VALUES(?,?,?,?,?,1)",
                        (path, digest, mode, size, now_utc()),
                    )
            continue
        old_hash, old_mode, old_size, existed = old
        if not existed:
            findings.append(
                Finding(
                    "file_integrity",
                    "file_returned",
                    "medium",
                    "File returned to watched folder",
                    "A previously missing monitored file is present again.",
                    {"path": path, "sha256": digest},
                    identity=[path, "returned", digest],
                )
            )
        if digest != old_hash:
            rule = (
                "important_file_changed" if _important(Path(path)) else "file_changed"
            )
            findings.append(
                Finding(
                    "file_integrity",
                    rule,
                    "high" if rule == "important_file_changed" else "medium",
                    "Watched file content changed",
                    "The SHA-256 differs from the saved baseline.",
                    {
                        "path": path,
                        "previous_sha256": old_hash,
                        "sha256": digest,
                        "size_bytes": size,
                    },
                    identity=[path, "content", digest],
                )
            )
        if mode != old_mode:
            findings.append(
                Finding(
                    "file_integrity",
                    "permissions_changed",
                    "high" if _important(Path(path)) else "medium",
                    "Watched file permissions changed",
                    "The file mode differs from the saved baseline.",
                    {"path": path, "previous_mode": oct(old_mode), "mode": oct(mode)},
                    identity=[path, "mode", mode],
                )
            )
        with store._connect() as db:
            with db:
                db.execute(
                    "UPDATE file_baselines SET sha256=?,mode=?,size=?,seen_at=?,exists_now=1 WHERE path=?",
                    (digest, mode, size, now_utc(), path),
                )
    for path, (old_hash, old_mode, old_size, existed) in previous.items():
        if existed and path not in current:
            important = _important(Path(path))
            findings.append(
                Finding(
                    "file_integrity",
                    "file_removed",
                    "high" if important else "medium",
                    "Watched file was removed",
                    "A file in a monitored location is no longer present.",
                    {"path": path, "previous_sha256": old_hash},
                    identity=[path, "removed"],
                )
            )
            with store._connect() as db:
                with db:
                    db.execute(
                        "UPDATE file_baselines SET exists_now=0,seen_at=? WHERE path=?",
                        (now_utc(), path),
                    )
    return findings


class EventQueue(FileSystemEventHandler):
    """Watchdog callback only queues paths; the scheduled scanner does the I/O."""

    def __init__(self):
        self.paths = set()
        self.lock = threading.Lock()

    def on_any_event(self, event):
        if event.is_directory:
            return
        with self.lock:
            self.paths.add(str(Path(event.src_path).resolve()))

    def drain(self):
        with self.lock:
            paths = list(self.paths)
            self.paths.clear()
        return paths


def start_observer(paths):
    observer = Observer()
    handler = EventQueue()
    for path in paths:
        observer.schedule(handler, str(path), recursive=True)
    if paths:
        observer.start()
    return observer, handler
