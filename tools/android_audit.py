"""Read-only Android audit using a fixed ADB command allowlist."""

import hashlib
import os
import re
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

from aegis.monitor.findings import Finding

PACKAGE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")
SERIAL = re.compile(r"^[A-Za-z0-9._:-]{1,100}$")
SETTING_KEYS = {
    ("global", "adb_enabled"),
    ("global", "development_settings_enabled"),
    ("global", "install_non_market_apps"),
    ("secure", "install_non_market_apps"),
}
_ACTIVE = set()
_ACTIVE_LOCK = threading.Lock()


def _run_tracked(argv, timeout):
    process = subprocess.Popen(
        list(argv),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
        env={"PATH": os.environ.get("PATH", "")},
    )
    with _ACTIVE_LOCK:
        _ACTIVE.add(process)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate()
        raise subprocess.TimeoutExpired(argv, timeout, output=stdout, stderr=stderr)
    finally:
        with _ACTIVE_LOCK:
            _ACTIVE.discard(process)


def stop_active_sessions():
    """Kill any currently running, bounded ADB subprocess when /stop is issued."""
    with _ACTIVE_LOCK:
        processes = list(_ACTIVE)
    for process in processes:
        try:
            process.kill()
        except OSError:
            pass
    serial = os.getenv("ANDROID_DEVICE_SERIAL", "")
    if serial and SERIAL.fullmatch(serial):
        try:
            _run_tracked([os.getenv("ADB_BIN", "adb"), "disconnect", serial], 10)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _serial(value=None):
    serial = value or os.getenv("ANDROID_DEVICE_SERIAL", "")
    if not isinstance(serial, str) or not SERIAL.fullmatch(serial):
        raise ValueError(
            "Set ANDROID_DEVICE_SERIAL to the manually authorized device serial."
        )
    return serial


def build_command(action, package=None, namespace=None, key=None, serial=None):
    """Return argv only for a named, fixed read-only command."""
    serial = _serial(serial)
    adb = os.getenv("ADB_BIN", "adb")
    prefix = [adb, "-s", serial]
    if action == "packages":
        return prefix + ["shell", "pm", "list", "packages", "-f", "-3"]
    if action == "package":
        if not isinstance(package, str) or not PACKAGE.fullmatch(package):
            raise ValueError("Invalid Android package identifier.")
        return prefix + ["shell", "dumpsys", "package", package]
    if action == "apk_path":
        if not isinstance(package, str) or not PACKAGE.fullmatch(package):
            raise ValueError("Invalid Android package identifier.")
        return prefix + ["shell", "pm", "path", package]
    if action == "setting":
        if (namespace, key) not in SETTING_KEYS:
            raise ValueError("Android setting is not on the read-only allowlist.")
        return prefix + ["shell", "settings", "get", namespace, key]
    if action == "device_policy":
        return prefix + ["shell", "dumpsys", "device_policy"]
    if action == "accessibility":
        return prefix + ["shell", "dumpsys", "accessibility"]
    if action == "notification_listeners":
        return prefix + ["shell", "cmd", "notification", "list_listeners"]
    raise ValueError("ADB action is not on the read-only allowlist.")


def execute(command, timeout=20):
    """Validate exact argv against the command factory, then invoke without a shell."""
    from aegis.safety.action_log import ActionLog

    log = ActionLog(os.getenv("AEGIS_DB", "aegis.db"))
    if (
        os.getenv("WORK_MODE_ENABLED", "false").lower() != "true"
        and os.getenv("PERSONAL_PHONE_CONFIRMED", "false").lower() != "true"
    ):
        log.record("android_audit_command", {}, "rejected: device scope not confirmed")
        raise ValueError(
            "Confirm this is your personal phone or explicitly enable authorized work mode."
        )
    if (
        not isinstance(command, (list, tuple))
        or len(command) < 5
        or any(not isinstance(arg, str) for arg in command)
    ):
        log.record("android_audit_command", {}, "rejected: command outside whitelist")
        raise ValueError("ADB command is not whitelisted.")
    serial = _serial()
    expected = []
    for action in (
        "packages",
        "device_policy",
        "accessibility",
        "notification_listeners",
    ):
        expected.append(build_command(action, serial=serial))
    for namespace, key in SETTING_KEYS:
        expected.append(
            build_command("setting", namespace=namespace, key=key, serial=serial)
        )
    if len(command) == 7 and list(command[:6]) == [
        os.getenv("ADB_BIN", "adb"),
        "-s",
        serial,
        "shell",
        "dumpsys",
        "package",
    ]:
        package = command[-1]
        if PACKAGE.fullmatch(package):
            expected.append(build_command("package", package=package, serial=serial))
    if len(command) == 7 and list(command[:6]) == [
        os.getenv("ADB_BIN", "adb"),
        "-s",
        serial,
        "shell",
        "pm",
        "path",
    ]:
        package = command[-1]
        if PACKAGE.fullmatch(package):
            expected.append(build_command("apk_path", package=package, serial=serial))
    if list(command) not in expected:
        log.record("android_audit_command", {}, "rejected: command outside whitelist")
        raise ValueError("ADB command is not on the strict read-only allowlist.")
    try:
        result = _run_tracked(command, timeout)
        if result.returncode != 0:
            log.record("android_audit_command", {}, "failed")
            raise RuntimeError("ADB read-only query failed.")
        log.record(
            "android_audit_command", {}, "completed; output omitted from action log"
        )
        return result.stdout[:200_000]
    except (OSError, subprocess.TimeoutExpired):
        log.record("android_audit_command", {}, "failed")
        raise


def _package_name(line):
    match = re.search(r"\bpackage:.*?=([A-Za-z0-9_.]+)\s*$", line.strip())
    value = match.group(1) if match else ""
    return value if PACKAGE.fullmatch(value) else None


def _value(text, pattern):
    match = re.search(pattern, text, re.I | re.M)
    return match.group(1).strip() if match else ""


def audit_android():
    """Collect only package/security metadata. Never request user content."""
    findings = []
    package_output = execute(build_command("packages"))
    packages = sorted(
        {pkg for line in package_output.splitlines() if (pkg := _package_name(line))}
    )
    if not packages:
        findings.append(
            Finding(
                "android_audit",
                "no_packages",
                "low",
                "No user-installed packages returned",
                "ADB returned no user-installed package list; verify the phone is authorized and connected.",
                {},
                identity=["no-packages"],
            )
        )
    admin_text = execute(build_command("device_policy"))
    accessibility_text = execute(build_command("accessibility"))
    listener_text = execute(build_command("notification_listeners"))
    privileged_texts = {
        "device_admin": admin_text,
        "accessibility": accessibility_text,
        "notification_listener": listener_text,
    }
    privileged = {}
    for kind, text in privileged_texts.items():
        matches = sorted(
            {
                value
                for value in re.findall(r"[A-Za-z0-9_.]+/[A-Za-z0-9_.$]+", text)
                if PACKAGE.fullmatch(value.split("/", 1)[0])
            }
        )[:100]
        privileged[kind] = matches
        if matches:
            findings.append(
                Finding(
                    "android_audit",
                    kind,
                    "medium",
                    f"Apps with {kind.replace('_', ' ')} access",
                    "These apps have a powerful Android access role. Review whether each is expected; this is not an accusation.",
                    {"components": matches},
                    identity=[kind, matches],
                )
            )
    for package in packages[:500]:
        try:
            details = execute(build_command("package", package=package))
        except (ValueError, RuntimeError, subprocess.TimeoutExpired, OSError):
            continue
        installer = _value(
            details,
            r"(?:installerPackageName|Installing package name|Install Source)\s*[:=]\s*([^\s,]+)",
        )
        version = _value(details, r"versionName=([^\s]+)")
        updated = _value(details, r"lastUpdateTime=([^\r\n]+)")
        if not installer or not any(
            store in installer.lower() for store in ("vending", "samsung", "galaxy")
        ):
            findings.append(
                Finding(
                    "android_audit",
                    "non_store_install",
                    "medium",
                    "App install source needs review",
                    "Android reports a non-store or unknown install source; review whether this app was intentionally sideloaded.",
                    {
                        "package": package,
                        "installer": installer[:160],
                        "version": version[:100],
                    },
                    identity=[package, "installer", installer],
                )
            )
        dangerous = set(
            re.findall(
                r"android.permission.(?:READ_SMS|RECEIVE_SMS|SEND_SMS|SYSTEM_ALERT_WINDOW|BIND_ACCESSIBILITY_SERVICE)",
                details,
            )
        )
        if {"READ_SMS", "RECEIVE_SMS", "SEND_SMS"} & dangerous and (
            "SYSTEM_ALERT_WINDOW" in dangerous
            or "BIND_ACCESSIBILITY_SERVICE" in dangerous
        ):
            findings.append(
                Finding(
                    "android_audit",
                    "dangerous_permission_combo",
                    "high",
                    "App requests a sensitive permission combination",
                    "Review this app because its reported permissions combine SMS access with overlay or accessibility capability.",
                    {"package": package, "permissions": sorted(dangerous)},
                    identity=[package, sorted(dangerous)],
                )
            )
        try:
            parsed = datetime.strptime(updated[:19], "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=timezone.utc
            )
            age_days = (datetime.now(timezone.utc) - parsed).days
            if age_days > 365:
                findings.append(
                    Finding(
                        "android_audit",
                        "old_app_update",
                        "low",
                        "App has not been updated recently",
                        "The recorded package update is more than one year old; check for updates.",
                        {
                            "package": package,
                            "last_update": updated[:40],
                            "age_days": age_days,
                        },
                        identity=[package, "old-update", updated[:10]],
                    )
                )
        except ValueError:
            pass
    for namespace, key in (
        ("global", "development_settings_enabled"),
        ("global", "adb_enabled"),
        ("global", "install_non_market_apps"),
        ("secure", "install_non_market_apps"),
    ):
        try:
            value = (
                execute(build_command("setting", namespace=namespace, key=key))
                .strip()
                .lower()
            )
        except (ValueError, RuntimeError, subprocess.TimeoutExpired, OSError):
            continue
        if value == "1":
            findings.append(
                Finding(
                    "android_audit",
                    "security_setting_enabled",
                    "medium",
                    f"Android setting is enabled: {key}",
                    "This security-relevant setting is on. Turn it off in Android settings when it is not needed.",
                    {"setting": key, "value": value},
                    identity=[key, value],
                )
            )
    return findings


def _pull_apk_now(package):
    if (
        os.getenv("WORK_MODE_ENABLED", "false").lower() != "true"
        and os.getenv("PERSONAL_PHONE_CONFIRMED", "false").lower() != "true"
    ):
        raise ValueError(
            "Confirm this is your personal phone or explicitly enable authorized work mode."
        )
    if not isinstance(package, str) or not PACKAGE.fullmatch(package):
        raise ValueError("Invalid Android package identifier.")
    path_output = execute(build_command("apk_path", package=package))
    apk_match = re.search(
        r"(?m)^package:(/data/app/[A-Za-z0-9_./-]+\.apk)\s*$", path_output
    )
    if not apk_match or ".." in Path(apk_match.group(1)).parts:
        raise ValueError("Could not identify the installed APK file.")
    from aegis.tools.filescan import create_quarantine_path, scan_file

    target = create_quarantine_path()
    try:
        result = _run_tracked(
            [
                os.getenv("ADB_BIN", "adb"),
                "-s",
                _serial(),
                "pull",
                apk_match.group(1),
                str(target),
            ],
            120,
        )
        if result.returncode != 0:
            raise RuntimeError("ADB could not copy the APK.")
        if (
            target.stat().st_size
            > max(1, int(os.getenv("MAX_SCAN_SIZE_MB", "20"))) * 1024 * 1024
        ):
            raise ValueError("Pulled APK exceeds MAX_SCAN_SIZE_MB; file removed.")
        hasher = hashlib.sha256()
        with target.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                hasher.update(chunk)
        digest = hasher.hexdigest()
        scan = scan_file(str(target))
        return {
            "path": str(target),
            "sha256": digest,
            "scan": scan,
            "next_step": "Phase 4 hash/ClamAV scan completed; request /analyze separately for approved static sandbox analysis.",
        }
    except Exception:
        target.unlink(missing_ok=True)
        raise


def pull_apk(package, approval_gate):
    """Each APK pull is explicitly approved before any ADB copy is made."""
    if not isinstance(package, str) or not PACKAGE.fullmatch(package):
        raise ValueError("Invalid Android package identifier.")
    if (
        os.getenv("WORK_MODE_ENABLED", "false").lower() != "true"
        and os.getenv("PERSONAL_PHONE_CONFIRMED", "false").lower() != "true"
    ):
        raise ValueError(
            "Confirm this is your personal phone or explicitly enable authorized work mode."
        )
    _serial()
    return approval_gate.request(
        "android_pull_apk",
        {"package": package},
        _pull_apk_now,
        display={
            "package": package,
            "operation": "Copy this installed APK into quarantine and run Phase 4 hash/ClamAV scanning. No app data will be accessed.",
        },
    )
