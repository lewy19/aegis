"""Static-only inspection entry point for the isolated analyzer image."""

import hashlib
import ipaddress
import json
import math
import re
import subprocess
import sys
from pathlib import Path

MAX_OUTPUT = 24_000
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def analyze(path="/sample/sample", data_override=None):
    target = Path(path)
    data = data_override if data_override is not None else target.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    try:
        detected = subprocess.run(
            ["file", "--brief", "--mime-type", str(target)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        ).stdout.strip()[:120]
    except Exception:
        detected = "unknown"
    strings = re.findall(rb"[ -~]{5,}", data[: 4 * 1024 * 1024])
    tool_report = {
        "file": detected or "unknown",
        "strings": "bounded strings inspected",
        "hexdump": "first 64 bytes inspected",
    }
    for label, command in (
        ("strings", ["strings", "-n", "5", "-a", str(target)]),
        ("hexdump", ["hexdump", "-n", "64", "-C", str(target)]),
    ):
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=5, check=False
            )
            tool_report[label] = (
                "completed" if result.returncode == 0 else "limited or unavailable"
            )
        except Exception:
            tool_report[label] = "unavailable"
    try:
        metadata = subprocess.run(
            ["exiftool", "-j", "-FileType", "-MIMEType", str(target)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        tool_report["exiftool"] = (
            "metadata inspected"
            if metadata.returncode == 0
            else "unavailable for this sample"
        )
    except Exception:
        tool_report["exiftool"] = "unavailable"
    urls = sorted(
        {
            value.decode("ascii", "ignore")[:300]
            for value in strings
            if re.search(rb"https?://|www\.", value, re.I)
        }
    )[:30]
    ip_candidates = re.findall(
        rb"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])", data[: 4 * 1024 * 1024]
    )
    embedded_ips = sorted(
        {
            str(ipaddress.ip_address(item.decode("ascii")))
            for item in ip_candidates
            if _valid_ip(item)
        }
    )[:30]
    eicar = EICAR in data
    high_entropy = False
    if len(data) >= 1024:
        counts = [data.count(bytes([i])) for i in range(256)]
        entropy = -sum((n / len(data)) * math.log2(n / len(data)) for n in counts if n)
        high_entropy = entropy >= 7.2
    findings = []
    if eicar:
        findings.append("EICAR test signature detected")
    if high_entropy:
        findings.append("High-entropy content may be packed or compressed")
    if urls:
        findings.append("Embedded URL strings found")
    if embedded_ips:
        findings.append("Embedded IP address strings found")
    if re.search(
        rb"(?i)\b(autoopen|document_open|powershell\s+-enc|eval\s*\(|exec\s*\()",
        data[:2_000_000],
    ):
        findings.append("Potential auto-run or obfuscated script pattern found")
    ext = target.suffix.lower()
    extension_hints = {
        ".exe": ("pe executable", "application/vnd.microsoft.portable-executable"),
        ".dll": ("pe executable", "application/vnd.microsoft.portable-executable"),
        ".pdf": ("pdf", "application/pdf"),
        ".apk": ("zip", "application/zip"),
        ".docm": ("ole", "application/vnd.ms-word.document.macroenabled.12"),
        ".xlsm": ("ole", "application/vnd.ms-excel.sheet.macroenabled.12"),
    }
    hint = extension_hints.get(ext)
    if hint and not any(part in (detected or "").lower() for part in hint):
        findings.append("File extension does not match the detected file type")
    imports = []
    high_entropy_sections = []
    if data.startswith(b"\x7fELF"):
        try:
            elf = subprocess.run(
                ["readelf", "-h", str(target)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            machine = re.search(r"Machine:\s*([^\n]+)", elf.stdout)
            tool_report["readelf"] = (
                machine.group(1).strip()[:100] if machine else "ELF header inspected"
            )
        except Exception:
            tool_report["readelf"] = "unavailable"
    if data.startswith(b"MZ"):
        try:
            import pefile

            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            import_names = []
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                dll = entry.dll.decode("ascii", "ignore")
                for imp in entry.imports:
                    name = (
                        imp.name.decode("ascii", "ignore")
                        if imp.name
                        else f"ordinal_{imp.ordinal}"
                    )
                    import_names.append(f"{dll}!{name}")
            imports = sorted(set(import_names))[:80]
            suspicious_apis = (
                "VirtualAlloc",
                "VirtualProtect",
                "CreateRemoteThread",
                "WriteProcessMemory",
                "OpenProcess",
                "WinExec",
                "ShellExecute",
                "InternetOpen",
                "URLDownloadToFile",
                "CryptUnprotectData",
                "SetWindowsHookEx",
            )
            if any(
                api.lower() in value.lower()
                for value in imports
                for api in suspicious_apis
            ):
                findings.append(
                    "Executable imports include network or credential related APIs"
                )
            for section in pe.sections:
                if section.get_entropy() >= 7.2:
                    high_entropy_sections.append(
                        section.Name.rstrip(b"\0").decode("ascii", "ignore")[:16]
                        or "unnamed"
                    )
            if high_entropy_sections:
                findings.append(
                    "Executable contains high-entropy sections that may be packed"
                )
        except Exception:
            findings.append("PE executable structure could not be fully parsed")
    yara_matches = []
    try:
        yara_run = subprocess.run(
            ["yara", "-r", "/opt/analyzer/rules", str(target)],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        yara_matches = [line[:160] for line in yara_run.stdout.splitlines()[:30]]
        if yara_matches:
            findings.append("Local YARA rules matched")
    except Exception:
        pass
    if b"PK\x03\x04" in data[:8] and ext == ".apk":
        try:
            from androguard.core.apk import APK

            apk = APK(str(target))
            dangerous_permissions = [
                permission
                for permission in apk.get_permissions()
                if any(
                    word in permission.lower()
                    for word in (
                        "sms",
                        "admin",
                        "accessibility",
                        "record_audio",
                        "install_packages",
                    )
                )
            ]
            if dangerous_permissions:
                findings.append(
                    "Android APK requests potentially dangerous permissions"
                )
        except Exception:
            findings.append("APK permissions could not be fully inspected")
    macro_indicators = []
    if (
        b"VBA" in data[: 4 * 1024 * 1024]
        or b"vbaProject.bin" in data[: 4 * 1024 * 1024]
    ):
        macro_indicators.append("Embedded VBA project indicator")
        findings.append("Office macro content indicator found")
    if data.startswith((b"\xd0\xcf\x11\xe0", b"PK\x03\x04")) and (
        b"VBA" in data[: 4 * 1024 * 1024]
        or ext in {".docm", ".xlsm", ".pptm", ".doc", ".xls"}
    ):
        try:
            ole = subprocess.run(
                ["olevba", "--analysis", str(target)],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            for label, pattern in (
                ("VBA macros detected", r"VBA MACRO"),
                ("Auto-run macro indicator", r"AutoExec"),
                ("Suspicious macro keyword", r"Suspicious"),
            ):
                if re.search(pattern, ole.stdout, re.I):
                    macro_indicators.append(label)
            if (
                macro_indicators
                and "Office macro content indicator found" not in findings
            ):
                findings.append("Office macro or auto-run indicators found")
            tool_report["olevba"] = (
                "Office macro analysis completed"
                if ole.returncode == 0
                else "analysis limited"
            )
        except Exception:
            tool_report["olevba"] = "unavailable"
    if data.startswith(b"%PDF-"):
        try:
            pdfid = subprocess.run(
                ["python", "/opt/pdfid.py", str(target)],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            keys = ("/JavaScript", "/JS", "/OpenAction", "/Launch", "/EmbeddedFile")
            pdf_indicators = [
                key
                for key in keys
                if re.search(re.escape(key) + r"\s+[1-9][0-9]*", pdfid.stdout)
            ]
            if pdf_indicators:
                findings.append("PDF contains active or embedded-content indicators")
            tool_report["pdfid"] = pdf_indicators
            parser = subprocess.run(
                ["python", "/opt/pdf-parser.py", "-s", "/JavaScript", str(target)],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            tool_report["pdf-parser"] = (
                "JavaScript objects searched"
                if parser.returncode == 0
                else "limited or unavailable"
            )
        except Exception:
            tool_report["pdfid"] = "unavailable"
    report = {
        "schema_version": 1,
        "sha256": digest,
        "size_bytes": len(data),
        "file_type": detected or "unknown",
        "eicar_test_signature": eicar,
        "high_entropy": high_entropy,
        "high_entropy_sections": high_entropy_sections,
        "embedded_urls": urls,
        "embedded_ips": embedded_ips,
        "analysis_tools": {
            **tool_report,
            "imports": imports,
            "yara_matches": yara_matches,
            "macro_indicators": macro_indicators,
        },
        "findings": findings,
        "verdict": "likely malicious"
        if eicar
        else ("suspicious" if findings else "inconclusive"),
        "limitations": "Static analysis can miss threats. No sample code was executed.",
    }
    return report


def _valid_ip(value):
    try:
        ipaddress.ip_address(value.decode("ascii"))
        return True
    except ValueError:
        return False


if __name__ == "__main__":
    result = analyze(sys.argv[1] if len(sys.argv) > 1 else "/sample/sample")
    output = json.dumps(result, ensure_ascii=True, separators=(",", ":"))[:MAX_OUTPUT]
    print(output)
