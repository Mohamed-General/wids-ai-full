r"""Environment self-check.

Read-only inspection of the local machine: Python, dependencies, tshark and
Ollama availability, plus free space for the data directory. It creates only the
project data directories (no packages, no drivers, no network changes).

Usage:
    .\.venv\Scripts\python.exe scripts\check_env.py
"""

from __future__ import annotations

import importlib.metadata as metadata
import importlib.util
import json
import platform
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

CRITICAL_PACKAGES = {
    "fastapi": "fastapi",
    "uvicorn": "uvicorn",
    "pydantic": "pydantic",
    "pydantic-settings": "pydantic_settings",
    "SQLAlchemy": "sqlalchemy",
    "numpy": "numpy",
    "pandas": "pandas",
    "scikit-learn": "sklearn",
    "joblib": "joblib",
    "scapy": "scapy",
    "httpx": "httpx",
    "pytest": "pytest",
}

OPTIONAL_PACKAGES = {
    "pyarrow": "pyarrow",
    "pyshark": "pyshark",
    "jinja2": "jinja2",
    "PyYAML": "yaml",
}


def _package_status(import_name: str, distribution: str) -> tuple[bool, str]:
    if importlib.util.find_spec(import_name) is None:
        return False, "missing"
    try:
        return True, metadata.version(distribution)
    except metadata.PackageNotFoundError:
        return True, "unknown"


def _find_tshark() -> str | None:
    candidates = [shutil.which("tshark")]
    if platform.system() == "Windows":
        candidates.append(r"C:\Program Files\Wireshark\tshark.exe")
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def _tshark_version(tshark: str) -> str:
    try:
        completed = subprocess.run(
            [tshark, "--version"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"error: {exc}"
    first_line = (completed.stdout or "").splitlines()
    return first_line[0] if first_line else f"exit code {completed.returncode}"


def _check_ollama(base_url: str) -> tuple[bool, str]:
    url = base_url.rstrip("/") + "/api/tags"
    try:
        with urllib.request.urlopen(url, timeout=3) as response:  # noqa: S310 - local URL
            payload = json.loads(response.read().decode("utf-8"))
        names = [model.get("name", "?") for model in payload.get("models", [])]
        return True, ", ".join(names) or "running, no models"
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return False, str(exc)


def main() -> int:
    from config.settings import get_settings

    settings = get_settings()
    failures: list[str] = []

    print(f"Python      : {sys.version.split()[0]} ({sys.executable})")
    print(f"Platform    : {platform.platform()}")
    print(f"Project root: {PROJECT_ROOT}")
    print(f"Data dir    : {settings.data_dir}")

    print("\nPython packages")
    for distribution, import_name in CRITICAL_PACKAGES.items():
        ok, version = _package_status(import_name, distribution)
        print(f"  [{'ok' if ok else 'MISSING'}] {distribution:<18} {version}")
        if not ok:
            failures.append(f"missing package: {distribution}")

    for distribution, import_name in OPTIONAL_PACKAGES.items():
        ok, version = _package_status(import_name, distribution)
        print(f"  [{'ok' if ok else '--'}] {distribution:<18} {version}")

    print("\nExternal tools")
    tshark = _find_tshark()
    if tshark:
        print(f"  [ok] tshark            {tshark}")
        print(f"       version           {_tshark_version(tshark)}")
    else:
        print("  [--] tshark            not found (PCAP analysis via scapy still works)")

    ok, detail = _check_ollama(settings.ollama_base_url)
    print(f"  [{'ok' if ok else '--'}] ollama             {settings.ollama_base_url} -> {detail}")

    print("\nStorage")
    try:
        settings.ensure_directories()
        usage = shutil.disk_usage(settings.data_dir)
        print(f"  data dir writable  : yes")
        print(f"  free space         : {usage.free / (1024**3):.1f} GB")
    except OSError as exc:
        print(f"  data dir error     : {exc}")
        failures.append(f"data dir not writable: {exc}")

    if failures:
        print(f"\nFAILED ({len(failures)} issue(s))")
        for failure in failures:
            print(f"  - {failure}")
        return 1

    print("\nAll critical checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
