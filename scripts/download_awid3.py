r"""Download selected AWID3 CSV chunks from Kaggle.

Uses Kaggle's public HTTP API with the credentials in ``~/.kaggle/kaggle.json``
(or ``KAGGLE_USERNAME`` / ``KAGGLE_KEY``). Credentials are never printed, logged
or written anywhere by this script.

Why a selector instead of downloading the whole dataset: the AWID3 archive is
~30 million rows and several GB. We only need the chunks that can contain the
in-scope Wi-Fi attacks.

Examples (PowerShell):
    # 1. see the real file list and sizes, no download
    .\.venv\Scripts\python.exe scripts\download_awid3.py --list

    # 2. download Deauth chunks 20..31 and Evil_Twin chunks 24..75
    .\.venv\Scripts\python.exe scripts\download_awid3.py --attack Deauth --from-index 20
    .\.venv\Scripts\python.exe scripts\download_awid3.py --attack Evil_Twin --from-index 24
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

API_BASE = "https://www.kaggle.com/api/v1"
CHUNK_PATTERN = re.compile(r"^(?P<base>.+?)_(?P<index>\d+)\.csv$", re.IGNORECASE)


@dataclass(frozen=True)
class RemoteFile:
    """One file listed in a Kaggle dataset."""

    name: str
    size: int

    @property
    def index(self) -> int | None:
        match = CHUNK_PATTERN.match(Path(self.name).name)
        return int(match.group("index")) if match else None

    @property
    def base(self) -> str:
        match = CHUNK_PATTERN.match(Path(self.name).name)
        return match.group("base") if match else Path(self.name).stem

    def matches(self, attack: str) -> bool:
        """Case/space/underscore-insensitive prefix match on the chunk base name."""
        wanted = attack.lower().replace(" ", "").replace("_", "").replace("-", "")
        actual = self.base.lower().replace(" ", "").replace("_", "").replace("-", "")
        return actual == wanted or actual.startswith(wanted)


def load_credentials() -> tuple[str, str]:
    """Read Kaggle credentials from the standard file or environment variables."""
    username = os.environ.get("KAGGLE_USERNAME", "").strip()
    key = os.environ.get("KAGGLE_KEY", "").strip()
    if username and key:
        return username, key

    config = Path.home() / ".kaggle" / "kaggle.json"
    if not config.is_file():
        raise FileNotFoundError(
            "Kaggle credentials not found. Create a token at kaggle.com -> Account -> "
            f"Create New API Token and place kaggle.json at {config}"
        )
    payload = json.loads(config.read_text(encoding="utf-8"))
    username = str(payload.get("username", "")).strip()
    key = str(payload.get("key", "")).strip()
    if not username or not key:
        raise ValueError("kaggle.json is missing 'username' or 'key'")
    return username, key


def list_files(client: httpx.Client, dataset: str) -> list[RemoteFile]:
    """Return the dataset file list from the Kaggle API."""
    response = client.get(f"{API_BASE}/datasets/view/{dataset}")
    if response.status_code == 401:
        raise PermissionError("Kaggle rejected the credentials (401)")
    if response.status_code == 403:
        raise PermissionError("Kaggle refused access (403) - accept the dataset licence first")
    response.raise_for_status()

    payload = response.json()
    raw_files = payload.get("resources") or payload.get("files") or []
    files: list[RemoteFile] = []
    for item in raw_files:
        name = item.get("name") or item.get("ref") or ""
        if name.lower().endswith(".csv"):
            files.append(RemoteFile(name=str(name), size=int(item.get("size") or 0)))
    return sorted(files, key=lambda item: (item.base.lower(), item.index or 0))


def select_files(
    files: Iterable[RemoteFile],
    attacks: Iterable[str],
    from_index: int | None,
    to_index: int | None,
) -> list[RemoteFile]:
    """Filter the file list by attack name and chunk index range."""
    wanted = list(attacks)
    selected: list[RemoteFile] = []
    for item in files:
        if wanted and not any(item.matches(attack) for attack in wanted):
            continue
        if from_index is not None and (item.index or 0) < from_index:
            continue
        if to_index is not None and (item.index or 0) > to_index:
            continue
        selected.append(item)
    return selected


def download_file(client: httpx.Client, dataset: str, remote: RemoteFile, destination: Path) -> Path:
    """Stream one dataset file to disk, resuming nothing and overwriting atomically."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    url = f"{API_BASE}/datasets/download/{dataset}/{remote.name}"
    partial = destination.with_suffix(destination.suffix + ".part")
    with client.stream("GET", url) as response:
        response.raise_for_status()
        with partial.open("wb") as handle:
            for block in response.iter_bytes(chunk_size=1024 * 256):
                handle.write(block)
    partial.replace(destination)
    return destination


def _human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Download selected AWID3 CSV chunks from Kaggle.")
    parser.add_argument("--dataset", default="larbisck/awid-dataset", help="owner/dataset slug")
    parser.add_argument("--dest", default=r"D:\wids-ai-data\datasets\awid3", help="destination folder")
    parser.add_argument("--attack", action="append", default=[], help="attack prefix, e.g. Deauth (repeatable)")
    parser.add_argument("--from-index", type=int, default=None, help="lowest chunk index to fetch")
    parser.add_argument("--to-index", type=int, default=None, help="highest chunk index to fetch")
    parser.add_argument("--list", action="store_true", help="only list matching files, download nothing")
    parser.add_argument("--yes", action="store_true", help="do not ask for confirmation above 2 GB")
    parser.add_argument("--timeout", type=float, default=120.0, help="HTTP timeout in seconds")
    args = parser.parse_args(argv)

    try:
        username, key = load_credentials()
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 2

    with httpx.Client(auth=(username, key), timeout=args.timeout, follow_redirects=True) as client:
        try:
            files = list_files(client, args.dataset)
        except (PermissionError, httpx.HTTPError) as exc:
            print(f"ERROR: {exc}")
            return 3

        if not files:
            print("No CSV files returned by the API.")
            return 4

        selected = select_files(files, args.attack, args.from_index, args.to_index)
        total = sum(item.size for item in selected)
        print(f"Dataset : {args.dataset}")
        print(f"Files   : {len(files)} CSV, {_human_size(sum(item.size for item in files))} total")
        print(f"Selected: {len(selected)} file(s), {_human_size(total)}")
        for item in selected:
            print(f"  {item.name:<40} {_human_size(item.size):>10}")

        if args.list or not selected:
            return 0

        if total > 2 * 1024**3 and not args.yes:
            print("\nRefusing to download more than 2 GB without --yes.")
            return 5

        destination = Path(args.dest)
        for position, item in enumerate(selected, start=1):
            target = destination / Path(item.name).name
            if target.exists() and target.stat().st_size == item.size:
                print(f"[{position}/{len(selected)}] skip (already complete): {target.name}")
                continue
            print(f"[{position}/{len(selected)}] downloading {item.name} -> {target}")
            try:
                download_file(client, args.dataset, item, target)
            except httpx.HTTPError as exc:
                print(f"  ERROR: {exc}")
                return 6

    print("\nDone. Next step: scan the folder to locate attack rows:")
    print(f'  .\\.venv\\Scripts\\python.exe scripts\\scan_awid_chunks.py "{args.dest}"')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
