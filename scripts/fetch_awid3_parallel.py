"""Fast, resumable downloader for AWID3 CSV chunks on Kaggle.

The Kaggle CLI downloads one file at a time over a single connection, which is
slow for multi-GB dataset chunks. Kaggle's API hands out a short-lived signed
URL for each file; that URL supports HTTP range requests, so we can pull one
file with several parallel connections and still verify the final byte count.

Credentials come from ``KAGGLE_API_TOKEN`` (new style) or
``~/.kaggle/kaggle.json``. Nothing secret is printed or written.

Examples:
    # what would be fetched (no download)
    .\\.venv\\Scripts\\python.exe scripts\\fetch_awid3_parallel.py --plan

    # fetch the in-scope attack chunks
    .\\.venv\\Scripts\\python.exe scripts\\fetch_awid3_parallel.py --attacks all

    # one attack only, specific chunk range
    .\\.venv\\Scripts\\python.exe scripts\\fetch_awid3_parallel.py `
        --attacks Deauth --from-index 21 --to-index 32
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Iterable

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

DEFAULT_DATASET = "suumia/awid3-dataset"
DEFAULT_DEST = r"D:\wids-ai-data\datasets\awid3"

# Chunk windows that can contain attack frames, derived from the official AWID3
# Wireshark frame filters (chunk = 50,000 frames). Index = (frame - 1) // 50000.
ATTACK_WINDOWS: dict[str, tuple[int, int]] = {
    "Deauth": (21, 32),
    "Disas": (28, 40),
    "(Re)Assoc": (22, 36),
    "Rogue_AP": (23, 39),
    "Evil_Twin": (28, 75),
}

# Folder names inside the Kaggle dataset.
ATTACK_FOLDERS: dict[str, str] = {
    "Deauth": "1.Deauth",
    "Disas": "2.Disas",
    "(Re)Assoc": "3.(Re)Assoc",
    "Rogue_AP": "4.Rogue_AP",
    "Evil_Twin": "12.Evil_Twin",
}

CHUNK_SIZE = 1 << 20  # 1 MiB per HTTP read
_print_lock = threading.Lock()


def log(message: str) -> None:
    with _print_lock:
        print(message, flush=True)


def human(size: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def build_api():
    from kaggle.api.kaggle_api_extended import KaggleApi

    api = KaggleApi()
    api.authenticate()
    return api


def list_remote_files(api, dataset: str) -> dict[str, int]:
    """Return ``{name: size}`` for every file in the dataset."""
    files: dict[str, int] = {}
    token = None
    while True:
        page = api.dataset_list_files(dataset, page_token=token, page_size=200)
        for item in page.files:
            files[item.name] = int(item.total_bytes or 0)
        token = page.next_page_token
        if not token:
            return files


def resolve_url(api, dataset: str, file_name: str, version: int | None, timeout: float) -> str:
    """Ask Kaggle for the signed download URL of one dataset file."""
    from kaggle.api.kaggle_api_extended import ApiDownloadDatasetRequest

    owner, slug = dataset.split("/", 1)
    request = ApiDownloadDatasetRequest()
    request.owner_slug = owner
    request.dataset_slug = slug
    request.dataset_version_number = version
    request.file_name = file_name
    with api.build_kaggle_client() as client:
        response = client.datasets.dataset_api_client.download_dataset(request)
    return str(response.request.url)


def _range_worker(
    url: str,
    handle,
    start: int,
    end: int,
    timeout: float,
    stats: dict[int, int],
    slot: int,
) -> None:
    """Download [start, end] and write it at the right offset in ``handle``."""
    headers = {"Range": f"bytes={start}-{end}"}
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        with client.stream("GET", url, headers=headers) as response:
            if response.status_code != 206:
                raise RuntimeError(f"server ignored Range request (HTTP {response.status_code})")
            position = start
            for block in response.iter_bytes(CHUNK_SIZE):
                if not block:
                    continue
                if position + len(block) > end + 1:
                    block = block[: end + 1 - position]
                handle.seek(position)
                handle.write(block)
                position += len(block)
                stats[slot] += len(block)
            if position != end + 1:
                raise RuntimeError(f"short read: got {position - start} of {end + 1 - start} bytes")


def download_parallel(
    url: str,
    destination: Path,
    expected_size: int,
    workers: int,
    timeout: float,
) -> None:
    """Download one file with ``workers`` parallel range requests."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")

    if expected_size <= 0:
        raise ValueError("expected size must be positive")
    if workers > 1 and expected_size < 8 * 1024 * 1024:
        workers = 1

    span = expected_size // workers
    ranges: list[tuple[int, int]] = []
    for index in range(workers):
        start = index * span
        end = expected_size - 1 if index == workers - 1 else (index + 1) * span - 1
        ranges.append((start, end))

    stats = {index: 0 for index in range(workers)}
    started = time.time()
    with partial.open("wb") as handle:
        handle.truncate(expected_size)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_range_worker, url, handle, start, end, timeout, stats, slot): slot
                for slot, (start, end) in enumerate(ranges)
            }
            done = 0
            last_report = 0.0
            for future in as_completed(futures):
                future.result()
                done += 1
                now = time.time()
                if done < workers and now - last_report > 10:
                    last_report = now
                    received = sum(stats.values())
                    rate = received / max(now - started, 0.001)
                    log(
                        f"    {human(received)} / {human(expected_size)} "
                        f"({received * 100 / expected_size:.0f}%) at {human(rate)}/s"
                    )

    actual = partial.stat().st_size
    if actual != expected_size:
        raise RuntimeError(f"size mismatch: {actual} != {expected_size}")
    partial.replace(destination)
    elapsed = time.time() - started
    log(
        f"    done {human(expected_size)} in {elapsed:.0f}s "
        f"({human(expected_size / max(elapsed, 0.001))}/s)"
    )


def resolve_many(api, dataset: str, names: Iterable[str], version: int | None, workers: int) -> dict[str, str]:
    """Resolve signed URLs concurrently (each URL needs its own API call)."""
    names = list(names)
    resolved: dict[str, str] = {}

    def work(name: str) -> tuple[str, str]:
        return name, resolve_url(api, dataset, name, version, timeout=60.0)

    # Keep it modest: Kaggle rate-limits aggressive API use.
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 4))) as pool:
        for name, url in pool.map(work, names):
            resolved[name] = url
    return resolved


def plan_files(names: list[str], windows: dict[str, tuple[int, int]]) -> list[str]:
    """Filter dataset file names down to the in-scope attack chunk windows."""
    selected: list[str] = []
    for attack, (low, high) in windows.items():
        folder = ATTACK_FOLDERS[attack]
        for name in names:
            if not name.startswith(f"CSV/{folder}/") or not name.lower().endswith(".csv"):
                continue
            stem = Path(name).stem
            try:
                index = int(stem.rsplit("_", 1)[1])
            except (IndexError, ValueError):
                continue
            if low <= index <= high:
                selected.append(name)
    return sorted(selected)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parallel AWID3 chunk downloader.")
    parser.add_argument("--dataset", default=DEFAULT_DATASET)
    parser.add_argument("--dest", default=DEFAULT_DEST)
    parser.add_argument("--attacks", nargs="+", default=["all"], help="attack names or 'all'")
    parser.add_argument("--from-index", type=int, default=None, help="override lowest chunk index")
    parser.add_argument("--to-index", type=int, default=None, help="override highest chunk index")
    parser.add_argument("--workers", type=int, default=8, help="parallel connections per file")
    parser.add_argument("--files-in-flight", type=int, default=3, help="files downloaded at once")
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--plan", action="store_true", help="list files and sizes, download nothing")
    parser.add_argument("--manifest", default=None, help="write the download manifest to this JSON file")
    args = parser.parse_args(argv)

    try:
        api = build_api()
    except Exception as exc:  # noqa: BLE001 - credential problems are user-facing
        print(f"ERROR: Kaggle authentication failed: {exc}")
        return 2

    try:
        remote = list_remote_files(api, args.dataset)
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: could not list dataset files: {exc}")
        return 3

    windows: dict[str, tuple[int, int]] = {}
    if args.attacks == ["all"]:
        windows = dict(ATTACK_WINDOWS)
    else:
        for attack in args.attacks:
            match = next((key for key in ATTACK_WINDOWS if key.lower() == attack.lower()), None)
            if match is None:
                print(f"ERROR: unknown attack '{attack}'. Known: {', '.join(ATTACK_WINDOWS)}")
                return 4
            windows[match] = ATTACK_WINDOWS[match]

    selected = plan_files(list(remote), windows)
    if args.from_index is not None or args.to_index is not None:
        low = args.from_index if args.from_index is not None else 0
        high = args.to_index if args.to_index is not None else 10**9
        selected = [
            name
            for name in selected
            if low <= int(Path(name).stem.rsplit("_", 1)[1]) <= high
        ]

    if not selected:
        print("No matching files. Check --attacks / --from-index / --to-index.")
        return 5

    total = sum(remote.get(name, 0) for name in selected)
    print(f"Dataset : {args.dataset}")
    print(f"Files   : {len(selected)} selected, {human(total)}")
    for name in selected:
        print(f"  {name:<44} {human(remote.get(name, 0)):>9}")

    if args.manifest:
        out = Path(args.manifest)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(
                [{"name": name, "size": remote.get(name, 0)} for name in selected],
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"Manifest: {out}")

    if args.plan:
        return 0

    destination = Path(args.dest)
    destination.mkdir(parents=True, exist_ok=True)

    pending = []
    for name in selected:
        target = destination / Path(name).name
        expected = remote.get(name, 0)
        if target.exists() and target.stat().st_size == expected:
            print(f"skip (complete): {target.name}")
            continue
        pending.append((name, target, expected))

    if not pending:
        print("\nEverything already downloaded.")
        return 0

    print(f"\nDownloading {len(pending)} file(s), {args.workers} connections each...")

    failures: list[tuple[str, str]] = []

    def task(item: tuple[str, Path, int]) -> None:
        name, target, expected = item
        print(f"  -> {name} ({human(expected)})")
        try:
            url = resolve_url(api, args.dataset, name, None, args.timeout)
            download_parallel(url, target, expected, args.workers, args.timeout)
        except Exception as exc:  # noqa: BLE001 - report and continue with the rest
            failures.append((name, str(exc)))
            print(f"    FAILED: {exc}")

    with ThreadPoolExecutor(max_workers=max(1, args.files_in_flight)) as pool:
        list(pool.map(task, pending))

    print()
    print(f"Finished: {len(pending) - len(failures)} ok, {len(failures)} failed")
    for name, error in failures:
        print(f"  {name}: {error}")

    print("\nNext step:")
    print(f'  .\\.venv\\Scripts\\python.exe scripts\\scan_awid_chunks.py "{args.dest}"')
    return 0 if not failures else 6


if __name__ == "__main__":
    raise SystemExit(main())
