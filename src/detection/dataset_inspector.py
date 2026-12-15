"""Read-only inspection of AWID-style CSV files.

This module answers the questions Phase 3 must answer *before* any training:

* what is the real schema (delimiter, column count, duplicate header names)?
* which column carries the label, and what is the true class distribution?
* how many values are missing (AWID uses ``?`` for not-applicable fields)?
* are there fully duplicated records?
* which columns would leak capture-order information (frame numbers,
  timestamps) and must be excluded from model features?

Nothing here mutates the input. Reading is chunked so multi-GB AWID exports do
not have to fit in RAM at once.
"""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

import pandas as pd

# Columns that describe capture order rather than radio behaviour. Keeping them
# would let a model memorise the file instead of learning Wi-Fi patterns.
LEAKAGE_COLUMNS: tuple[str, ...] = (
    "frame.number",
    "frame.time",
    "frame.time_epoch",
    "frame.time_relative",
    "frame.time_delta",
    "frame.time_delta_displayed",
    "frame.offset_shift",
    "frame.interface_id",
    "frame.interface_name",
    "frame.comment",
    "frame.file_offsets",
    "frame.protocols",
)

LABEL_CANDIDATES: tuple[str, ...] = (
    "label",
    "class",
    "class1",
    "attack",
    "attack_type",
    "target",
    "category",
)

DEFAULT_CHUNK_SIZE = 50_000


@dataclass
class DatasetReport:
    """Result of inspecting one CSV file."""

    path: str
    size_bytes: int
    sha256: str
    delimiter: str
    rows: int
    columns: int
    duplicate_header_names: list[str] = field(default_factory=list)
    label_column: str | None = None
    label_counts: dict[str, int] = field(default_factory=dict)
    null_counts: dict[str, int] = field(default_factory=dict)
    question_mark_cells: int = 0
    duplicate_rows: int = 0
    duplicate_check: bool = True
    samples: dict[str, list[str]] = field(default_factory=dict)
    structured_columns: dict[str, str] = field(default_factory=dict)
    leakage_columns_present: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def sha256_file(path: Path, block_size: int = 1024 * 1024) -> str:
    """Return the SHA-256 of a file without loading it into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(block_size), b""):
            digest.update(block)
    return digest.hexdigest()


def detect_delimiter(path: Path, sample_bytes: int = 64 * 1024) -> str:
    """Guess the CSV delimiter from the first lines of the file."""
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        sample = handle.read(sample_bytes)
    try:
        return csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
    except csv.Error:
        return ","


def _guess_structured(value: str) -> str | None:
    """Classify a cell that may hold nested features (JSON, list, key=value)."""
    text = value.strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            json.loads(text)
            return "json_object"
        except json.JSONDecodeError:
            return "object_like"
    if text.startswith("["):
        try:
            json.loads(text)
            return "json_array"
        except json.JSONDecodeError:
            return "array_like"
    if text.count("=") >= 2 and " " in text:
        return "key_value_list"
    return None


def _pick_label_column(columns: Iterable[str]) -> str | None:
    lowered = {column.lower(): column for column in columns}
    for candidate in LABEL_CANDIDATES:
        if candidate in lowered:
            return lowered[candidate]
    for column in columns:
        name = column.lower()
        if "label" in name or "class" in name:
            return column
    return None


def inspect_csv(
    path: str | Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    check_duplicates: bool = True,
    max_rows: int | None = None,
) -> DatasetReport:
    """Inspect one CSV file and return a structured report.

    Args:
        path: CSV file to read (never modified).
        chunk_size: Rows per read; lower this for very wide AWID3 exports.
        check_duplicates: Accumulate row hashes to count exact duplicates.
        max_rows: Optional cap for a quick preview of huge files.

    Raises:
        FileNotFoundError: if the path does not exist.
        ValueError: if the file is empty or has no columns.
    """
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"dataset not found: {file_path}")
    if file_path.stat().st_size == 0:
        raise ValueError(f"dataset is empty: {file_path}")

    delimiter = detect_delimiter(file_path)
    header = pd.read_csv(file_path, sep=delimiter, nrows=0, dtype=str)
    columns = [str(column) for column in header.columns]
    if not columns:
        raise ValueError(f"no columns found in: {file_path}")

    duplicate_header_names = sorted({name for name in columns if columns.count(name) > 1})
    label_column = _pick_label_column(columns)

    report = DatasetReport(
        path=str(file_path),
        size_bytes=file_path.stat().st_size,
        sha256=sha256_file(file_path),
        delimiter=delimiter,
        rows=0,
        columns=len(columns),
        duplicate_header_names=duplicate_header_names,
        label_column=label_column,
        duplicate_check=check_duplicates,
    )

    null_counts = {name: 0 for name in columns}
    label_counts: dict[str, int] = {}
    question_mark_cells = 0
    seen_hashes: set[int] = set()
    sample_bucket: dict[str, list[str]] = {name: [] for name in columns}
    structured_columns: dict[str, str] = {}

    reader = pd.read_csv(
        file_path,
        sep=delimiter,
        chunksize=chunk_size,
        dtype=str,
        keep_default_na=False,
        na_values=[],
        low_memory=False,
    )

    try:
        for chunk in reader:
            if max_rows is not None and report.rows >= max_rows:
                break
            if max_rows is not None and report.rows + len(chunk) > max_rows:
                chunk = chunk.iloc[: max_rows - report.rows]

            report.rows += len(chunk)
            missing = (chunk == "") | (chunk == "?")
            for name, count in missing.sum().items():
                null_counts[name] = null_counts.get(name, 0) + int(count)

            question_mark_cells += int((chunk == "?").sum().sum())

            if label_column and label_column in chunk.columns:
                values = chunk[label_column].replace({"": "<missing>", "?": "<missing>"})
                for value, count in values.value_counts().items():
                    label_counts[value] = label_counts.get(value, 0) + int(count)

            # Samples and nested-feature detection only need the first chunk.
            if report.rows == len(chunk) and not report.samples:
                for name in columns:
                    series = chunk[name][~missing[name]].astype(str)
                    report.samples[name] = list(series.head(3))
                    for value in series.head(5):
                        kind = _guess_structured(value)
                        if kind:
                            structured_columns[name] = kind
                            break

            if check_duplicates:
                hashed = pd.util.hash_pandas_object(chunk, index=False)
                for value in hashed.to_numpy():
                    seen_hashes.add(int(value))
                report.duplicate_rows = report.rows - len(seen_hashes)
    finally:
        reader.close()

    report.label_counts = dict(sorted(label_counts.items(), key=lambda item: -item[1]))
    report.null_counts = {name: count for name, count in null_counts.items() if count}
    report.question_mark_cells = question_mark_cells
    report.structured_columns = structured_columns
    report.leakage_columns_present = [
        name for name in columns if name.lower() in {item.lower() for item in LEAKAGE_COLUMNS}
    ]

    if label_column is None:
        report.notes.append("no label/class column detected; supervised training is not possible")
    if report.duplicate_header_names:
        report.notes.append("duplicate column names were renamed by the CSV parser")
    if report.leakage_columns_present:
        report.notes.append("capture-order columns present; they must be dropped as features")
    if structured_columns:
        report.notes.append("some columns hold nested feature payloads; parsing is required")

    return report


def format_report(report: DatasetReport, top_nulls: int = 10) -> str:
    """Render a human-readable summary of a dataset report."""
    size_mb = report.size_bytes / (1024 * 1024)
    lines = [
        f"File        : {report.path}",
        f"Size        : {size_mb:.2f} MB",
        f"SHA-256     : {report.sha256}",
        f"Delimiter   : {report.delimiter!r}",
        f"Rows        : {report.rows:,}",
        f"Columns     : {report.columns}",
        f"Label column: {report.label_column or 'not detected'}",
    ]

    if report.label_counts:
        lines.append("Label distribution:")
        total = sum(report.label_counts.values()) or 1
        for value, count in report.label_counts.items():
            lines.append(f"  {value:<28} {count:>10,}  ({count / total * 100:5.1f}%)")

    if report.null_counts:
        top = sorted(report.null_counts.items(), key=lambda item: -item[1])[:top_nulls]
        lines.append(f"Missing values (top {len(top)} columns):")
        for name, count in top:
            share = count / report.rows * 100 if report.rows else 0.0
            lines.append(f"  {name:<36} {count:>10,}  ({share:5.1f}%)")

    if report.question_mark_cells:
        lines.append(f"Literal '?' cells : {report.question_mark_cells:,}")

    if report.duplicate_check:
        lines.append(f"Exact duplicates : {report.duplicate_rows:,}")
    else:
        lines.append("Exact duplicates : not checked")

    if report.leakage_columns_present:
        lines.append("Leakage-risk columns: " + ", ".join(report.leakage_columns_present))

    if report.structured_columns:
        rendered = ", ".join(f"{name} ({kind})" for name, kind in report.structured_columns.items())
        lines.append("Nested payload columns: " + rendered)

    for note in report.notes:
        lines.append(f"NOTE: {note}")

    return "\n".join(lines)
