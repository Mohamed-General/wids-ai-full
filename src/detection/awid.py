"""Load AWID3 CSV chunks into a compact numeric frame-level dataset.

AWID3 files are wide (254 columns) and large; only a small numeric subset is
useful for frame-level detection (see :mod:`detection.features`). Loading with
``usecols`` and capped normal traffic keeps the training matrix small enough
for a laptop while preserving **every** labelled attack row.
"""

from __future__ import annotations

import logging
import random
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator

import numpy as np
import pandas as pd

from detection.features import CLASS_NAMES, FEATURE_COLUMNS, SENTINEL_FEATURES, normalize_label

LOGGER = logging.getLogger(__name__)

_CHUNK_PATTERN = re.compile(r"^(?P<base>.+?)_(?P<index>\d+)\.csv$", re.IGNORECASE)
_CLASS_INDEX = {name: index for index, name in enumerate(CLASS_NAMES)}


@dataclass(frozen=True)
class ChunkInfo:
    """One AWID3 CSV chunk on disk."""

    path: Path
    base: str
    index: int

    @property
    def group(self) -> str:
        """Group key used to keep all rows of one capture on the same side of a split."""
        return self.base

    @property
    def attack(self) -> str:
        """Human-readable attack name taken from the file name."""
        return self.base


@dataclass
class ChunkData:
    """Numeric features and labels extracted from one chunk."""

    features: np.ndarray
    labels: np.ndarray
    raw_rows: int
    kept_rows: int
    unknown_labels: int
    missing_labels: int


def discover_chunks(root: Path, *, recursive: bool = True) -> list[ChunkInfo]:
    """Return every ``*_<number>.csv`` chunk under ``root``, sorted deterministically."""
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"dataset directory not found: {root}")

    pattern = "**/*.csv" if recursive else "*.csv"
    chunks: list[ChunkInfo] = []
    for path in sorted(root.glob(pattern)):
        match = _CHUNK_PATTERN.match(path.name)
        if not match:
            LOGGER.warning("skipping file without chunk suffix: %s", path)
            continue
        chunks.append(
            ChunkInfo(
                path=path,
                base=match.group("base"),
                index=int(match.group("index")),
            )
        )
    if not chunks:
        raise FileNotFoundError(f"no AWID3 CSV chunks found under: {root}")
    return sorted(chunks, key=lambda item: (item.base.lower(), item.index))


def feature_matrix(frame: pd.DataFrame, feature_names: Iterable[str]) -> np.ndarray:
    """Convert a raw AWID frame DataFrame into a float32 matrix in ``feature_names`` order.

    Missing columns and unparsable values become ``NaN``; the trained pipeline
    imputes them with its stored medians.
    """
    names = list(feature_names)
    numeric = frame.apply(pd.to_numeric, errors="coerce")
    matrix = np.full((len(frame), len(names)), np.nan, dtype=np.float32)
    for position, name in enumerate(names):
        if name in numeric.columns:
            matrix[:, position] = numeric[name].to_numpy(dtype=np.float32)
        sentinel = SENTINEL_FEATURES.get(name)
        if sentinel is not None:
            column = matrix[:, position]
            column[np.isnan(column)] = sentinel
    return matrix


def read_chunk(
    chunk: ChunkInfo,
    *,
    normal_cap: int,
    seed: int = 42,
    read_rows: int = 200_000,
) -> ChunkData:
    """Read one chunk, keeping all attack rows and at most ``normal_cap`` normal rows.

    Normal rows are sampled uniformly across the whole chunk (not just the
    first N) so the cap does not bias the model toward the beginning of a
    capture.
    """
    header = pd.read_csv(chunk.path, nrows=0, dtype=str)
    available = [column for column in FEATURE_COLUMNS if column in header.columns]
    if "Label" not in header.columns:
        raise ValueError(f"no Label column in {chunk.path}")
    missing_features = [column for column in FEATURE_COLUMNS if column not in header.columns]
    if missing_features:
        LOGGER.warning("%s is missing features: %s", chunk.path.name, ", ".join(missing_features))

    usecols = available + ["Label"]
    attack_parts: list[np.ndarray] = []
    attack_labels: list[np.ndarray] = []
    normal_parts: list[np.ndarray] = []
    raw_rows = 0
    unknown = 0
    missing = 0

    for frame in pd.read_csv(
        chunk.path,
        usecols=usecols,
        dtype=str,
        chunksize=read_rows,
        keep_default_na=False,
    ):
        raw_rows += len(frame)
        matrix = feature_matrix(frame[available], FEATURE_COLUMNS)

        raw_labels = frame["Label"].astype(str).str.strip()
        mapped = raw_labels.map(normalize_label)
        unknown += int(mapped.isna().sum() - raw_labels.eq("").sum() - raw_labels.eq("?").sum())
        missing += int(raw_labels.eq("").sum() + raw_labels.eq("?").sum())

        label_ids = mapped.map(lambda name: _CLASS_INDEX.get(name, -1)).to_numpy(dtype=np.int8)
        is_normal = label_ids == _CLASS_INDEX["Normal"]
        is_attack = label_ids > _CLASS_INDEX["Normal"]

        if is_attack.any():
            attack_parts.append(matrix[is_attack])
            attack_labels.append(label_ids[is_attack])
        if is_normal.any():
            normal_parts.append(matrix[is_normal])

    attack_matrix = np.vstack(attack_parts) if attack_parts else np.empty((0, len(FEATURE_COLUMNS)), np.float32)
    attack_label_ids = np.concatenate(attack_labels) if attack_labels else np.empty((0,), np.int8)
    normal_matrix = np.vstack(normal_parts) if normal_parts else np.empty((0, len(FEATURE_COLUMNS)), np.float32)

    if len(normal_matrix) > normal_cap:
        rng = random.Random(f"{chunk.path.name}:{seed}")
        keep = sorted(rng.sample(range(len(normal_matrix)), normal_cap))
        normal_matrix = normal_matrix[keep]

    features = np.vstack([normal_matrix, attack_matrix])
    labels = np.concatenate(
        [
            np.full((len(normal_matrix),), _CLASS_INDEX["Normal"], dtype=np.int8),
            attack_label_ids,
        ]
    )
    return ChunkData(
        features=features,
        labels=labels,
        raw_rows=raw_rows,
        kept_rows=len(features),
        unknown_labels=unknown,
        missing_labels=missing,
    )


def split_chunks(
    chunks: Iterable[ChunkInfo],
    *,
    test_fraction: float = 0.25,
    seed: int = 42,
    mode: str = "group",
) -> tuple[list[ChunkInfo], list[ChunkInfo]]:
    """Split chunks into train/test, stratified by attack type.

    ``mode="group"`` holds out a random subset of whole capture files.
    ``mode="temporal"`` holds out the **latest** chunks of every capture, which
    is a harder and more realistic test of generalisation over time.

    Splitting by file (not by row) prevents near-duplicate frames from the same
    capture leaking into both sides. Each attack type contributes at least one
    held-out file and at least one training file when it has two or more files.
    """
    if not 0.0 < test_fraction < 1.0:
        raise ValueError("test_fraction must be between 0 and 1")
    if mode not in {"group", "temporal"}:
        raise ValueError("mode must be 'group' or 'temporal'")

    by_base: dict[str, list[ChunkInfo]] = {}
    for chunk in chunks:
        by_base.setdefault(chunk.base, []).append(chunk)

    train: list[ChunkInfo] = []
    test: list[ChunkInfo] = []
    for position, base in enumerate(sorted(by_base)):
        group = sorted(by_base[base], key=lambda item: item.index)
        if len(group) == 1:
            train.extend(group)
            LOGGER.warning("only one chunk for %s; it goes to training", base)
            continue
        test_count = max(1, round(len(group) * test_fraction))
        test_count = min(test_count, len(group) - 1)

        if mode == "temporal":
            held_out, kept = group[-test_count:], group[:-test_count]
        else:
            rng = random.Random(f"{seed}:{base}:{position}")
            shuffled = list(group)
            rng.shuffle(shuffled)
            held_out, kept = shuffled[:test_count], shuffled[test_count:]

        test.extend(held_out)
        train.extend(kept)

    return sorted(train, key=lambda item: (item.base.lower(), item.index)), sorted(
        test, key=lambda item: (item.base.lower(), item.index)
    )


def load_chunks(
    chunks: Iterable[ChunkInfo],
    *,
    normal_cap: int,
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray, list[dict[str, object]]]:
    """Load many chunks into one matrix, returning ``(X, y, per_file_stats)``."""
    matrices: list[np.ndarray] = []
    labels: list[np.ndarray] = []
    stats: list[dict[str, object]] = []
    for chunk in chunks:
        data = read_chunk(chunk, normal_cap=normal_cap, seed=seed)
        matrices.append(data.features)
        labels.append(data.labels)
        stats.append(
            {
                "file": chunk.path.name,
                "raw_rows": data.raw_rows,
                "kept_rows": data.kept_rows,
                "unknown_labels": data.unknown_labels,
                "missing_labels": data.missing_labels,
            }
        )
        LOGGER.info(
            "loaded %-22s raw=%7d kept=%7d (attacks=%d)",
            chunk.path.name,
            data.raw_rows,
            data.kept_rows,
            int((data.labels > 0).sum()),
        )

    if not matrices:
        raise ValueError("no chunks were loaded")
    return np.vstack(matrices), np.concatenate(labels), stats


def class_counts(labels: np.ndarray) -> dict[str, int]:
    """Return ``{class_name: count}`` for an integer label array."""
    counts = np.bincount(labels, minlength=len(CLASS_NAMES))
    return {name: int(counts[index]) for index, name in enumerate(CLASS_NAMES)}
