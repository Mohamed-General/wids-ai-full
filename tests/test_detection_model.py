"""Tests for the AWID3 frame detector: loading, splitting, training, persistence."""

from __future__ import annotations

import csv
from pathlib import Path

import numpy as np
import pytest

from detection.awid import ChunkInfo, class_counts, discover_chunks, read_chunk, split_chunks
from detection.features import FEATURE_COLUMNS, alert_type_for, normalize_label
from detection.model import DetectorBundle, evaluate_detector, train_detector


def _write_chunk(path: Path, rows: list[tuple[str, str, str]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["frame.len", "wlan.fc.subtype", "Label"])
        writer.writerows(rows)
    return path


def test_label_normalisation_and_alert_mapping() -> None:
    assert normalize_label(" Normal ") == "Normal"
    assert normalize_label("Rogue_AP") == "RogueAP"
    assert normalize_label("(Re)Assoc") == "(Re)Assoc"
    assert normalize_label("") is None
    assert normalize_label("Krack") is None
    assert alert_type_for("Disas") == "auth_anomaly"
    assert alert_type_for("Normal") is None


def test_read_chunk_keeps_all_attacks_and_caps_normals(tmp_path: Path) -> None:
    rows = [("100", "8", "Normal") for _ in range(500)]
    rows += [("26", "12", "Deauth") for _ in range(7)]
    rows += [("26", "12", "?")]
    path = _write_chunk(tmp_path / "Deauth_3.csv", rows)

    chunk = discover_chunks(tmp_path)[0]
    data = read_chunk(chunk, normal_cap=50, seed=1)

    assert data.raw_rows == 508
    assert int((data.labels == 0).sum()) == 50
    assert int((data.labels == 1).sum()) == 7
    assert data.missing_labels == 1
    assert data.kept_rows == 57
    assert data.features.shape == (57, len(FEATURE_COLUMNS))


def test_reason_code_uses_sentinel_for_missing_values(tmp_path: Path) -> None:
    path = tmp_path / "Disas_1.csv"
    path.write_text(
        "frame.len,wlan.fixed.reason_code,Label\n"
        "26,7,Disas\n"
        "100,,Normal\n",
        encoding="utf-8",
    )
    data = read_chunk(discover_chunks(tmp_path)[0], normal_cap=10)
    column = data.features[:, FEATURE_COLUMNS.index("wlan.fixed.reason_code")]
    assert column.tolist() == pytest.approx([-1.0, 7.0])


def test_split_chunks_is_disjoint_and_covers_every_capture(tmp_path: Path) -> None:
    for base in ("Deauth", "Evil_Twin"):
        for index in range(8):
            _write_chunk(tmp_path / f"{base}_{index}.csv", [("100", "8", "Normal")])

    chunks = discover_chunks(tmp_path)
    train, test = split_chunks(chunks, test_fraction=0.25, seed=7)

    assert set(chunk.path for chunk in train).isdisjoint(chunk.path for chunk in test)
    assert sorted([chunk.path for chunk in train] + [chunk.path for chunk in test]) == sorted(
        chunk.path for chunk in chunks
    )
    for base in ("Deauth", "Evil_Twin"):
        assert any(chunk.base == base for chunk in train)
        assert any(chunk.base == base for chunk in test)


def test_temporal_split_holds_out_latest_chunks(tmp_path: Path) -> None:
    for index in range(8):
        _write_chunk(tmp_path / f"Deauth_{index}.csv", [("100", "8", "Normal")])

    chunks = discover_chunks(tmp_path)
    train, test = split_chunks(chunks, test_fraction=0.25, mode="temporal")

    assert sorted(chunk.index for chunk in test) == [6, 7]
    assert sorted(chunk.index for chunk in train) == [0, 1, 2, 3, 4, 5]
    with pytest.raises(ValueError):
        split_chunks(chunks, mode="random")


def test_train_evaluate_and_roundtrip(tmp_path: Path) -> None:
    rng = np.random.default_rng(0)
    normal = rng.normal(loc=0.0, scale=0.3, size=(120, 2))
    attack = rng.normal(loc=4.0, scale=0.3, size=(120, 2))
    features = np.vstack([normal, attack]).astype(np.float32)
    labels = np.concatenate([np.zeros(120, dtype=np.int8), np.ones(120, dtype=np.int8)])

    bundle = train_detector(
        features,
        labels,
        feature_names=["frame.len", "wlan.fc.subtype"],
        n_estimators=20,
        random_state=3,
        metadata={"source": "unit-test"},
    )
    metrics = evaluate_detector(bundle, features, labels)

    assert metrics["accuracy"] > 0.95
    assert metrics["per_class"]["Deauth"]["recall"] > 0.9
    assert metrics["confusion_matrix"][0][0] > 100

    class_name, confidence, alert = bundle.predict_features({"frame.len": 0.1, "wlan.fc.subtype": 0.0})
    assert class_name == "Normal"
    assert 0.0 <= confidence <= 1.0
    assert alert is None

    path = bundle.save(tmp_path / "model.joblib")
    loaded = DetectorBundle.load(path)
    assert loaded.feature_names == bundle.feature_names
    assert isinstance(loaded.predict_features({"frame.len": 4.0, "wlan.fc.subtype": 4.0})[0], str)


def test_class_counts_reports_every_class() -> None:
    counts = class_counts(np.array([0, 0, 1, 2], dtype=np.int8))
    assert counts["Normal"] == 2
    assert counts["Deauth"] == 1
    assert counts["Disas"] == 1
    assert counts["Evil_Twin"] == 0


def test_discover_rejects_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(NotADirectoryError):
        discover_chunks(tmp_path / "nope")


def test_chunk_group_comes_from_file_stem() -> None:
    chunk = ChunkInfo(path=Path("Evil_Twin_42.csv"), base="Evil_Twin", index=42)
    assert chunk.group == "Evil_Twin"
    assert chunk.attack == "Evil_Twin"
