"""Tests for the read-only dataset inspector.

The fixture is a hand-written 9-row file that mimics the AWID3 CSV shape
(``code, features, label, split`` with a JSON payload). It exists only to test
parsing logic and is never used for training or reported as a result.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from detection.dataset_inspector import format_report, inspect_csv

FIXTURE = Path(__file__).parent / "fixtures" / "awid3_like_sample.csv"


def test_inspect_reports_schema_labels_and_quality() -> None:
    report = inspect_csv(FIXTURE)

    assert report.rows == 9
    assert report.columns == 4
    assert report.label_column == "label"
    assert report.label_counts["normal"] == 4
    assert report.label_counts["Deauth"] == 1
    assert sum(report.label_counts.values()) == 9
    assert report.duplicate_rows == 1
    assert report.question_mark_cells == 1
    assert report.structured_columns.get("features") == "json_object"
    assert len(report.sha256) == 64


def test_inspect_can_skip_duplicate_check() -> None:
    report = inspect_csv(FIXTURE, check_duplicates=False)
    assert report.duplicate_check is False
    assert report.duplicate_rows == 0


def test_inspect_respects_max_rows() -> None:
    report = inspect_csv(FIXTURE, max_rows=3, chunk_size=2)
    assert report.rows == 3


def test_format_report_contains_distribution() -> None:
    text = format_report(inspect_csv(FIXTURE))
    assert "Label distribution" in text
    assert "Deauth" in text
    assert "SHA-256" in text


def test_missing_file_raises() -> None:
    with pytest.raises(FileNotFoundError):
        inspect_csv(FIXTURE.parent / "does-not-exist.csv")


def test_empty_file_raises(tmp_path: Path) -> None:
    empty = tmp_path / "empty.csv"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(ValueError):
        inspect_csv(empty)
