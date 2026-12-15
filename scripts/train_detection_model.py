"""Train and evaluate the AWID3 frame-level detector.

Example (PowerShell)::

    .\\.venv\\Scripts\\python.exe scripts\\train_detection_model.py --dry-run
    .\\.venv\\Scripts\\python.exe scripts\\train_detection_model.py

The script never downloads data and never fabricates rows: it reads the AWID3
CSV chunks under ``--data-dir`` and fails loudly if none are found.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

from config.logging_setup import setup_logging
from config.settings import get_settings
from detection.awid import class_counts, discover_chunks, load_chunks, split_chunks
from detection.features import FEATURE_COLUMNS
from detection.model import evaluate_detector, train_detector, write_metrics, write_model_card

LOGGER = logging.getLogger("train_detection_model")


def _capped_normal_indices(labels: np.ndarray, max_normal_ratio: float, seed: int) -> np.ndarray | None:
    """Return indices to drop so normals stay within ``max_normal_ratio`` × attacks."""
    normal = np.flatnonzero(labels == 0)
    attacks = int((labels > 0).sum())
    if attacks == 0:
        raise ValueError("training split contains no attack rows")
    limit = int(attacks * max_normal_ratio)
    if len(normal) <= limit:
        return None
    rng = np.random.default_rng(seed)
    drop = rng.choice(normal, size=len(normal) - limit, replace=False)
    return np.sort(drop)


def _drop_constant_features(
    features: np.ndarray, feature_names: list[str]
) -> tuple[np.ndarray, list[str], list[str]]:
    """Remove columns with no variance (and all-NaN columns) using training data only."""
    kept_indices: list[int] = []
    dropped: list[str] = []
    for index, name in enumerate(feature_names):
        column = features[:, index]
        finite = column[np.isfinite(column)]
        if len(finite) == 0 or float(finite.std()) == 0.0:
            dropped.append(name)
            continue
        kept_indices.append(index)
    if not kept_indices:
        raise ValueError("every feature is constant; check the input files")
    LOGGER.info("kept %d features, dropped %d constant/empty: %s", len(kept_indices), len(dropped), dropped)
    return features[:, kept_indices], [feature_names[i] for i in kept_indices], dropped


def _print_report(metrics: dict) -> None:
    print()
    print(f"{'class':<12} {'precision':>9} {'recall':>8} {'f1':>8} {'support':>10}")
    for name, values in metrics["per_class"].items():
        print(
            f"{name:<12} {values['precision']:9.3f} {values['recall']:8.3f} "
            f"{values['f1-score']:8.3f} {values['support']:10,}"
        )
    print()
    print(f"accuracy            : {metrics['accuracy']:.4f}")
    print(f"balanced accuracy   : {metrics['balanced_accuracy']:.4f}")
    print(f"macro F1            : {metrics['macro_f1']:.4f}")
    print(f"weighted F1         : {metrics['weighted_f1']:.4f}")
    print(f"majority baseline   : {metrics['majority_baseline_accuracy']:.4f}")
    print(f"ROC-AUC (OVR macro) : {metrics.get('roc_auc_ovr_macro')}")


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Train the AWID3 frame-level Random Forest detector.")
    parser.add_argument("--data-dir", default=str(settings.datasets_dir / "awid3"), help="folder with AWID3 CSV chunks")
    parser.add_argument("--out-dir", default=str(settings.models_dir), help="where to write model + metrics")
    parser.add_argument("--name", default="awid3_rf_v1", help="artifact base name")
    parser.add_argument("--force", action="store_true", help="overwrite an existing artifact with the same name")
    parser.add_argument("--trees", type=int, default=300, help="Random Forest trees")
    parser.add_argument("--test-fraction", type=float, default=0.25, help="fraction of capture files held out")
    parser.add_argument(
        "--split-mode",
        choices=("group", "temporal"),
        default="group",
        help="group = random held-out captures; temporal = latest chunks held out",
    )
    parser.add_argument("--normal-cap", type=int, default=8000, help="max normal rows kept per training file")
    parser.add_argument("--test-normal-cap", type=int, default=12000, help="max normal rows kept per test file")
    parser.add_argument("--max-normal-ratio", type=float, default=2.0, help="training normal:attack cap ratio")
    parser.add_argument("--seed", type=int, default=42, help="random seed for split/sampling/model")
    parser.add_argument("--dry-run", action="store_true", help="show the file split and exit")
    args = parser.parse_args(argv)

    setup_logging(level="INFO")
    started = time.perf_counter()

    target = Path(args.out_dir) / f"{args.name}.joblib"
    if target.exists() and not args.force:
        print(f"ERROR: {target} already exists; pass --force to overwrite it.")
        return 7

    chunks = discover_chunks(Path(args.data_dir))
    train_chunks, test_chunks = split_chunks(
        chunks, test_fraction=args.test_fraction, seed=args.seed, mode=args.split_mode
    )
    print(f"chunks: {len(chunks)}  train files: {len(train_chunks)}  held-out files: {len(test_chunks)}")
    print("held-out:", ", ".join(chunk.path.name for chunk in test_chunks))
    if args.dry_run:
        return 0

    LOGGER.info("loading training chunks (normal cap %d/file)", args.normal_cap)
    train_x, train_y, train_stats = load_chunks(train_chunks, normal_cap=args.normal_cap, seed=args.seed)
    LOGGER.info("training class counts: %s", class_counts(train_y))

    drop = _capped_normal_indices(train_y, args.max_normal_ratio, args.seed)
    if drop is not None:
        keep_mask = np.ones(len(train_y), dtype=bool)
        keep_mask[drop] = False
        train_x, train_y = train_x[keep_mask], train_y[keep_mask]
        LOGGER.info("capped training normals to ratio %.1f -> %d rows", args.max_normal_ratio, len(train_y))

    train_x, feature_names, dropped = _drop_constant_features(train_x, list(FEATURE_COLUMNS))

    LOGGER.info("loading held-out chunks (normal cap %d/file)", args.test_normal_cap)
    test_x, test_y, test_stats = load_chunks(test_chunks, normal_cap=args.test_normal_cap, seed=args.seed)
    test_x = test_x[:, [list(FEATURE_COLUMNS).index(name) for name in feature_names]]
    LOGGER.info("held-out class counts: %s", class_counts(test_y))

    bundle = train_detector(
        train_x,
        train_y,
        feature_names=feature_names,
        n_estimators=args.trees,
        random_state=args.seed,
        metadata={
            "dataset": "AWID3 CSV chunks",
            "data_dir": str(Path(args.data_dir).resolve()),
            "trees": args.trees,
            "seed": args.seed,
            "split_mode": args.split_mode,
            "max_normal_ratio": args.max_normal_ratio,
            "train_rows": int(len(train_y)),
            "test_rows": int(len(test_y)),
            "dropped_features": dropped,
            "train_class_counts": class_counts(train_y),
            "test_class_counts": class_counts(test_y),
            "held_out_files": [chunk.path.name for chunk in test_chunks],
        },
    )

    metrics = evaluate_detector(bundle, test_x, test_y)
    elapsed = time.perf_counter() - started
    metrics["elapsed_seconds"] = round(elapsed, 1)
    metrics["train_rows"] = int(len(train_y))
    metrics["features"] = feature_names
    metrics["dropped_features"] = dropped

    out_dir = Path(args.out_dir)
    model_path = bundle.save(out_dir / f"{args.name}.joblib")
    metrics_path = write_metrics(metrics, out_dir / f"{args.name}.metrics.json")
    card_path = write_model_card(
        out_dir / f"{args.name}.card.md",
        metrics=metrics,
        bundle=bundle,
        dataset_summary={
            "description": (
                f"Train rows {len(train_y):,}; held-out rows {len(test_y):,}; "
                f"{len(test_chunks)} held-out capture files. See card for limitations."
            )
        },
    )
    summary = {
        "train_files": [chunk.path.name for chunk in train_chunks],
        "test_files": [chunk.path.name for chunk in test_chunks],
        "train_stats": train_stats,
        "test_stats": test_stats,
        "metrics": str(metrics_path),
    }
    (out_dir / f"{args.name}.dataset.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )

    _print_report(metrics)
    print(f"\nmodel   : {model_path}")
    print(f"metrics : {metrics_path}")
    print(f"card    : {card_path}")
    print(f"elapsed : {elapsed/60:.1f} min")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
