"""Train, evaluate, persist and use the AWID3 frame-level detector.

The model is a Random Forest over the numeric frame features in
:mod:`detection.features`. Evaluation is reported per class because the corpus
is heavily imbalanced: accuracy alone would look excellent for a model that
never predicts an attack.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline

from detection.features import CLASS_NAMES, alert_type_for

LOGGER = logging.getLogger(__name__)


@dataclass
class DetectorBundle:
    """A trained detector plus everything needed to reproduce its inputs."""

    pipeline: Pipeline
    feature_names: list[str]
    classes: list[str] = field(default_factory=lambda: list(CLASS_NAMES))
    metadata: dict[str, Any] = field(default_factory=dict)

    def predict_matrix(self, features: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Return ``(class_ids, probabilities)`` for a 2-D feature matrix."""
        probabilities = self.pipeline.predict_proba(features)
        return self.pipeline.predict(features), probabilities

    def predict_features(self, values: dict[str, float]) -> tuple[str, float, str | None]:
        """Classify one frame given as ``{feature_name: value}``."""
        row = np.array(
            [[float(values.get(name, np.nan)) for name in self.feature_names]],
            dtype=np.float32,
        )
        class_ids, probabilities = self.predict_matrix(row)
        class_name = self.classes[int(class_ids[0])]
        confidence = float(probabilities[0][int(class_ids[0])])
        return class_name, confidence, alert_type_for(class_name)

    def save(self, path: Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)
        return path

    @classmethod
    def load(cls, path: Path) -> "DetectorBundle":
        bundle = joblib.load(Path(path))
        if not isinstance(bundle, cls):
            raise TypeError(f"unexpected artifact type: {type(bundle).__name__}")
        return bundle


def build_pipeline(*, n_estimators: int, random_state: int) -> Pipeline:
    """Create the imputation + Random Forest pipeline."""
    return Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
            (
                "forest",
                RandomForestClassifier(
                    n_estimators=n_estimators,
                    max_features="sqrt",
                    min_samples_leaf=3,
                    class_weight="balanced_subsample",
                    n_jobs=-1,
                    random_state=random_state,
                ),
            ),
        ]
    )


def train_detector(
    features: np.ndarray,
    labels: np.ndarray,
    *,
    feature_names: Sequence[str],
    n_estimators: int = 300,
    random_state: int = 42,
    metadata: dict[str, Any] | None = None,
) -> DetectorBundle:
    """Fit the detector and return a persistable bundle."""
    if len(features) != len(labels):
        raise ValueError("features and labels have different lengths")
    if len(features) == 0:
        raise ValueError("cannot train on an empty dataset")

    pipeline = build_pipeline(n_estimators=n_estimators, random_state=random_state)
    LOGGER.info("training RandomForest on %d rows x %d features", len(features), features.shape[1])
    pipeline.fit(features, labels)
    return DetectorBundle(
        pipeline=pipeline,
        feature_names=list(feature_names),
        metadata={
            "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "rows": int(len(features)),
            "features": list(feature_names),
            **(metadata or {}),
        },
    )


def evaluate_detector(
    bundle: DetectorBundle,
    features: np.ndarray,
    labels: np.ndarray,
) -> dict[str, Any]:
    """Compute per-class and aggregate metrics on a held-out set."""
    predicted, probabilities = bundle.predict_matrix(features)
    class_ids = list(range(len(CLASS_NAMES)))

    report = classification_report(
        labels,
        predicted,
        labels=class_ids,
        target_names=list(CLASS_NAMES),
        output_dict=True,
        zero_division=0,
    )
    matrix = confusion_matrix(labels, predicted, labels=class_ids).tolist()

    metrics: dict[str, Any] = {
        "rows": int(len(labels)),
        "class_counts": {
            name: int((labels == index).sum()) for index, name in enumerate(CLASS_NAMES)
        },
        "accuracy": float(accuracy_score(labels, predicted)),
        "balanced_accuracy": float(balanced_accuracy_score(labels, predicted)),
        "macro_f1": float(f1_score(labels, predicted, labels=class_ids, average="macro", zero_division=0)),
        "weighted_f1": float(
            f1_score(labels, predicted, labels=class_ids, average="weighted", zero_division=0)
        ),
        "per_class": {
            name: {
                key: float(report[name][key])
                for key in ("precision", "recall", "f1-score")
            }
            | {"support": int(report[name]["support"])}
            for name in CLASS_NAMES
        },
        "confusion_matrix": matrix,
        "class_order": list(CLASS_NAMES),
        "majority_baseline_accuracy": float(
            np.bincount(labels, minlength=len(CLASS_NAMES)).max() / len(labels)
        ),
    }

    try:
        metrics["roc_auc_ovr_macro"] = float(
            roc_auc_score(
                labels,
                probabilities,
                multi_class="ovr",
                average="macro",
                labels=class_ids,
            )
        )
    except ValueError as exc:
        metrics["roc_auc_ovr_macro"] = None
        metrics["roc_auc_note"] = str(exc)

    return metrics


def write_metrics(metrics: dict[str, Any], path: Path) -> Path:
    """Write metrics as UTF-8 JSON."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def write_model_card(
    path: Path,
    *,
    metrics: dict[str, Any],
    bundle: DetectorBundle,
    dataset_summary: dict[str, Any],
) -> Path:
    """Write a short, human-readable model card next to the artifact."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    per_class = metrics["per_class"]
    rows = "\n".join(
        f"| {name} | {values['precision']:.3f} | {values['recall']:.3f} | "
        f"{values['f1-score']:.3f} | {values['support']:,} |"
        for name, values in per_class.items()
    )
    card = f"""# AWID3 frame detector — model card

- **Trained:** {bundle.metadata.get('trained_at', 'unknown')}
- **Algorithm:** Random Forest (300 trees by default), median imputation
- **Task:** 6-class frame classification: Normal, Deauth, Disas, (Re)Assoc, RogueAP, Evil_Twin
- **Features:** {len(bundle.feature_names)} numeric 802.11 frame fields; no MAC/BSSID/SSID,
  no frame numbers, no timestamps (see `detection/features.py`)

## Held-out results (split by capture file)

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
{rows}

- Accuracy: {metrics['accuracy']:.3f}
- Balanced accuracy: {metrics['balanced_accuracy']:.3f}
- Macro F1: {metrics['macro_f1']:.3f}
- Majority-class baseline accuracy: {metrics['majority_baseline_accuracy']:.3f}
- ROC-AUC (OVR macro): {metrics.get('roc_auc_ovr_macro')}

## Dataset

{dataset_summary.get('description', 'AWID3 CSV chunks, see reports/')}

## Limitations

- Frame-level labels; a single frame is not a confirmed incident. The backend
  still aggregates alerts over time windows and the AI report must not claim
  more than the evidence shows.
- AWID3 contains no "suspicious scanning" class, so that alert type is not
  covered by this model.
- Held-out files come from the same public dataset and lab setup; performance on
  a different environment is not established.
- Split is by capture file to reduce leakage, but frames from one capture remain
  correlated.
"""
    path.write_text(card, encoding="utf-8")
    return path
