# Models

Trained artifacts are written here by `scripts/train_detection_model.py`.
Binary model files (`*.joblib`) are git-ignored; metrics, model cards and
dataset manifests are small and kept next to the model for traceability.

## Current artifacts

```
awid3_rf_v1.joblib             # RandomForest pipeline (median imputer + forest)
awid3_rf_v1.metrics.json       # per-class metrics, confusion matrix, split info
awid3_rf_v1.card.md            # human-readable model card
awid3_rf_v1.dataset.json       # exact train/test file lists + per-file row stats

awid3_rf_v1_temporal.*         # selected model: same pipeline, temporal split
awid3_rf_v2_temporal.*         # experiment: + wlan.fixed.reason_code (16 features)
```

**Selected artifact: `awid3_rf_v1_temporal`** (15 features, 59.1 MB). It is the
honest baseline: the latest quarter of every attack is held out, so scores
describe forward generalisation rather than near-duplicate frames. On that
split it reaches accuracy 0.978, balanced accuracy 0.914 and macro F1 0.927,
against a 0.900 majority-class baseline.

`awid3_rf_v2_temporal` adds `wlan.fixed.reason_code` with a `-1` “field absent”
sentinel (16 features). It did **not** improve the temporal result: Deauth recall
0.585 vs 0.583, macro F1 0.925 vs 0.927, Evil_Twin precision 0.821 vs 0.863. It
is kept as a recorded experiment, not as the default.

The `awid3_rf_v1` group-split numbers (accuracy 0.999) are **not** the headline:
random file selection lets the model see near-duplicate frames from the same
capture, so they overstate field performance.

## Naming

`<dataset>_<algorithm>_v<version>` — the version is also stored inside the
artifact metadata (training time, row counts, feature list, held-out files).

Every artifact records:

- the ordered feature list (frozen; inference rejects a different column set),
- the seed, tree count and split mode,
- the exact held-out capture files,
- metrics computed by `detection/model.py: evaluate_detector`, never typed by hand.

## Split rules

Two modes are supported, both splitting **by capture file** so near-duplicate
frames cannot appear in train and test at the same time:

- `group` (default): a random quarter of each attack's files is held out.
- `temporal`: the **latest** quarter of each attack's files is held out. This is
  the harder test, because the model must generalise forward in time.

## Limits

- Frame-level labels: one frame is evidence, not a confirmed incident. The
  backend aggregates frames into time windows and the AI report must stay
  inside the evidence.
- AWID3 has no "suspicious scanning" class; that alert type is not covered by
  this model.
- Held-out files still come from the same public dataset and lab setup.
  Performance on other environments is unproven.
