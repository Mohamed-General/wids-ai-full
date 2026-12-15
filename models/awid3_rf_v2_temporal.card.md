# AWID3 frame detector — model card

- **Trained:** 2026-11-26T22:16:27+00:00
- **Algorithm:** Random Forest (300 trees by default), median imputation
- **Task:** 6-class frame classification: Normal, Deauth, Disas, (Re)Assoc, RogueAP, Evil_Twin
- **Features:** 16 numeric 802.11 frame fields; no MAC/BSSID/SSID,
  no frame numbers, no timestamps (see `detection/features.py`)

## Held-out results (split by capture file)

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| Normal | 0.982 | 0.999 | 0.990 | 312,000 |
| Deauth | 0.883 | 0.585 | 0.704 | 14,689 |
| Disas | 0.988 | 0.934 | 0.960 | 17,239 |
| (Re)Assoc | 0.995 | 0.999 | 0.997 | 1,226 |
| RogueAP | 1.000 | 1.000 | 1.000 | 313 |
| Evil_Twin | 0.821 | 0.988 | 0.897 | 1,254 |

- Accuracy: 0.978
- Balanced accuracy: 0.918
- Macro F1: 0.925
- Majority-class baseline accuracy: 0.900
- ROC-AUC (OVR macro): 0.9994140285218321

## Dataset

Train rows 546,450; held-out rows 346,721; 26 held-out capture files. See card for limitations.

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
