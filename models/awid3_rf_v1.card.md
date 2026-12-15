# AWID3 frame detector — model card

- **Trained:** 2026-11-26T22:09:31+00:00
- **Algorithm:** Random Forest (300 trees by default), median imputation
- **Task:** 6-class frame classification: Normal, Deauth, Disas, (Re)Assoc, RogueAP, Evil_Twin
- **Features:** 15 numeric 802.11 frame fields; no MAC/BSSID/SSID,
  no frame numbers, no timestamps (see `detection/features.py`)

## Held-out results (split by capture file)

| Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|
| Normal | 1.000 | 1.000 | 1.000 | 303,638 |
| Deauth | 0.998 | 0.987 | 0.992 | 5,768 |
| Disas | 0.995 | 1.000 | 0.997 | 17,404 |
| (Re)Assoc | 0.998 | 0.998 | 0.998 | 1,191 |
| RogueAP | 1.000 | 1.000 | 1.000 | 424 |
| Evil_Twin | 0.998 | 0.998 | 0.998 | 30,845 |

- Accuracy: 0.999
- Balanced accuracy: 0.997
- Macro F1: 0.998
- Majority-class baseline accuracy: 0.845
- ROC-AUC (OVR macro): 0.9999905023546569

## Dataset

Train rows 483,717; held-out rows 359,270; 26 held-out capture files. See card for limitations.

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
