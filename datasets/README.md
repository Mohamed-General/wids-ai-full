# Datasets

## Local lab capture corpus (planned; hardware ready)

The long-term primary data is captured on the lab hardware: Kali + ALFA
AWUS036AXM in monitor mode, with the ESP32 Marauder generating controlled
attacks. Frames are real 802.11 captures, not synthetic rows. **This corpus has
not been ingested yet**, so no metric in this repository depends on it.

```
D:\wids-ai-data\pcaps\lab-YYYYMMDD\
  <scenario>_ch<channel>_run<nn>.pcapng
  <scenario>_ch<channel>_run<nn>.json    # label + scenario metadata
```

Rules: one scenario per capture, ESP32 off for baselines, SHA-256 recorded in
the sidecar, and train/test splits made by capture session (never by random
rows). The full protocol, sidecar schema and scenario matrix are in
[`../docs/PLAN.md`](../docs/PLAN.md).

## AWID2 / AWID3 (University of the Aegean; AWID3 is the Phase 4 corpus)

- Home: <https://icsdweb.aegean.gr/awid/>
- AWID2: <https://icsdweb.aegean.gr/awid/awid2>
- AWID3: <https://icsdweb.aegean.gr/awid/awid3>
- Access: <https://icsdweb.aegean.gr/awid/download> — requires an institutional
  e-mail, e-mail confirmation and per-dataset approval. There are no direct links.

### Citation

> C. Kolias, G. Kambourakis, A. Stavrou, S. Gritzalis, "Intrusion Detection in
> 802.11 Networks: Empirical Evaluation of Threats and a Public Dataset",
> IEEE Communications Surveys & Tutorials, 18(1), 2016.

> E. Chatzoglou, G. Kambourakis, C. Kolias, "Empirical Evaluation of Attacks
> Against IEEE 802.11 Enterprise Networks: The AWID3 Dataset", IEEE Access, 9,
> 2021.

### Terms of use

The dataset is published for research. It must not be redistributed, and it must
not be used to attack networks. This repository stores **no** AWID rows; the CSV
files stay on the operator's machine under `WIDS_DATA_DIR`.

## Actual AWID3 subset on this machine (2026-11-26)

```
D:\wids-ai-data\datasets\awid3\
├── Deauth_21.csv .. Deauth_32.csv
├── Disas_28.csv .. Disas_40.csv
├── (Re)Assoc_22.csv .. (Re)Assoc_36.csv
├── RogueAP_23.csv .. RogueAP_39.csv
└── Evil_Twin_28.csv .. Evil_Twin_75.csv
```

105 files / 6.36 GB; every file contains labelled attack rows. Verified attack
totals: (Re)Assoc 5,502; Disas 75,131; Rogue_AP 1,310; Evil_Twin 104,827;
Deauth 30,101 (paper: 38,942 — three short chunks account for the gap). The
per-file map is `D:\wids-ai-data\reports\chunk_map.json`.

## Expected local layout

```
D:\wids-ai-data\
├── pcaps\lab-YYYYMMDD\        # local corpus (primary)
│   ├── *.pcapng
│   └── *.json                 # sidecar label/metadata
└── datasets\                  # AWID benchmark (Phase 4 corpus)
    └── awid3\
        ├── Deauth_*.csv
        ├── Disas_*.csv
        ├── (Re)Assoc_*.csv
        ├── RogueAP_*.csv
        └── Evil_Twin_*.csv
```

AWID2 ships 155 attributes per record, with `?` for non-applicable fields. The
larger `-F-` variants are deliberately not used at first: they are multi-GB and
this host has ~20 GB free on C:.

## Data-integrity rules applied by the pipeline

1. **No synthetic training data.** Local rows come from real captures; if a
   capture or its sidecar is absent, the pipeline stops with a clear error
   instead of fabricating rows.
2. **No leakage.** Packet identifiers, timestamps and capture-file metadata are
   excluded from model features. AWID3 chunks are split by capture file
   (temporal or grouped), never by random rows; the official AWID2 `Trn`/`Tst`
   split is preserved when AWID2 is used.
3. **Provenance.** Every ingest records file name, size, SHA-256, row count,
   label distribution and the dataset version used.
4. **Class honesty.** Only labels that actually exist in the supplied AWID subset
   are trained and reported. AWID2 is WEP/SOHO-oriented and may not contain evil
   twin, rogue AP or scanning classes; this will be verified from the real label
   distribution in Phase 3 and documented, not assumed.
