# CyberTrace AI — Stage 11.2 Dataset Preparation & Leakage-Safe Splitting Report

## 1. Original Source Inspection
- **Source File:** `datasets/prepared/cicids2017/cicids2017_network_flows_prepared.csv`
- **Size & Hash:** `460,521` bytes | SHA-256: `89aa40c29b22c173ce7d9863ef59b0c66fa8c66efca9c81a5bdd945fba58ef0d`
- **Original Shape:** `3,000` rows × `31` columns (`30` numerical features + `Label`)
- **Label Distribution:** `BENIGN`: `1,500`, `PortScan`: `1,500` (sorted sequentially in file order: first 1,500 `BENIGN`, next 1,500 `PortScan`)
- **Anomalies Observed:**
  - `NaN` values: `0`
  - Infinite values (`inf`): `1` row (index `248`, `destination_port=5002`, `flow_duration=0`, `Label=BENIGN`) with `inf` in `flow_bytes_per_s` and `flow_packets_per_s`
  - Duplicate feature vectors: `48` redundant duplicate rows (`31` `PortScan`, `17` `BENIGN`), `0` conflicting-label feature groups
  - Constant zero-variance columns: `bwd_psh_flags`, `rst_flag_count` (both strictly `0` across all `3,000` rows)
  - Negative CICFlowMeter sentinels: `flow_iat_min` (`3` rows = `-1`), `init_win_bytes_forward` (`944` cleaned rows = `-1`), `init_win_bytes_backward` (`1,075` cleaned rows = `-1`)

## 2. Cleaning & Feature Selection Decisions
1. Normalized `Label` into `label` (`BENIGN` / `PortScan`) and binary `target` (`0` = `BENIGN`, `1` = `PortScan`).
2. Removed `1` row with `flow_duration == 0` / infinite rate calculations (`flow_bytes_per_s`, `flow_packets_per_s`).
3. Removed `48` exact duplicate feature rows (verified `0` label conflicts first).
4. Excluded constant zero-variance columns (`bwd_psh_flags`, `rst_flag_count`) and target/label columns from `X`, retaining **`28`** informative numeric flow features in `feature_columns.json`.
5. Preserved `-1` CICFlowMeter unset-TCP-window / sub-millisecond sentinels as valid numeric values.
6. Retained original `cicids2017_network_flows_prepared.csv` completely unchanged and saved full cleaned dataset to `cleaned_cicids2017_flows.csv` (`2,951` rows).

## 3. Leakage Investigation & Splitting Strategy (`SEED = 42`)
- **Leakage Hazard Found:** `PortScan` flows in CICIDS2017 occur in automated scan bursts where up to `73` flows share identical `(flow_duration, packet_lengths, IATs, flags, init_win_bytes)` across all `27` non-`destination_port` features, differing solely in `destination_port` (`1,902` unique non-port signatures across `2,951` rows). Naive random row stratification would place near-identical scan-burst siblings into both `train` and `test`.
- **Mitigation Implemented:** **Stratified Group Split** grouping by the `27` non-port flow features per class (`BENIGN`, `PortScan`), ensuring `0` exact duplicate overlap and `0` burst-signature overlap across `train`, `validation`, and `test`, plus deterministic within-split shuffling.

| Split | File | Rows | Share | `BENIGN` (`0`) | `PortScan` (`1`) |
|---|---|---:|---:|---:|---:|
| **Train** | `train.csv` | `2,063` | `69.91%` | `1,036` (`50.22%`) | `1,027` (`49.78%`) |
| **Validation** | `validation.csv` | `444` | `15.05%` | `223` (`50.23%`) | `221` (`49.77%`) |
| **Test (Held-Out)** | `test.csv` | `444` | `15.05%` | `223` (`50.23%`) | `221` (`49.77%`) |
| **Total Cleaned** | `cleaned_cicids2017_flows.csv` | `2,951` | `100.00%` | `1,482` (`50.22%`) | `1,469` (`49.78%`) |

## 4. Track B (SIEM / EDR / SYSLOG) Readiness Assessment
- **Observed Unique Records:** `140` SIEM CSV (`125` benign `SIEM-B-*` + `15` attack `SIEM-A-*`), `113` EDR JSON (`104` benign `EDR-B-*` + `9` attack `EDR-A-*`), `109` SYSLOG (`101` benign `EVT=SYSLOG-B-*` + `8` attack `EVT=SYSLOG-A-*`) = **`362` unique records (`330` benign + `32` attack)**. *(Note: `datasets/README.md` cites 44 SIEM attack rows, whereas the CSV actually contains 15 `SIEM-A-*` rows.)*
- **Scenario Diversity & Label Reliability:** **Single fixed scenario (`SEED = 20261011`)** with hardcoded IPs/hosts/users (`PC-01`, `198.51.100.45`, etc.). No explicit `Label` column exists—benign vs. attack is implicitly encoded in `event_id` prefix (`-A-` vs. `-B-`) and `severity` (`LOW` vs. `MEDIUM`/`HIGH`/`CRITICAL`), creating severe label-leakage risk.
- **Readiness Verdict:** **NOT READY FOR TRAINING.** Single-scenario synthetic logs cannot generalize to real enterprise logs. Safe multi-scenario extension (varying seeds, topologies, benign-to-attack mix, and excluding proxy columns) or LANL `cyber1` ingestion is required before training Track B.
