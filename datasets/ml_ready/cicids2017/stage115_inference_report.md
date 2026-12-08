# CyberTrace AI — Stage 11.5: FastAPI ML Inference Integration Report

## 1. Endpoint Specification
- **Method & Path:** `POST /api/ml/flow-analysis`
- **Router:** `backend/app/routers/ml_inference.py` (registered in `backend/app/main.py`)
- **Request Format:** `multipart/form-data` with field `file` (`.csv` UTF-8 file containing the `28` CICIDS2017 numerical flow features; max `5 MB`, max `5,000` rows per request).
- **Important Scope:** Dedicated strictly to CICIDS2017-compatible network flow CSVs (`BENIGN` vs. `PortScan`). Does **not** score SIEM, EDR, or SYSLOG logs, does **not** persist uploads or modify `cybertrace_db`, and does **not** perform automated blocking.

## 2. Example Response Structure
```json
{
  "advisory_only": true,
  "scope_notice": "Advisory predictions from models trained exclusively on CICIDS2017 BENIGN vs. PortScan network-flow telemetry...",
  "model_versions": {
    "random_forest": "1.0.0",
    "one_class_svm": "1.0.0"
  },
  "feature_count": 28,
  "summary": {
    "total_flows_analyzed": 20,
    "rf_portscan_count": 9,
    "rf_benign_count": 11,
    "rf_portscan_percentage": 45.0,
    "ocsvm_anomaly_count": 6,
    "ocsvm_normal_count": 14,
    "ocsvm_anomaly_percentage": 30.0
  },
  "predictions": [
    {
      "row_index": 0,
      "random_forest_prediction": "PortScan",
      "random_forest_portscan_probability": 0.999923,
      "one_class_svm_prediction": "ANOMALY",
      "one_class_svm_anomaly_score": 0.2145,
      "explanation": "Random Forest v1.0.0 predicts PortScan (PortScan probability 100.0%); One-Class SVM v1.0.0 classifies flow as ANOMALY (anomaly score 0.2145 vs frozen threshold 0.0000)."
    }
  ]
}
```

## 3. Security & Validation Safeguards
- **Trusted Artifact Loading:** Only loads fixed filenames (`random_forest_v1.joblib`, `one_class_svm_v1.joblib`, `model_metadata.json`) from `backend/app/ml/artifacts/` (`TRUSTED_ARTIFACTS_DIR`). Never accepts client-supplied artifact paths or user-uploaded `.joblib` files (preventing unsafe pickle deserialization).
- **Schema & Threshold Integrity:** Cross-validates `feature_columns`, `is_fitted_`, `classes_` indexing, and frozen One-Class SVM threshold (`0.0`) against `model_metadata.json`.
- **Strict Input Validation:** Rejects non-CSV extensions, empty/header-only files, malformed CSVs, missing/unexpected columns, `label`/`target`/`Label` leakage columns, non-numeric values, `NaN`, and `Inf` (`HTTP 400`), plus `> 5 MB` / `> 5,000` rows (`HTTP 413`). Sanitized `HTTP 503` on missing/corrupt artifacts without leaking filesystem paths or stack traces.

## 4. Limitations
- Models were trained and evaluated strictly on CICIDS2017 `BENIGN` vs. `PortScan` flows (`Stage 11.4`). Other attack types (DoS, BruteForce, Exfiltration) and Track B SIEM/EDR/SYSLOG logs are out of scope for these endpoints.
