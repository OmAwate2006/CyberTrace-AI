# CyberTrace AI — Stage 11.3: Feature Engineering Pipeline Report

## 1. Files Created & Changed
- **Created:** `backend/app/ml/__init__.py` — Package exports for Stage 11.3 feature schema & preprocessing pipelines.
- **Created:** `backend/app/ml/feature_schema.py` — Loads `datasets/ml_ready/cicids2017/feature_columns.json` into `FeatureSchemaConfig`, validates deterministic column order, numeric dtypes, NaN/Inf absence, rejects missing/unexpected columns (`FeatureSchemaError`), and explicitly separates `(X, y_target, y_label)`.
- **Created:** `backend/app/ml/pipelines.py` — Implements `RandomForestFeaturePipeline`, `OneClassSVMFeaturePipeline`, and `signed_log1p()` using NumPy/Pandas with zero extra installed dependencies.
- **Created:** `backend/tests/test_stage11_3_feature_engineering.py` — 9-test in-memory unit test suite verifying ordering, validation, negative sentinels, finiteness, train-only fitting, shapes, and reproducibility.
- **Modified:** `datasets/README.md` — Corrected SIEM attack/benign split count in Section 4.1 from `96 benign / 44 attack` to `125 benign / 15 attack` matching `scenario_apt_style_siem.csv` (`140` total rows).

## 2. Pipeline Architecture & Feature Transformations
- **`RandomForestFeaturePipeline`:**
  - Enforces exact 28-feature schema validation and deterministic ordering (`feature_columns.json`).
  - Preserves raw numeric scales and negative `-1` sentinels unscaled (`float64`), keeping tree split thresholds directly interpretable (`destination_port`, packet counts, `init_win_bytes_*`).
- **`OneClassSVMFeaturePipeline`:**
  - Enforces exact 28-feature schema validation and deterministic ordering.
  - Applies `signed_log1p(x) = sign(x) * log1p(|x|)` to `23` skewed continuous/count flow features (`CONTINUOUS_SIGNED_LOG_FEATURES`) while leaving `5` sparse `0/1` TCP flag features (`BINARY_FLAG_FEATURES`) unlogged.
  - Applies **train-only `RobustScaler`** using `center_ = np.median(X_log, axis=0)` and `scale_ = np.where(IQR == 0.0, 1.0, IQR)` computed exclusively in `fit(train_df)`.
  - Supports deterministic JSON serialization via `to_dict()` / `from_dict()`.

## 3. Negative Sentinel Handling
Three CICFlowMeter columns in `train.csv` contain `-1` sentinel values (`flow_iat_min`: `3` rows, `init_win_bytes_forward`: `652` rows, `init_win_bytes_backward`: `740` rows) representing unset TCP windows or sub-millisecond jitter.
- Applying raw `np.log1p(x)` at `x = -1` produces `-inf` (`log(0)`), while clamping negatives to `0` erases the operational distinction between unset windows (`-1`) and zero-sized windows (`0`).
- `signed_log1p(x) = sign(x) * log1p(|x|)` maps `-1 -> -ln(2) (~ -0.6931)`, `0 -> 0.0`, and `+1024 -> +6.9324`, preserving order, differentiability on positive/negative domains, and 100% finite outputs.

## 4. Train-Only Fitting Safeguards
- Calling `transform()` before `fit()` raises `RuntimeError`.
- `OneClassSVMFeaturePipeline.transform(val_or_test)` reads only frozen `self.center_` and `self.scale_` computed during `fit(train_df)` and never mutates fitted state.
- `allow_target_columns=False` rejects any dataframe containing `label` or `target` during strict inference.

## 5. Verification & Test Results
- **Stage 11.3 Unit Tests (`backend/tests/test_stage11_3_feature_engineering.py`):** `Ran 9 tests in 0.255s — OK`.
- **Existing Rollback-Isolated Backend Tests (`test_crud_integration.py`, `test_correlation.py`, `test_attack_path.py`, `test_stage10_4c_regressions.py`):** `Ran 14 tests in 0.662s — OK`.
- **Model Artifacts:** None created (`0` `.joblib`/`.pkl`/`.onnx`/`.pt`/`.pth`/`.h5` files).
- **Database & Frontend:** Unchanged (`cybertrace_db` at `2ca72fabe684 (head)` with `0` rows across all 11 tables).

## 6. Limitations & Next Steps
- Track B (SIEM/EDR/SYSLOG) remains excluded from training until multi-scenario synthetic expansion or LANL `cyber1` download is completed.
- Stage 11.4 will fit and evaluate `RandomForestClassifier`, `OneClassSVM` (`BENIGN`-only fit), and an offline `XGBoost` benchmark using these validated preprocessing pipelines.
