"""
CyberTrace AI — Stage 11.4 Model Training & Offline Evaluation Pipeline.

Trains two complementary CICIDS2017 Track A models with strict leakage prevention:
  Model A: RandomForestClassifier (supervised binary BENIGN=0 vs PortScan=1)
  Model B: OneClassSVM (unsupervised anomaly detector fit ONLY on BENIGN train rows)

Usage (from project root):
    backend\\.venv\\Scripts\\python.exe backend\\app\\ml\\train.py
"""

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.svm import OneClassSVM

# Support direct script execution as well as module import
_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.ml.feature_schema import (  # noqa: E402
    FeatureSchemaConfig,
    load_feature_schema,
    separate_features_and_target,
)
from app.ml.pipelines import (  # noqa: E402
    OneClassSVMFeaturePipeline,
    RandomForestFeaturePipeline,
)

REPO_ROOT = _BACKEND_DIR.parent
DEFAULT_DATASET_DIR = REPO_ROOT / "datasets" / "ml_ready" / "cicids2017"
DEFAULT_ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"
RANDOM_SEED = 42
MODEL_VERSION = "1.0.0"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_binary_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    """
    Compute classification metrics with explicit confusion matrix definitions:
    TP = PortScan (1) correctly detected, FP = BENIGN (0) flagged as 1,
    FN = PortScan (1) missed, TN = BENIGN (0) correctly classified as 0.
    """
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    metrics: Dict[str, Any] = {
        "samples": int(len(y_true)),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "fpr": round(fpr, 6),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "roc_auc": None,
        "pr_auc": None,
    }
    if y_score is not None and len(np.unique(y_true)) == 2:
        metrics["roc_auc"] = round(float(roc_auc_score(y_true, y_score)), 6)
        metrics["pr_auc"] = round(float(average_precision_score(y_true, y_score)), 6)
    return metrics


def _select_rf_on_validation(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    seed: int = RANDOM_SEED,
) -> Tuple[RandomForestClassifier, Dict[str, Any], List[Dict[str, Any]]]:
    """Select among bounded regularized Random Forest configs using validation data only."""
    candidates = [
        {"n_estimators": 150, "max_depth": 10, "min_samples_leaf": 5},
        {"n_estimators": 150, "max_depth": 12, "min_samples_leaf": 3},
        {"n_estimators": 200, "max_depth": 14, "min_samples_leaf": 2},
    ]
    trials: List[Dict[str, Any]] = []
    best_model: Optional[RandomForestClassifier] = None
    best_cfg: Dict[str, Any] = {}
    best_key = (-1.0, -1.0)  # (val_f1, -val_fpr)

    for cfg in candidates:
        clf = RandomForestClassifier(
            n_estimators=cfg["n_estimators"],
            max_depth=cfg["max_depth"],
            min_samples_leaf=cfg["min_samples_leaf"],
            random_state=seed,
            n_jobs=-1,
        )
        clf.fit(X_train, y_train)
        val_prob = clf.predict_proba(X_val)[:, 1]
        val_pred = (val_prob >= 0.5).astype(np.int64)
        m = compute_binary_metrics(y_val, val_pred, val_prob)
        trials.append({"config": cfg, "validation_metrics": m})

        key = (m["f1_score"], -m["fpr"])
        if key > best_key:
            best_key = key
            best_model = clf
            best_cfg = cfg

    assert best_model is not None
    return best_model, best_cfg, trials


def _select_ocsvm_on_validation(
    X_train_benign: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
) -> Tuple[OneClassSVM, Dict[str, Any], float, List[Dict[str, Any]]]:
    """
    Fit One-Class SVM strictly on BENIGN training rows and select (nu, gamma, threshold)
    using validation data only (maximizing F1 subject to validation FPR <= 0.05 when achievable).
    """
    candidates = [
        {"kernel": "rbf", "nu": 0.02, "gamma": "scale"},
        {"kernel": "rbf", "nu": 0.05, "gamma": "scale"},
        {"kernel": "rbf", "nu": 0.02, "gamma": 0.05},
        {"kernel": "rbf", "nu": 0.05, "gamma": 0.05},
    ]
    trials: List[Dict[str, Any]] = []
    best_tuple = None
    best_rank = (-1, -1.0, -1.0)  # (meets_fpr_budget, val_f1, -val_fpr)

    for cfg in candidates:
        ocsvm = OneClassSVM(kernel=cfg["kernel"], nu=cfg["nu"], gamma=cfg["gamma"])
        ocsvm.fit(X_train_benign)

        # Higher anomaly_score = stronger anomaly (PortScan=1)
        val_scores = -ocsvm.decision_function(X_val)

        # Evaluate default threshold 0.0 plus validation score quantiles
        cand_thresholds = sorted(
            set([0.0] + [float(q) for q in np.quantile(val_scores, np.linspace(0.20, 0.85, 14))])
        )
        local_best_thr = 0.0
        local_best_m: Optional[Dict[str, Any]] = None
        local_best_rank = (-1, -1.0, -1.0)

        for thr in cand_thresholds:
            pred = (val_scores >= thr).astype(np.int64)
            m = compute_binary_metrics(y_val, pred, val_scores)
            meets_budget = 1 if m["fpr"] <= 0.05 else 0
            r = (meets_budget, m["f1_score"], -m["fpr"])
            if r > local_best_rank:
                local_best_rank = r
                local_best_thr = float(thr)
                local_best_m = m

        assert local_best_m is not None
        trials.append(
            {
                "config": cfg,
                "selected_threshold": round(local_best_thr, 6),
                "validation_metrics": local_best_m,
            }
        )
        if local_best_rank > best_rank:
            best_rank = local_best_rank
            best_tuple = (ocsvm, cfg, local_best_thr)

    assert best_tuple is not None
    return best_tuple[0], best_tuple[1], best_tuple[2], trials


def run_training_and_evaluation(
    dataset_dir: Path = DEFAULT_DATASET_DIR,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    seed: int = RANDOM_SEED,
) -> Dict[str, Any]:
    """Execute full leak-free training, validation tuning, final test evaluation, and artifact export."""
    schema_path = dataset_dir / "feature_columns.json"
    train_path = dataset_dir / "train.csv"
    val_path = dataset_dir / "validation.csv"
    test_path = dataset_dir / "test.csv"

    schema: FeatureSchemaConfig = load_feature_schema(schema_path)
    train_df = pd.read_csv(train_path)
    val_df = pd.read_csv(val_path)
    test_df = pd.read_csv(test_path)

    # Separate X and y explicitly; test_df is held out until final frozen evaluation
    X_train_df, y_train_s, _ = separate_features_and_target(train_df, schema)
    X_val_df, y_val_s, _ = separate_features_and_target(val_df, schema)
    X_test_df, y_test_s, _ = separate_features_and_target(test_df, schema)

    y_train = y_train_s.to_numpy(dtype=np.int64)
    y_val = y_val_s.to_numpy(dtype=np.int64)
    y_test = y_test_s.to_numpy(dtype=np.int64)

    # ── Model A: Random Forest (fit on full train.csv = 2,063 rows) ─────────
    rf_pipe = RandomForestFeaturePipeline(schema, allow_target_columns=False).fit(X_train_df)
    X_train_rf = rf_pipe.transform(X_train_df)
    X_val_rf = rf_pipe.transform(X_val_df)

    rf_model, rf_cfg, rf_trials = _select_rf_on_validation(
        X_train_rf, y_train, X_val_rf, y_val, seed=seed
    )

    rf_train_prob = rf_model.predict_proba(X_train_rf)[:, 1]
    rf_train_metrics = compute_binary_metrics(
        y_train, (rf_train_prob >= 0.5).astype(np.int64), rf_train_prob
    )
    rf_val_prob = rf_model.predict_proba(X_val_rf)[:, 1]
    rf_val_metrics = compute_binary_metrics(
        y_val, (rf_val_prob >= 0.5).astype(np.int64), rf_val_prob
    )

    # ── Model B: One-Class SVM (fit STRICTLY on BENIGN train rows = 1,036) ──
    train_benign_mask = y_train == 0
    X_train_benign_df = X_train_df.loc[train_benign_mask].reset_index(drop=True)
    if len(X_train_benign_df) == 0:
        raise ValueError("No BENIGN rows found in training split for One-Class SVM.")

    ocsvm_pipe = OneClassSVMFeaturePipeline(schema, allow_target_columns=False).fit(
        X_train_benign_df
    )
    X_train_benign_svm = ocsvm_pipe.transform(X_train_benign_df)
    X_train_all_svm = ocsvm_pipe.transform(X_train_df)
    X_val_svm = ocsvm_pipe.transform(X_val_df)

    ocsvm_model, ocsvm_cfg, ocsvm_threshold, ocsvm_trials = _select_ocsvm_on_validation(
        X_train_benign_svm, X_val_svm, y_val
    )

    svm_train_scores = -ocsvm_model.decision_function(X_train_all_svm)
    svm_train_metrics = compute_binary_metrics(
        y_train, (svm_train_scores >= ocsvm_threshold).astype(np.int64), svm_train_scores
    )
    svm_val_scores = -ocsvm_model.decision_function(X_val_svm)
    svm_val_metrics = compute_binary_metrics(
        y_val, (svm_val_scores >= ocsvm_threshold).astype(np.int64), svm_val_scores
    )

    # ── Final Held-Out Test Evaluation (executed ONCE on frozen models) ─────
    X_test_rf = rf_pipe.transform(X_test_df)
    rf_test_prob = rf_model.predict_proba(X_test_rf)[:, 1]
    rf_test_pred = (rf_test_prob >= 0.5).astype(np.int64)
    rf_test_metrics = compute_binary_metrics(y_test, rf_test_pred, rf_test_prob)

    X_test_svm = ocsvm_pipe.transform(X_test_df)
    svm_test_scores = -ocsvm_model.decision_function(X_test_svm)
    svm_test_pred = (svm_test_scores >= ocsvm_threshold).astype(np.int64)
    svm_test_metrics = compute_binary_metrics(y_test, svm_test_pred, svm_test_scores)

    # Statistical feature importances (not causal explanations)
    importances = sorted(
        [
            {"feature": feat, "importance": round(float(imp), 6)}
            for feat, imp in zip(schema.feature_columns, rf_model.feature_importances_)
        ],
        key=lambda d: d["importance"],
        reverse=True,
    )

    # ── Save Versioned Artifacts ────────────────────────────────────────────
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    rf_artifact_path = artifacts_dir / "random_forest_v1.joblib"
    ocsvm_artifact_path = artifacts_dir / "one_class_svm_v1.joblib"
    metadata_path = artifacts_dir / "model_metadata.json"
    eval_report_path = artifacts_dir / "evaluation_report.json"

    joblib.dump(
        {
            "model_name": "RandomForestClassifier",
            "model_version": MODEL_VERSION,
            "feature_columns": list(schema.feature_columns),
            "label_mapping": schema.label_mapping,
            "decision_threshold": 0.5,
            "pipeline": rf_pipe,
            "model": rf_model,
        },
        rf_artifact_path,
    )

    joblib.dump(
        {
            "model_name": "OneClassSVM",
            "model_version": MODEL_VERSION,
            "feature_columns": list(schema.feature_columns),
            "label_mapping": schema.label_mapping,
            "anomaly_threshold": float(ocsvm_threshold),
            "pipeline": ocsvm_pipe,
            "model": ocsvm_model,
        },
        ocsvm_artifact_path,
    )

    dataset_hashes = {
        "train_csv": _sha256_file(train_path),
        "validation_csv": _sha256_file(val_path),
        "test_csv": _sha256_file(test_path),
        "feature_columns_json": _sha256_file(schema_path),
    }

    metadata = {
        "stage": "11.4",
        "model_version": MODEL_VERSION,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "random_seed": seed,
        "feature_schema": {
            "feature_count": len(schema.feature_columns),
            "feature_columns": list(schema.feature_columns),
            "target_column": schema.target_column,
            "label_column": schema.label_column,
            "label_mapping": schema.label_mapping,
        },
        "dataset_hashes": dataset_hashes,
        "training_record_counts": {
            "random_forest_train_rows": int(len(X_train_df)),
            "one_class_svm_train_benign_rows": int(len(X_train_benign_df)),
            "validation_rows": int(len(X_val_df)),
            "test_rows": int(len(X_test_df)),
        },
        "models": {
            "random_forest": {
                "artifact_filename": rf_artifact_path.name,
                "artifact_sha256": _sha256_file(rf_artifact_path),
                "hyperparameters": {**rf_cfg, "random_state": seed},
                "decision_threshold": 0.5,
            },
            "one_class_svm": {
                "artifact_filename": ocsvm_artifact_path.name,
                "artifact_sha256": _sha256_file(ocsvm_artifact_path),
                "hyperparameters": ocsvm_cfg,
                "validation_selected_threshold": round(float(ocsvm_threshold), 6),
                "threshold_selection_policy": (
                    "Maximized validation F1 subject to validation FPR <= 0.05 "
                    "on frozen BENIGN-only training pipeline."
                ),
                "preprocessor_state": ocsvm_pipe.to_dict(),
            },
        },
        "security_note": "Load artifacts strictly from trusted local application artifact directory; never load arbitrary user-supplied paths.",
    }
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    evaluation_report = {
        "stage": "11.4",
        "generated_at": metadata["trained_at"],
        "random_seed": seed,
        "confusion_matrix_definition": {
            "TP": "PortScan (1) correctly detected as PortScan",
            "FP": "BENIGN (0) incorrectly flagged as PortScan",
            "FN": "PortScan (1) missed (predicted BENIGN)",
            "TN": "BENIGN (0) correctly classified as BENIGN",
        },
        "random_forest": {
            "config": {**rf_cfg, "random_state": seed},
            "validation_trials": rf_trials,
            "train_metrics": rf_train_metrics,
            "validation_metrics": rf_val_metrics,
            "test_metrics": rf_test_metrics,
            "top_10_feature_importances": importances[:10],
        },
        "one_class_svm": {
            "config": ocsvm_cfg,
            "validation_selected_threshold": round(float(ocsvm_threshold), 6),
            "validation_trials": ocsvm_trials,
            "train_metrics_all_train": svm_train_metrics,
            "validation_metrics": svm_val_metrics,
            "test_metrics": svm_test_metrics,
        },
    }
    eval_report_path.write_text(json.dumps(evaluation_report, indent=2), encoding="utf-8")
    return evaluation_report


def main() -> None:
    report = run_training_and_evaluation()
    summary = {
        "random_forest_val": report["random_forest"]["validation_metrics"],
        "random_forest_test": report["random_forest"]["test_metrics"],
        "one_class_svm_val": report["one_class_svm"]["validation_metrics"],
        "one_class_svm_test": report["one_class_svm"]["test_metrics"],
        "one_class_svm_threshold": report["one_class_svm"]["validation_selected_threshold"],
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
