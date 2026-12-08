"""
Stage 11.4 Unit & Reproducibility Tests — Model Training, Artifacts, & Metrics.
Does not touch PostgreSQL cybertrace_db or modify Stage 11.2 splits.
"""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from app.ml.feature_schema import load_feature_schema, separate_features_and_target  # noqa: E402
from app.ml.train import (  # noqa: E402
    DEFAULT_ARTIFACTS_DIR,
    DEFAULT_DATASET_DIR,
    compute_binary_metrics,
    run_training_and_evaluation,
)

REPO_ROOT = backend_dir.parent
ORIG_PREPARED_CSV = (
    REPO_ROOT / "datasets" / "prepared" / "cicids2017" / "cicids2017_network_flows_prepared.csv"
)


class TestStage114TrainingAndArtifacts(unittest.TestCase):
    """Verify Stage 11.4 saved artifacts, leakage rules, metrics, and reproducibility."""

    @classmethod
    def setUpClass(cls):
        cls.schema = load_feature_schema()
        cls.train_df = pd.read_csv(DEFAULT_DATASET_DIR / "train.csv")
        cls.val_df = pd.read_csv(DEFAULT_DATASET_DIR / "validation.csv")
        cls.test_df = pd.read_csv(DEFAULT_DATASET_DIR / "test.csv")

        cls.rf_bundle = joblib.load(DEFAULT_ARTIFACTS_DIR / "random_forest_v1.joblib")
        cls.svm_bundle = joblib.load(DEFAULT_ARTIFACTS_DIR / "one_class_svm_v1.joblib")
        cls.metadata = json.loads(
            (DEFAULT_ARTIFACTS_DIR / "model_metadata.json").read_text(encoding="utf-8")
        )
        cls.eval_report = json.loads(
            (DEFAULT_ARTIFACTS_DIR / "evaluation_report.json").read_text(encoding="utf-8")
        )

    def test_01_artifact_files_exist_and_readable(self):
        """All expected artifacts exist and load cleanly without datasets stored inside."""
        expected = {
            "random_forest_v1.joblib",
            "one_class_svm_v1.joblib",
            "model_metadata.json",
            "evaluation_report.json",
        }
        present = {p.name for p in DEFAULT_ARTIFACTS_DIR.iterdir() if p.is_file()}
        self.assertTrue(expected.issubset(present))
        self.assertFalse(any(p.suffix.lower() == ".csv" for p in DEFAULT_ARTIFACTS_DIR.iterdir()))

    def test_02_training_row_counts_and_ocsvm_benign_only_fit(self):
        """RF trains on 2,063 rows; OCSVM and its scaler fit strictly on 1,036 BENIGN train rows."""
        self.assertEqual(self.rf_bundle["pipeline"].n_samples_fitted_, 2063)
        self.assertEqual(self.svm_bundle["pipeline"].n_samples_fitted_, 1036)
        self.assertEqual(self.metadata["training_record_counts"]["random_forest_train_rows"], 2063)
        self.assertEqual(
            self.metadata["training_record_counts"]["one_class_svm_train_benign_rows"], 1036
        )
        self.assertLessEqual(len(self.svm_bundle["model"].support_vectors_), 1036)

    def test_03_dataset_hashes_preserved_and_schema_matches(self):
        """Original CICIDS2017 CSV and Stage 11.2 split hashes must remain exact."""
        orig_sha = hashlib.sha256(ORIG_PREPARED_CSV.read_bytes()).hexdigest()
        self.assertEqual(
            orig_sha, "89aa40c29b22c173ce7d9863ef59b0c66fa8c66efca9c81a5bdd945fba58ef0d"
        )
        for key, fname in [
            ("train_csv", "train.csv"),
            ("validation_csv", "validation.csv"),
            ("test_csv", "test.csv"),
            ("feature_columns_json", "feature_columns.json"),
        ]:
            actual_sha = hashlib.sha256((DEFAULT_DATASET_DIR / fname).read_bytes()).hexdigest()
            self.assertEqual(self.metadata["dataset_hashes"][key], actual_sha)

        self.assertEqual(self.rf_bundle["feature_columns"], list(self.schema.feature_columns))
        self.assertEqual(self.svm_bundle["feature_columns"], list(self.schema.feature_columns))

    def test_04_predictions_valid_finite_and_metrics_accurate(self):
        """Saved models emit valid {0,1} predictions, finite scores, and exact reported test metrics."""
        X_test_df, y_test_s, _ = separate_features_and_target(self.test_df, self.schema)
        y_test = y_test_s.to_numpy(dtype=np.int64)

        # Random Forest check
        X_test_rf = self.rf_bundle["pipeline"].transform(X_test_df)
        rf_prob = self.rf_bundle["model"].predict_proba(X_test_rf)[:, 1]
        rf_pred = (rf_prob >= self.rf_bundle["decision_threshold"]).astype(np.int64)
        self.assertTrue(np.isfinite(rf_prob).all())
        self.assertTrue(set(np.unique(rf_pred)).issubset({0, 1}))
        rf_m = compute_binary_metrics(y_test, rf_pred, rf_prob)
        self.assertEqual(rf_m, self.eval_report["random_forest"]["test_metrics"])

        # One-Class SVM check
        X_test_svm = self.svm_bundle["pipeline"].transform(X_test_df)
        svm_scores = -self.svm_bundle["model"].decision_function(X_test_svm)
        svm_pred = (svm_scores >= self.svm_bundle["anomaly_threshold"]).astype(np.int64)
        self.assertTrue(np.isfinite(svm_scores).all())
        self.assertTrue(set(np.unique(svm_pred)).issubset({0, 1}))
        svm_m = compute_binary_metrics(y_test, svm_pred, svm_scores)
        self.assertEqual(svm_m, self.eval_report["one_class_svm"]["test_metrics"])

    def test_05_reproducibility_with_fixed_seed(self):
        """Re-running training with seed=42 in an isolated temp dir produces identical metrics."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            rerun_report = run_training_and_evaluation(
                dataset_dir=DEFAULT_DATASET_DIR,
                artifacts_dir=Path(tmp_dir),
                seed=42,
            )
            self.assertEqual(
                rerun_report["random_forest"]["test_metrics"],
                self.eval_report["random_forest"]["test_metrics"],
            )
            self.assertEqual(
                rerun_report["one_class_svm"]["test_metrics"],
                self.eval_report["one_class_svm"]["test_metrics"],
            )
            self.assertEqual(
                rerun_report["one_class_svm"]["validation_selected_threshold"],
                self.eval_report["one_class_svm"]["validation_selected_threshold"],
            )


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(TestStage114TrainingAndArtifacts)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
