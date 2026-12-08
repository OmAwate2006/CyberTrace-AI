"""
Stage 11.3 Unit Tests — Schema Validation & Leakage-Safe Feature Pipelines.
Runs purely in memory over Stage 11.2 CSV splits without touching cybertrace_db
or training any ML models.
"""

import math
import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from app.ml import (  # noqa: E402
    BINARY_FLAG_FEATURES,
    CONTINUOUS_SIGNED_LOG_FEATURES,
    FeatureSchemaError,
    OneClassSVMFeaturePipeline,
    RandomForestFeaturePipeline,
    load_feature_schema,
    separate_features_and_target,
    signed_log1p,
)

ML_READY_DIR = backend_dir.parent / "datasets" / "ml_ready" / "cicids2017"


class TestStage113FeatureEngineering(unittest.TestCase):
    """Comprehensive verification of Stage 11.3 preprocessing pipelines."""

    @classmethod
    def setUpClass(cls):
        cls.schema = load_feature_schema()
        cls.train_df = pd.read_csv(ML_READY_DIR / "train.csv")
        cls.val_df = pd.read_csv(ML_READY_DIR / "validation.csv")
        cls.test_df = pd.read_csv(ML_READY_DIR / "test.csv")

    def test_01_correct_feature_order_on_shuffled_columns(self):
        """Pipelines must output columns in deterministic schema order even if input columns are shuffled."""
        rf_pipe = RandomForestFeaturePipeline(self.schema).fit(self.train_df)
        ocsvm_pipe = OneClassSVMFeaturePipeline(self.schema).fit(self.train_df)

        shuffled_cols = list(reversed(self.schema.feature_columns))
        shuffled_df = self.val_df[shuffled_cols + ["label", "target"]].copy()

        X_rf_orig = rf_pipe.transform(self.val_df)
        X_rf_shuf = rf_pipe.transform(shuffled_df)
        self.assertTrue(np.array_equal(X_rf_orig, X_rf_shuf))

        X_svm_orig = ocsvm_pipe.transform(self.val_df)
        X_svm_shuf = ocsvm_pipe.transform(shuffled_df)
        self.assertTrue(np.allclose(X_svm_orig, X_svm_shuf, atol=1e-12))

    def test_02_missing_feature_rejection(self):
        """Missing any required feature column must raise FeatureSchemaError."""
        rf_pipe = RandomForestFeaturePipeline(self.schema).fit(self.train_df)
        dropped = self.val_df.drop(columns=["flow_duration"])
        with self.assertRaises(FeatureSchemaError):
            rf_pipe.transform(dropped)

    def test_03_unexpected_feature_rejection(self):
        """Unexpected columns (and target columns when disallowed) must raise FeatureSchemaError."""
        rf_strict = RandomForestFeaturePipeline(self.schema, allow_target_columns=False)
        X_only_train = self.train_df[list(self.schema.feature_columns)]
        rf_strict.fit(X_only_train)

        # Target column leaked during strict inference must fail
        with self.assertRaises(FeatureSchemaError):
            rf_strict.transform(self.val_df)

        # Arbitrary extra column must fail even with allow_target_columns=True
        rf_split = RandomForestFeaturePipeline(self.schema, allow_target_columns=True).fit(self.train_df)
        extra = self.val_df.copy()
        extra["unexpected_proxy_col"] = 1.0
        with self.assertRaises(FeatureSchemaError):
            rf_split.transform(extra)

    def test_04_label_and_target_exclusion_and_separation(self):
        """Label and target columns must never appear in X and must separate cleanly."""
        self.assertNotIn("label", self.schema.feature_columns)
        self.assertNotIn("target", self.schema.feature_columns)
        self.assertNotIn("Label", self.schema.feature_columns)

        X, y_target, y_label = separate_features_and_target(self.test_df, self.schema)
        self.assertEqual(list(X.columns), list(self.schema.feature_columns))
        self.assertEqual(X.shape, (444, 28))
        self.assertEqual(set(y_target.unique()), {0, 1})
        self.assertEqual(set(y_label.unique()), {"BENIGN", "PortScan"})

    def test_05_negative_sentinel_handling(self):
        """Negative CICFlowMeter sentinels (-1) must remain distinct, finite, and never clamped to zero."""
        neg_val = np.array([-1.0, 0.0, 1.0, 1024.0])
        transformed = signed_log1p(neg_val)
        self.assertTrue(np.isfinite(transformed).all())
        self.assertAlmostEqual(transformed[0], -math.log(2.0), places=12)
        self.assertEqual(transformed[1], 0.0)
        self.assertLess(transformed[0], transformed[1])

        # RF preserves exact -1 sentinel values unscaled
        rf_pipe = RandomForestFeaturePipeline(self.schema).fit(self.train_df)
        X_rf_train = rf_pipe.transform(self.train_df)
        win_fwd_idx = self.schema.feature_columns.index("init_win_bytes_forward")
        self.assertTrue((X_rf_train[:, win_fwd_idx] == -1.0).any())

        # OCSVM preserves distinct transformed value for -1 vs 0 (does not collapse -1 to 0)
        ocsvm_pipe = OneClassSVMFeaturePipeline(self.schema).fit(self.train_df)
        sample = self.val_df.iloc[:2].copy()
        sample.loc[sample.index[0], "init_win_bytes_forward"] = -1
        sample.loc[sample.index[1], "init_win_bytes_forward"] = 0
        # Make all other columns equal so difference is strictly from -1 vs 0
        for col in self.schema.feature_columns:
            if col != "init_win_bytes_forward":
                sample.loc[sample.index[1], col] = sample.loc[sample.index[0], col]
        X_pair = ocsvm_pipe.transform(sample)
        self.assertNotAlmostEqual(X_pair[0, win_fwd_idx], X_pair[1, win_fwd_idx], places=6)

    def test_06_no_nan_or_inf_and_invalid_input_rejection(self):
        """Outputs on train/val/test must be 100% finite; NaN/Inf/string inputs must raise."""
        rf_pipe = RandomForestFeaturePipeline(self.schema).fit(self.train_df)
        ocsvm_pipe = OneClassSVMFeaturePipeline(self.schema).fit(self.train_df)

        for name, split_df in [("train", self.train_df), ("val", self.val_df), ("test", self.test_df)]:
            X_rf = rf_pipe.transform(split_df)
            X_svm = ocsvm_pipe.transform(split_df)
            self.assertTrue(np.isfinite(X_rf).all(), f"Non-finite in RF {name}")
            self.assertTrue(np.isfinite(X_svm).all(), f"Non-finite in OCSVM {name}")

        bad_nan = self.val_df.copy()
        bad_nan.loc[bad_nan.index[0], "flow_duration"] = np.nan
        with self.assertRaises(FeatureSchemaError):
            ocsvm_pipe.transform(bad_nan)

        bad_inf = self.val_df.copy()
        bad_inf.loc[bad_inf.index[0], "flow_bytes_per_s"] = np.inf
        with self.assertRaises(FeatureSchemaError):
            rf_pipe.transform(bad_inf)

        bad_str = self.val_df.copy()
        bad_str["protocol_text"] = "TCP"
        with self.assertRaises(FeatureSchemaError):
            rf_pipe.transform(bad_str)

    def test_07_train_only_fitting_and_non_refit_on_val_test(self):
        """Validation/test transforms must use frozen training statistics without refitting."""
        ocsvm_pipe = OneClassSVMFeaturePipeline(self.schema)
        with self.assertRaises(RuntimeError):
            ocsvm_pipe.transform(self.val_df)

        ocsvm_pipe.fit(self.train_df)
        center_before = ocsvm_pipe.center_.copy()
        scale_before = ocsvm_pipe.scale_.copy()
        self.assertEqual(ocsvm_pipe.n_samples_fitted_, 2063)

        # Transform extreme shifted validation data; scaler parameters must stay identical
        shifted_val = self.val_df.copy()
        shifted_val["flow_duration"] = shifted_val["flow_duration"] * 1000.0 + 999999.0
        _ = ocsvm_pipe.transform(shifted_val)
        _ = ocsvm_pipe.transform(self.test_df)

        self.assertTrue(np.array_equal(ocsvm_pipe.center_, center_before))
        self.assertTrue(np.array_equal(ocsvm_pipe.scale_, scale_before))
        self.assertEqual(ocsvm_pipe.n_samples_fitted_, 2063)

        # Verify center/scale match train statistics and NOT val/test combined statistics
        ocsvm_combined = OneClassSVMFeaturePipeline(self.schema).fit(
            pd.concat([self.train_df, shifted_val], ignore_index=True)
        )
        self.assertFalse(np.allclose(ocsvm_pipe.center_, ocsvm_combined.center_))

    def test_08_consistent_output_shapes(self):
        """All splits must produce exact (n_rows, 28) matrices."""
        rf_pipe = RandomForestFeaturePipeline(self.schema).fit(self.train_df)
        ocsvm_pipe = OneClassSVMFeaturePipeline(self.schema).fit(self.train_df)

        self.assertEqual(rf_pipe.transform(self.train_df).shape, (2063, 28))
        self.assertEqual(rf_pipe.transform(self.val_df).shape, (444, 28))
        self.assertEqual(rf_pipe.transform(self.test_df).shape, (444, 28))

        self.assertEqual(ocsvm_pipe.transform(self.train_df).shape, (2063, 28))
        self.assertEqual(ocsvm_pipe.transform(self.val_df).shape, (444, 28))
        self.assertEqual(ocsvm_pipe.transform(self.test_df).shape, (444, 28))

    def test_09_reproducibility_and_serialization(self):
        """Repeated runs and JSON serialization round-trip must yield bit-identical outputs."""
        pipe_a = OneClassSVMFeaturePipeline(self.schema).fit(self.train_df)
        pipe_b = OneClassSVMFeaturePipeline(self.schema).fit(self.train_df)
        pipe_restored = OneClassSVMFeaturePipeline.from_dict(pipe_a.to_dict(), schema=self.schema)

        X_a = pipe_a.transform(self.test_df)
        X_b = pipe_b.transform(self.test_df)
        X_r = pipe_restored.transform(self.test_df)

        self.assertTrue(np.array_equal(X_a, X_b))
        self.assertTrue(np.array_equal(X_a, X_r))

        # Partition sanity: continuous log features + binary flag features == all 28 features
        self.assertEqual(
            set(CONTINUOUS_SIGNED_LOG_FEATURES) | set(BINARY_FLAG_FEATURES),
            set(self.schema.feature_columns),
        )
        self.assertEqual(
            len(set(CONTINUOUS_SIGNED_LOG_FEATURES) & set(BINARY_FLAG_FEATURES)),
            0,
        )


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(TestStage113FeatureEngineering)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
