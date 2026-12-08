"""
Stage 11.5 Isolated Tests — FastAPI ML Flow Inference Service & Router.
Tests valid inference, validation rejections, security limits, corrupt/missing artifacts,
artifact immutability, and FastAPI route registration without modifying cybertrace_db.
"""

import asyncio
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import pandas as pd
from fastapi import HTTPException, UploadFile

backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from app.main import app  # noqa: E402
from app.ml.feature_schema import load_feature_schema  # noqa: E402
from app.routers.ml_inference import analyze_network_flows  # noqa: E402
from app.schemas.ml_inference import FlowAnalysisResponse  # noqa: E402
from app.services.ml_inference_service import (  # noqa: E402
    MAX_FLOW_FILE_BYTES,
    MAX_FLOW_ROWS,
    TRUSTED_ARTIFACTS_DIR,
    MLArtifactError,
    MLInferenceService,
    MLInputValidationError,
)

REPO_ROOT = backend_dir.parent
TEST_SPLIT_CSV = REPO_ROOT / "datasets" / "ml_ready" / "cicids2017" / "test.csv"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_upload_file(filename: str, payload: bytes) -> UploadFile:
    return UploadFile(filename=filename, file=io.BytesIO(payload))


class TestStage115MLInference(unittest.TestCase):
    """Comprehensive verification for Stage 11.5 FastAPI ML inference integration."""

    @classmethod
    def setUpClass(cls):
        cls.schema = load_feature_schema()
        cls.feature_cols = list(cls.schema.feature_columns)
        cls.test_df = pd.read_csv(TEST_SPLIT_CSV)
        cls.sample_features_df = cls.test_df[cls.feature_cols].head(20).copy()
        cls.sample_csv_bytes = cls.sample_features_df.to_csv(index=False).encode("utf-8")

    def tearDown(self):
        MLInferenceService.clear_cache()

    def test_01_valid_flow_csv_inference_and_schema(self):
        """Valid 28-feature flow CSV produces advisory RF + OCSVM predictions and valid summary."""
        before_hashes = {
            p.name: _sha256(p) for p in TRUSTED_ARTIFACTS_DIR.iterdir() if p.is_file()
        }

        res = asyncio.run(
            analyze_network_flows(file=_make_upload_file("flows.csv", self.sample_csv_bytes))
        )
        validated = FlowAnalysisResponse(**res)

        self.assertTrue(validated.advisory_only)
        self.assertEqual(validated.feature_count, 28)
        self.assertEqual(validated.model_versions["random_forest"], "1.0.0")
        self.assertEqual(validated.model_versions["one_class_svm"], "1.0.0")
        self.assertEqual(validated.summary.total_flows_analyzed, 20)
        self.assertEqual(
            validated.summary.rf_portscan_count + validated.summary.rf_benign_count, 20
        )
        self.assertEqual(
            validated.summary.ocsvm_anomaly_count + validated.summary.ocsvm_normal_count, 20
        )
        self.assertEqual(len(validated.predictions), 20)

        for item in validated.predictions:
            self.assertIn(item.random_forest_prediction, {"BENIGN", "PortScan"})
            self.assertGreaterEqual(item.random_forest_portscan_probability, 0.0)
            self.assertLessEqual(item.random_forest_portscan_probability, 1.0)
            self.assertIn(item.one_class_svm_prediction, {"NORMAL", "ANOMALY"})
            self.assertIn("Random Forest", item.explanation)
            self.assertIn("One-Class SVM", item.explanation)

        # Verify model artifacts remain 100% immutable
        after_hashes = {
            p.name: _sha256(p) for p in TRUSTED_ARTIFACTS_DIR.iterdir() if p.is_file()
        }
        self.assertEqual(before_hashes, after_hashes)

    def test_02_empty_and_non_csv_rejection(self):
        """Empty files, header-only CSVs, and non-CSV extensions return HTTP 400."""
        for fname, payload in [
            ("flows.txt", self.sample_csv_bytes),
            ("empty.csv", b""),
            ("headers_only.csv", (",".join(self.feature_cols) + "\n").encode("utf-8")),
        ]:
            with self.assertRaises(HTTPException) as ctx:
                asyncio.run(analyze_network_flows(file=_make_upload_file(fname, payload)))
            self.assertEqual(ctx.exception.status_code, 400)

    def test_03_missing_unexpected_and_leakage_columns_rejected(self):
        """Missing features, unexpected columns, and label/target leakage return HTTP 400."""
        # Missing column
        missing_df = self.sample_features_df.drop(columns=["flow_duration"])
        # Unexpected column
        extra_df = self.sample_features_df.copy()
        extra_df["extra_col"] = 1
        # Label/target leakage
        label_df = self.test_df[self.feature_cols + ["label"]].head(5)
        target_df = self.test_df[self.feature_cols + ["target"]].head(5)

        for bad_df in (missing_df, extra_df, label_df, target_df):
            payload = bad_df.to_csv(index=False).encode("utf-8")
            with self.assertRaises(HTTPException) as ctx:
                asyncio.run(analyze_network_flows(file=_make_upload_file("bad.csv", payload)))
            self.assertEqual(ctx.exception.status_code, 400)

    def test_04_invalid_numeric_nan_and_inf_rejected(self):
        """String values, NaNs, and Inf values inside flow features return HTTP 400."""
        nan_df = self.sample_features_df.copy()
        nan_df.loc[nan_df.index[0], "flow_duration"] = float("nan")

        inf_df = self.sample_features_df.copy()
        inf_df.loc[inf_df.index[0], "flow_bytes_per_s"] = float("inf")

        str_df = self.sample_features_df.copy()
        str_df["destination_port"] = str_df["destination_port"].astype(str)
        str_df.loc[str_df.index[0], "destination_port"] = "NOT_A_PORT"

        for bad_df in (nan_df, inf_df, str_df):
            payload = bad_df.to_csv(index=False).encode("utf-8")
            with self.assertRaises(HTTPException) as ctx:
                asyncio.run(analyze_network_flows(file=_make_upload_file("bad.csv", payload)))
            self.assertEqual(ctx.exception.status_code, 400)

    def test_05_file_size_and_row_limit_enforced(self):
        """Oversized files (>5 MB) and excessive row counts (>5,000) return HTTP 413."""
        oversized = b"a," * ((MAX_FLOW_FILE_BYTES // 2) + 100)
        with self.assertRaises(HTTPException) as ctx_size:
            asyncio.run(analyze_network_flows(file=_make_upload_file("huge.csv", oversized)))
        self.assertEqual(ctx_size.exception.status_code, 413)

        # Row-limit check via direct service call with >5000 rows
        row_df = pd.concat([self.sample_features_df] * 251, ignore_index=True)  # 5,020 rows
        self.assertGreater(len(row_df), MAX_FLOW_ROWS)
        payload = row_df.to_csv(index=False).encode("utf-8")
        with self.assertRaises(MLInputValidationError) as ctx_rows:
            MLInferenceService.analyze_flow_csv("many.csv", payload)
        self.assertTrue(ctx_rows.exception.is_too_large)

    def test_06_missing_corrupt_and_schema_mismatch_artifacts(self):
        """Missing, corrupt, or schema-mismatched artifacts raise sanitized MLArtifactError."""
        # Missing directory
        with tempfile.TemporaryDirectory() as empty_dir:
            MLInferenceService.clear_cache()
            with self.assertRaises(MLArtifactError) as ctx:
                MLInferenceService.get_bundle(artifacts_dir=Path(empty_dir))
            self.assertNotIn(empty_dir, str(ctx.exception))

        # Corrupt joblib
        with tempfile.TemporaryDirectory() as corrupt_dir:
            cdir = Path(corrupt_dir)
            shutil.copytree(TRUSTED_ARTIFACTS_DIR, cdir, dirs_exist_ok=True)
            (cdir / "random_forest_v1.joblib").write_bytes(b"corrupt-bytes")
            MLInferenceService.clear_cache()
            with self.assertRaises(MLArtifactError):
                MLInferenceService.get_bundle(artifacts_dir=cdir)

        # Metadata schema mismatch
        with tempfile.TemporaryDirectory() as mismatch_dir:
            mdir = Path(mismatch_dir)
            shutil.copytree(TRUSTED_ARTIFACTS_DIR, mdir, dirs_exist_ok=True)
            meta = json.loads((mdir / "model_metadata.json").read_text(encoding="utf-8"))
            meta["feature_schema"]["feature_columns"] = ["wrong_col"]
            (mdir / "model_metadata.json").write_text(json.dumps(meta), encoding="utf-8")
            MLInferenceService.clear_cache()
            with self.assertRaises(MLArtifactError):
                MLInferenceService.get_bundle(artifacts_dir=mdir)

    def test_07_router_registered_alongside_existing_routes(self):
        """New /api/ml/flow-analysis route is registered without breaking Stages 4-10 routes."""
        paths = set(app.openapi().get("paths", {}).keys())
        self.assertIn("/api/ml/flow-analysis", paths)
        self.assertIn("/health", paths)
        self.assertIn("/api/investigations", paths)
        self.assertIn("/api/investigations/{investigation_id}/correlate-events", paths)
        self.assertIn("/api/investigations/{investigation_id}/attack-paths", paths)


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(TestStage115MLInference)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
