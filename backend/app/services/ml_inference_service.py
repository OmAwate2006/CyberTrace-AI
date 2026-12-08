"""
Trusted ML Flow Inference Service for CyberTrace AI (Stage 11.5).

Security Model:
- Joblib artifacts use Python pickle deserialization and can execute arbitrary code
  if loaded from untrusted locations. Therefore, this service loads ONLY fixed,
  trusted filenames from `backend/app/ml/artifacts/` and NEVER accepts model paths
  or joblib files from API callers.
- Inference is strictly advisory, stateless (no PostgreSQL writes, no file persistence),
  and dedicated exclusively to CICIDS2017-compatible 28-feature network flow CSVs.
"""

import io
import json
import logging
import math
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

from app.ml.feature_schema import (
    FeatureSchemaConfig,
    FeatureSchemaError,
    load_feature_schema,
    validate_feature_dataframe,
)

logger = logging.getLogger(__name__)

TRUSTED_ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "ml" / "artifacts"
RF_ARTIFACT_FILENAME = "random_forest_v1.joblib"
OCSVM_ARTIFACT_FILENAME = "one_class_svm_v1.joblib"
METADATA_FILENAME = "model_metadata.json"

MAX_FLOW_FILE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_FLOW_ROWS = 5000


class MLArtifactError(RuntimeError):
    """Raised when trusted ML artifacts are missing, corrupt, or schema-incompatible."""


class MLInputValidationError(ValueError):
    """Raised when uploaded flow CSV violates size, row-limit, format, or feature rules."""

    def __init__(self, message: str, *, is_too_large: bool = False) -> None:
        super().__init__(message)
        self.is_too_large = is_too_large


@dataclass(frozen=True)
class LoadedMLBundle:
    """Immutable in-memory container for validated Stage 11.4 model artifacts."""

    schema: FeatureSchemaConfig
    rf_model: Any
    rf_pipeline: Any
    rf_version: str
    rf_threshold: float
    rf_portscan_class_index: int
    ocsvm_model: Any
    ocsvm_pipeline: Any
    ocsvm_version: str
    ocsvm_threshold: float


class MLInferenceService:
    """Thread-safe singleton service managing trusted ML artifacts and flow inference."""

    _lock = threading.Lock()
    _cached_bundle: Optional[LoadedMLBundle] = None
    _cached_dir: Optional[Path] = None

    @classmethod
    def clear_cache(cls) -> None:
        """Reset cached bundle (for isolated unit testing only)."""
        with cls._lock:
            cls._cached_bundle = None
            cls._cached_dir = None

    @classmethod
    def _load_and_validate_bundle(cls, artifacts_dir: Path) -> LoadedMLBundle:
        """Load and cross-validate trusted artifacts from fixed local directory."""
        resolved_dir = artifacts_dir.resolve()
        metadata_path = resolved_dir / METADATA_FILENAME
        rf_path = resolved_dir / RF_ARTIFACT_FILENAME
        ocsvm_path = resolved_dir / OCSVM_ARTIFACT_FILENAME

        for req_path in (metadata_path, rf_path, ocsvm_path):
            if not req_path.is_file():
                raise MLArtifactError("Required ML model artifacts are unavailable.")

        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise MLArtifactError("ML model metadata is corrupt or unreadable.") from exc

        try:
            schema = load_feature_schema()
        except Exception as exc:
            raise MLArtifactError("ML feature schema configuration is unavailable.") from exc

        meta_features = (metadata.get("feature_schema") or {}).get("feature_columns")
        if meta_features != list(schema.feature_columns):
            raise MLArtifactError("ML artifact metadata feature schema mismatch.")

        try:
            rf_bundle = joblib.load(rf_path)
            ocsvm_bundle = joblib.load(ocsvm_path)
        except Exception as exc:
            raise MLArtifactError("Failed to deserialize trusted ML model artifacts.") from exc

        if not isinstance(rf_bundle, dict) or not isinstance(ocsvm_bundle, dict):
            raise MLArtifactError("Invalid ML artifact bundle structure.")

        for bundle, label in ((rf_bundle, "Random Forest"), (ocsvm_bundle, "One-Class SVM")):
            if bundle.get("feature_columns") != list(schema.feature_columns):
                raise MLArtifactError(f"{label} artifact feature schema mismatch.")
            if "model" not in bundle or "pipeline" not in bundle:
                raise MLArtifactError(f"{label} artifact missing model or pipeline.")
            if not getattr(bundle["pipeline"], "is_fitted_", False):
                raise MLArtifactError(f"{label} preprocessing pipeline is not fitted.")

        rf_model = rf_bundle["model"]
        rf_classes = list(getattr(rf_model, "classes_", []))
        portscan_target = schema.label_mapping.get("PortScan", 1)
        if portscan_target not in rf_classes:
            raise MLArtifactError("Random Forest artifact does not expose expected PortScan class.")
        rf_portscan_idx = rf_classes.index(portscan_target)

        rf_threshold = float(rf_bundle.get("decision_threshold", 0.5))
        ocsvm_threshold = float(ocsvm_bundle.get("anomaly_threshold"))
        meta_ocsvm_thr = (
            (metadata.get("models") or {}).get("one_class_svm") or {}
        ).get("validation_selected_threshold")
        if meta_ocsvm_thr is None or not math.isclose(
            ocsvm_threshold, float(meta_ocsvm_thr), abs_tol=1e-6
        ):
            raise MLArtifactError("One-Class SVM frozen threshold mismatch with metadata.")
        if not (math.isfinite(rf_threshold) and math.isfinite(ocsvm_threshold)):
            raise MLArtifactError("ML decision thresholds must be finite.")

        return LoadedMLBundle(
            schema=schema,
            rf_model=rf_model,
            rf_pipeline=rf_bundle["pipeline"],
            rf_version=str(rf_bundle.get("model_version", metadata.get("model_version", "1.0.0"))),
            rf_threshold=rf_threshold,
            rf_portscan_class_index=rf_portscan_idx,
            ocsvm_model=ocsvm_bundle["model"],
            ocsvm_pipeline=ocsvm_bundle["pipeline"],
            ocsvm_version=str(ocsvm_bundle.get("model_version", metadata.get("model_version", "1.0.0"))),
            ocsvm_threshold=ocsvm_threshold,
        )

    @classmethod
    def get_bundle(cls, artifacts_dir: Path = TRUSTED_ARTIFACTS_DIR) -> LoadedMLBundle:
        """Return cached validated ML bundle, loading once in a thread-safe manner."""
        resolved = artifacts_dir.resolve()
        if cls._cached_bundle is not None and cls._cached_dir == resolved:
            return cls._cached_bundle

        with cls._lock:
            if cls._cached_bundle is not None and cls._cached_dir == resolved:
                return cls._cached_bundle
            bundle = cls._load_and_validate_bundle(resolved)
            cls._cached_bundle = bundle
            cls._cached_dir = resolved
            return bundle

    @classmethod
    def analyze_flow_csv(
        cls,
        filename: str,
        content: bytes,
        *,
        artifacts_dir: Path = TRUSTED_ARTIFACTS_DIR,
    ) -> Dict[str, Any]:
        """Validate uploaded CICIDS2017-compatible flow CSV and run advisory ML inference."""
        clean_name = (filename or "").strip()
        if not clean_name.lower().endswith(".csv"):
            raise MLInputValidationError("Only .csv network flow files are supported.")

        if not content or len(content.strip()) == 0:
            raise MLInputValidationError("Uploaded CSV file is empty.")

        if len(content) > MAX_FLOW_FILE_BYTES:
            raise MLInputValidationError(
                f"Uploaded file exceeds maximum allowed size of {MAX_FLOW_FILE_BYTES // (1024 * 1024)} MB.",
                is_too_large=True,
            )

        try:
            text_content = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MLInputValidationError("CSV file must be valid UTF-8 encoded text.") from exc

        try:
            df = pd.read_csv(io.StringIO(text_content))
        except Exception as exc:
            raise MLInputValidationError(f"Malformed CSV content: {exc}") from exc

        if len(df) == 0:
            raise MLInputValidationError("CSV file contains headers only and 0 flow rows.")

        if len(df) > MAX_FLOW_ROWS:
            raise MLInputValidationError(
                f"Row count ({len(df)}) exceeds maximum allowed limit of {MAX_FLOW_ROWS} flows per request.",
                is_too_large=True,
            )

        bundle = cls.get_bundle(artifacts_dir=artifacts_dir)

        try:
            X_df = validate_feature_dataframe(df, bundle.schema, allow_target_columns=False)
        except FeatureSchemaError as exc:
            raise MLInputValidationError(str(exc)) from exc

        try:
            X_rf = bundle.rf_pipeline.transform(X_df)
            X_svm = bundle.ocsvm_pipeline.transform(X_df)

            rf_probs_all = bundle.rf_model.predict_proba(X_rf)
            rf_portscan_probs = rf_probs_all[:, bundle.rf_portscan_class_index]
            svm_scores = -bundle.ocsvm_model.decision_function(X_svm)
        except Exception as exc:
            raise MLArtifactError("Failed to execute ML inference on validated flow features.") from exc

        if not (np.isfinite(rf_portscan_probs).all() and np.isfinite(svm_scores).all()):
            raise MLArtifactError("Model produced non-finite prediction outputs.")

        total = int(len(X_df))
        rf_portscan_count = 0
        ocsvm_anomaly_count = 0
        predictions: List[Dict[str, Any]] = []

        for idx in range(total):
            rf_prob = round(float(rf_portscan_probs[idx]), 6)
            rf_label = "PortScan" if rf_prob >= bundle.rf_threshold else "BENIGN"
            if rf_label == "PortScan":
                rf_portscan_count += 1

            svm_score = round(float(svm_scores[idx]), 6)
            svm_label = "ANOMALY" if svm_score >= bundle.ocsvm_threshold else "NORMAL"
            if svm_label == "ANOMALY":
                ocsvm_anomaly_count += 1

            explanation = (
                f"Random Forest v{bundle.rf_version} predicts {rf_label} "
                f"(PortScan probability {rf_prob:.1%}); "
                f"One-Class SVM v{bundle.ocsvm_version} classifies flow as {svm_label} "
                f"(anomaly score {svm_score:.4f} vs frozen threshold {bundle.ocsvm_threshold:.4f})."
            )

            predictions.append(
                {
                    "row_index": idx,
                    "random_forest_prediction": rf_label,
                    "random_forest_portscan_probability": rf_prob,
                    "one_class_svm_prediction": svm_label,
                    "one_class_svm_anomaly_score": svm_score,
                    "explanation": explanation,
                }
            )

        return {
            "advisory_only": True,
            "scope_notice": (
                "Advisory predictions from models trained exclusively on CICIDS2017 BENIGN vs. "
                "PortScan network-flow telemetry. Not applicable to SIEM/EDR/SYSLOG logs; "
                "no automated blocking or investigation state changes are performed."
            ),
            "model_versions": {
                "random_forest": bundle.rf_version,
                "one_class_svm": bundle.ocsvm_version,
            },
            "feature_count": len(bundle.schema.feature_columns),
            "summary": {
                "total_flows_analyzed": total,
                "rf_portscan_count": rf_portscan_count,
                "rf_benign_count": total - rf_portscan_count,
                "rf_portscan_percentage": round((rf_portscan_count / total) * 100.0, 2),
                "ocsvm_anomaly_count": ocsvm_anomaly_count,
                "ocsvm_normal_count": total - ocsvm_anomaly_count,
                "ocsvm_anomaly_percentage": round((ocsvm_anomaly_count / total) * 100.0, 2),
            },
            "predictions": predictions,
        }
