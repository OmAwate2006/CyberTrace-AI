"""
Leakage-Safe Feature Engineering Pipelines for CyberTrace AI (Stage 11.3).

Implements two model-appropriate preprocessing pipelines using NumPy/Pandas only:
1. RandomForestFeaturePipeline:
   Preserves raw numeric values and negative sentinels (-1) in deterministic column order.
2. OneClassSVMFeaturePipeline:
   Applies signed_log1p(x) = sign(x) * log1p(|x|) to continuous/skewed features
   (preserving negative -1 sentinels as -ln(2) without NaN or zero-clamping),
   then applies train-only RobustScaler (median & IQR, with fallback scale=1.0 where IQR=0).
"""

from typing import Any, Dict, Optional, Tuple

import numpy as np
import pandas as pd

from app.ml.feature_schema import (
    FeatureSchemaConfig,
    FeatureSchemaError,
    load_feature_schema,
    validate_feature_dataframe,
)

# Sparse 0/1 TCP flag indicator columns (not log-transformed; IQR may be 0 -> RobustScaler scale=1.0)
BINARY_FLAG_FEATURES: Tuple[str, ...] = (
    "fwd_psh_flags",
    "fin_flag_count",
    "syn_flag_count",
    "ack_flag_count",
    "urg_flag_count",
)

# Skewed continuous / count / window features eligible for signed_log1p before RobustScaler
CONTINUOUS_SIGNED_LOG_FEATURES: Tuple[str, ...] = (
    "destination_port",
    "flow_duration",
    "total_fwd_packets",
    "total_backward_packets",
    "total_length_of_fwd_packets",
    "total_length_of_bwd_packets",
    "flow_bytes_per_s",
    "flow_packets_per_s",
    "flow_iat_mean",
    "flow_iat_std",
    "flow_iat_max",
    "flow_iat_min",
    "fwd_packets_per_s",
    "bwd_packets_per_s",
    "min_packet_length",
    "max_packet_length",
    "packet_length_mean",
    "packet_length_std",
    "packet_length_variance",
    "psh_flag_count",
    "average_packet_size",
    "init_win_bytes_forward",
    "init_win_bytes_backward",
)


def signed_log1p(values: np.ndarray) -> np.ndarray:
    """
    Mathematically safe monotonic log transform supporting negative CICFlowMeter sentinels.

    Formula: sign(x) * log1p(|x|)
    - Preserves sign: -1 -> -ln(2) ~= -0.6931, 0 -> 0.0, +x -> +ln(1 + x).
    - Never produces NaN/Inf on finite negative inputs, unlike raw np.log1p(x).
    """
    arr = np.asarray(values, dtype=np.float64)
    return np.sign(arr) * np.log1p(np.abs(arr))


class RandomForestFeaturePipeline:
    """
    Deterministic preprocessing pipeline for tree-based Random Forest models.

    - Validates explicit feature schema and rejects missing/unexpected/non-finite inputs.
    - Preserves raw numeric scales and negative sentinel values (-1) unscaled.
    """

    def __init__(
        self,
        schema: Optional[FeatureSchemaConfig] = None,
        *,
        allow_target_columns: bool = True,
    ) -> None:
        self.schema = schema or load_feature_schema()
        self.allow_target_columns = allow_target_columns
        self.is_fitted_: bool = False
        self.feature_names_in_: Tuple[str, ...] = ()
        self.n_samples_fitted_: int = 0

    def fit(self, df: pd.DataFrame) -> "RandomForestFeaturePipeline":
        """Validate training data contract and freeze feature ordering."""
        X_df = validate_feature_dataframe(
            df, self.schema, allow_target_columns=self.allow_target_columns
        )
        self.feature_names_in_ = tuple(X_df.columns)
        self.n_samples_fitted_ = int(len(X_df))
        self.is_fitted_ = True
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        """Validate and return ordered float64 array without mutating fitted state."""
        if not self.is_fitted_:
            raise RuntimeError("RandomForestFeaturePipeline must be fitted before transform().")
        X_df = validate_feature_dataframe(
            df, self.schema, allow_target_columns=self.allow_target_columns
        )
        if tuple(X_df.columns) != self.feature_names_in_:
            raise FeatureSchemaError("Feature columns changed after fit().")
        arr = X_df.to_numpy(dtype=np.float64)
        if not np.isfinite(arr).all():
            raise FeatureSchemaError("Non-finite output detected in RandomForestFeaturePipeline.")
        return arr

    def fit_transform(self, df: pd.DataFrame) -> np.ndarray:
        """Fit on training data and return transformed matrix."""
        return self.fit(df).transform(df)


class OneClassSVMFeaturePipeline:
    """
    Train-only leakage-safe preprocessing pipeline for One-Class SVM models.

    Steps:
    1. Validate feature schema & finite float64 values in deterministic order.
    2. Apply signed_log1p to skewed continuous/count columns (keeping negative -1 sentinels distinct).
    3. Robust-scale using train-only median (`center_`) and IQR (`scale_`, defaulting to 1.0 when IQR == 0).
    """

    def __init__(
        self,
        schema: Optional[FeatureSchemaConfig] = None,
        *,
        allow_target_columns: bool = True,
        log_transform_columns: Tuple[str, ...] = CONTINUOUS_SIGNED_LOG_FEATURES,
    ) -> None:
        self.schema = schema or load_feature_schema()
        self.allow_target_columns = allow_target_columns
        self.log_transform_columns = tuple(log_transform_columns)

        missing_log_cols = [
            c for c in self.log_transform_columns if c not in self.schema.feature_columns
        ]
        if missing_log_cols:
            raise FeatureSchemaError(
                f"Configured log-transform column(s) absent from schema: {missing_log_cols}"
            )

        self._log_col_indices: Tuple[int, ...] = tuple(
            self.schema.feature_columns.index(c) for c in self.log_transform_columns
        )
        self.is_fitted_: bool = False
        self.feature_names_in_: Tuple[str, ...] = ()
        self.n_samples_fitted_: int = 0
        self.center_: Optional[np.ndarray] = None
        self.scale_: Optional[np.ndarray] = None

    def _apply_log_transform(self, arr: np.ndarray) -> np.ndarray:
        out = arr.copy()
        if self._log_col_indices:
            idx = list(self._log_col_indices)
            out[:, idx] = signed_log1p(out[:, idx])
        return out

    def fit(self, df: pd.DataFrame) -> "OneClassSVMFeaturePipeline":
        """Compute median and IQR strictly from training rows and freeze parameters."""
        X_df = validate_feature_dataframe(
            df, self.schema, allow_target_columns=self.allow_target_columns
        )
        arr_logged = self._apply_log_transform(X_df.to_numpy(dtype=np.float64))

        medians = np.median(arr_logged, axis=0)
        q25, q75 = np.percentile(arr_logged, [25.0, 75.0], axis=0)
        iqr = q75 - q25
        # Guard sparse/binary columns with zero IQR (set scale to 1.0 just like sklearn RobustScaler)
        safe_scale = np.where(iqr == 0.0, 1.0, iqr)

        self.feature_names_in_ = tuple(X_df.columns)
        self.n_samples_fitted_ = int(len(X_df))
        self.center_ = medians.astype(np.float64)
        self.scale_ = safe_scale.astype(np.float64)
        self.is_fitted_ = True
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        """Scale data using frozen training statistics (never recomputes median/IQR)."""
        if not self.is_fitted_ or self.center_ is None or self.scale_ is None:
            raise RuntimeError("OneClassSVMFeaturePipeline must be fitted before transform().")

        X_df = validate_feature_dataframe(
            df, self.schema, allow_target_columns=self.allow_target_columns
        )
        if tuple(X_df.columns) != self.feature_names_in_:
            raise FeatureSchemaError("Feature columns changed after fit().")

        arr_logged = self._apply_log_transform(X_df.to_numpy(dtype=np.float64))
        scaled = (arr_logged - self.center_) / self.scale_
        if not np.isfinite(scaled).all():
            raise FeatureSchemaError("Non-finite output detected in OneClassSVMFeaturePipeline.")
        return scaled

    def fit_transform(self, df: pd.DataFrame) -> np.ndarray:
        """Fit on training data and return transformed matrix."""
        return self.fit(df).transform(df)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize fitted preprocessing parameters to plain JSON-safe primitives."""
        if not self.is_fitted_ or self.center_ is None or self.scale_ is None:
            raise RuntimeError("Cannot serialize an unfitted OneClassSVMFeaturePipeline.")
        return {
            "feature_names": list(self.feature_names_in_),
            "log_transform_columns": list(self.log_transform_columns),
            "n_samples_fitted": self.n_samples_fitted_,
            "center": self.center_.tolist(),
            "scale": self.scale_.tolist(),
        }

    @classmethod
    def from_dict(
        cls,
        payload: Dict[str, Any],
        schema: Optional[FeatureSchemaConfig] = None,
    ) -> "OneClassSVMFeaturePipeline":
        """Restore a fitted OneClassSVMFeaturePipeline from serialized JSON state."""
        instance = cls(
            schema=schema,
            log_transform_columns=tuple(payload["log_transform_columns"]),
        )
        expected_names = tuple(payload["feature_names"])
        if expected_names != instance.schema.feature_columns:
            raise FeatureSchemaError("Serialized feature names do not match schema.")
        instance.feature_names_in_ = expected_names
        instance.n_samples_fitted_ = int(payload["n_samples_fitted"])
        instance.center_ = np.asarray(payload["center"], dtype=np.float64)
        instance.scale_ = np.asarray(payload["scale"], dtype=np.float64)
        instance.is_fitted_ = True
        return instance
