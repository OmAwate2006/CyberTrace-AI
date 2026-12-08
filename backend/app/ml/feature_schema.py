"""
Feature Schema Validation & Target Separation for CyberTrace AI (Stage 11.3).
Enforces explicit, reproducible network-flow schemas loaded from Stage 11.2 manifests.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
DEFAULT_FEATURE_SCHEMA_PATH = (
    _REPO_ROOT / "datasets" / "ml_ready" / "cicids2017" / "feature_columns.json"
)


class FeatureSchemaError(ValueError):
    """Raised when input data violates the expected ML feature or target contract."""


@dataclass(frozen=True)
class FeatureSchemaConfig:
    """Immutable feature contract loaded from feature_columns.json."""

    feature_columns: Tuple[str, ...]
    target_column: str
    label_column: str
    label_mapping: Dict[str, int]
    excluded_from_features: Tuple[str, ...]


def load_feature_schema(
    schema_path: Optional[Path] = None,
) -> FeatureSchemaConfig:
    """Load the explicit feature schema contract from disk."""
    path = Path(schema_path) if schema_path else DEFAULT_FEATURE_SCHEMA_PATH
    if not path.exists():
        raise FileNotFoundError(f"Feature schema file not found: {path}")

    raw = json.loads(path.read_text(encoding="utf-8"))
    feature_cols = tuple(raw["feature_columns"])
    target_col = str(raw["target_column"])
    label_col = str(raw["label_column"])
    label_mapping = {str(k): int(v) for k, v in raw["label_mapping"].items()}

    excluded = raw.get("excluded_columns", {})
    excluded_list: List[str] = []
    for key in ("target_columns_excluded_from_X", "zero_variance_columns_excluded_from_X"):
        excluded_list.extend(str(c) for c in excluded.get(key, []))
    for col in (target_col, label_col, "Label"):
        if col not in excluded_list:
            excluded_list.append(col)

    return FeatureSchemaConfig(
        feature_columns=feature_cols,
        target_column=target_col,
        label_column=label_col,
        label_mapping=label_mapping,
        excluded_from_features=tuple(excluded_list),
    )


def validate_feature_dataframe(
    df: pd.DataFrame,
    schema: FeatureSchemaConfig,
    *,
    allow_target_columns: bool = False,
) -> pd.DataFrame:
    """
    Validate feature columns, column ordering, numeric dtypes, and finiteness.

    Returns a DataFrame containing ONLY `schema.feature_columns` in deterministic order
    as float64, guaranteeing `label` / `target` are never inside X.
    """
    if not isinstance(df, pd.DataFrame):
        raise FeatureSchemaError("Input must be a pandas DataFrame.")
    if df.empty:
        raise FeatureSchemaError("Input DataFrame contains 0 rows.")

    expected_set = set(schema.feature_columns)
    present_cols = list(df.columns)
    present_set = set(present_cols)

    # Check duplicates in column headers
    if len(present_cols) != len(present_set):
        raise FeatureSchemaError("Input DataFrame contains duplicate column names.")

    missing = [c for c in schema.feature_columns if c not in present_set]
    if missing:
        raise FeatureSchemaError(f"Missing required feature column(s): {missing}")

    allowed_extra = (
        {schema.target_column, schema.label_column} if allow_target_columns else set()
    )
    unexpected = [c for c in present_cols if c not in expected_set and c not in allowed_extra]
    if unexpected:
        raise FeatureSchemaError(
            f"Unexpected column(s) present in input data: {unexpected}"
        )

    # Guard explicitly against target/label leakage inside schema.feature_columns
    for forbidden in schema.excluded_from_features:
        if forbidden in expected_set:
            raise FeatureSchemaError(f"Forbidden column '{forbidden}' configured in feature list.")

    # Slice in deterministic feature order
    ordered = df.loc[:, list(schema.feature_columns)].copy()

    # Validate numeric dtypes (reject strings/objects/booleans) and finite values
    for col in schema.feature_columns:
        series = ordered[col]
        if pd.api.types.is_bool_dtype(series) or not pd.api.types.is_numeric_dtype(series):
            raise FeatureSchemaError(
                f"Feature '{col}' must have numeric dtype, got {series.dtype}."
            )
        ordered[col] = series.astype(np.float64)

    arr = ordered.to_numpy(dtype=np.float64)
    if np.isnan(arr).any():
        bad_cols = [c for c in schema.feature_columns if ordered[c].isna().any()]
        raise FeatureSchemaError(f"NaN values detected in feature column(s): {bad_cols}")
    if np.isinf(arr).any():
        bad_cols = [c for c in schema.feature_columns if np.isinf(ordered[c]).any()]
        raise FeatureSchemaError(f"Infinite values detected in feature column(s): {bad_cols}")

    return ordered


def separate_features_and_target(
    df: pd.DataFrame,
    schema: FeatureSchemaConfig,
) -> Tuple[pd.DataFrame, pd.Series, pd.Series]:
    """
    Validate and separate a labeled split DataFrame into (X, y_target, y_label).
    Rejects missing/invalid labels or inconsistent target encodings.
    """
    present_set = set(df.columns)
    if schema.target_column not in present_set or schema.label_column not in present_set:
        raise FeatureSchemaError(
            f"Both '{schema.target_column}' and '{schema.label_column}' are required to extract targets."
        )

    X = validate_feature_dataframe(df, schema, allow_target_columns=True)

    y_label = df[schema.label_column].astype(str).str.strip()
    valid_labels = set(schema.label_mapping.keys())
    unknown_labels = sorted(set(y_label.unique()) - valid_labels)
    if unknown_labels:
        raise FeatureSchemaError(f"Invalid label value(s): {unknown_labels}")

    if not pd.api.types.is_numeric_dtype(df[schema.target_column]) or pd.api.types.is_bool_dtype(
        df[schema.target_column]
    ):
        raise FeatureSchemaError(f"Target column '{schema.target_column}' must be integer 0/1.")

    y_target = df[schema.target_column].astype(np.int64)
    expected_target = y_label.map(schema.label_mapping).astype(np.int64)
    if not (y_target == expected_target).all():
        raise FeatureSchemaError(
            f"Inconsistent mapping between '{schema.label_column}' and '{schema.target_column}'."
        )

    return X, y_target, y_label
