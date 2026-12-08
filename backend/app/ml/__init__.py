"""
CyberTrace AI Machine Learning Module (Stage 11.3 Feature Engineering).
Contains schema validation and train-only preprocessing pipelines.
No ML models are trained or stored in this package during Stage 11.3.
"""

from app.ml.feature_schema import (
    DEFAULT_FEATURE_SCHEMA_PATH,
    FeatureSchemaConfig,
    FeatureSchemaError,
    load_feature_schema,
    separate_features_and_target,
    validate_feature_dataframe,
)
from app.ml.pipelines import (
    BINARY_FLAG_FEATURES,
    CONTINUOUS_SIGNED_LOG_FEATURES,
    OneClassSVMFeaturePipeline,
    RandomForestFeaturePipeline,
    signed_log1p,
)

__all__ = [
    "BINARY_FLAG_FEATURES",
    "CONTINUOUS_SIGNED_LOG_FEATURES",
    "DEFAULT_FEATURE_SCHEMA_PATH",
    "FeatureSchemaConfig",
    "FeatureSchemaError",
    "OneClassSVMFeaturePipeline",
    "RandomForestFeaturePipeline",
    "load_feature_schema",
    "separate_features_and_target",
    "signed_log1p",
    "validate_feature_dataframe",
]
