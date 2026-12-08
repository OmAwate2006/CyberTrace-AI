"""
Pydantic Schemas for Stage 11.5 Network-Flow ML Inference API.
"""

from typing import Dict, List, Literal
from pydantic import BaseModel, Field


class FlowPredictionItem(BaseModel):
    """Per-flow advisory prediction combining Random Forest and One-Class SVM."""

    row_index: int = Field(..., ge=0)
    random_forest_prediction: Literal["BENIGN", "PortScan"]
    random_forest_portscan_probability: float = Field(..., ge=0.0, le=1.0)
    one_class_svm_prediction: Literal["NORMAL", "ANOMALY"]
    one_class_svm_anomaly_score: float
    explanation: str


class FlowAnalysisSummary(BaseModel):
    """Aggregate summary statistics for analyzed flow batch."""

    total_flows_analyzed: int = Field(..., ge=1)
    rf_portscan_count: int = Field(..., ge=0)
    rf_benign_count: int = Field(..., ge=0)
    rf_portscan_percentage: float = Field(..., ge=0.0, le=100.0)
    ocsvm_anomaly_count: int = Field(..., ge=0)
    ocsvm_normal_count: int = Field(..., ge=0)
    ocsvm_anomaly_percentage: float = Field(..., ge=0.0, le=100.0)


class FlowAnalysisResponse(BaseModel):
    """Advisory ML inference response for CICIDS2017-compatible flow CSV uploads."""

    advisory_only: bool = True
    scope_notice: str
    model_versions: Dict[str, str]
    feature_count: int
    summary: FlowAnalysisSummary
    predictions: List[FlowPredictionItem]
