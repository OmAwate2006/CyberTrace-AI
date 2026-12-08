"""
Pydantic schemas for Attack‑Path reconstruction API.
"""

from typing import List, Optional
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class AttackPathStepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    step_number: int
    source_entity_id: int
    target_entity_id: int
    event_id: Optional[int]
    supporting_event_ids: List[int] = Field(default_factory=list)
    action: str
    detection_rule: Optional[str]
    step_description: str
    mitre_technique: Optional[str]
    mitre_id: Optional[str]
    causal_confidence: Optional[float]


class AttackPathOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: str
    path_name: str
    start_entity_id: int
    end_entity_id: int
    hop_count: int
    risk_level: str
    path_score: Optional[float]
    algorithm_used: str
    summary: Optional[str]
    created_at: datetime
    steps: List[AttackPathStepOut]


class GraphNode(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    entity_id: int
    label: Optional[str] = None


class GraphEdge(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    source_entity_id: int
    target_entity_id: int
    event_id: int
    timestamp: datetime
    severity: str
    action: Optional[str] = None
    detection_rule: Optional[str] = None


class ReconstructionResult(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    created_paths: List[AttackPathOut]
    message: str
