"""
Correlation schemas for CyberTrace AI.
Defines request and response models for correlation groups.
"""

from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field

class CorrelationBase(BaseModel):
    """Base fields common to correlation records."""
    rule_name: str = Field(..., description="Internal rule identifier (e.g., C1, C2).")
    correlation_type: str = Field(..., description="Human readable correlation type.")
    reason: str = Field(..., description="Explanation why the events were correlated.")
    confidence_score: Optional[float] = Field(None, ge=0, le=100, description="Optional confidence percentage.")
    time_window_seconds: Optional[int] = Field(None, description="Time window used for correlation (seconds).")
    created_at: datetime = Field(..., description="Timestamp when the correlation was created.")

class CorrelationResponse(CorrelationBase):
    """Schema returned for a correlation list entry."""
    id: int = Field(..., description="Correlation primary key.")
    investigation_id: str = Field(..., description="Parent investigation ID.")
    event_ids: List[int] = Field(..., description="IDs of member events.")
    event_count: int = Field(..., description="Number of events in the group.")

    model_config = ConfigDict(from_attributes=True)

class CorrelationDetailResponse(CorrelationResponse):
    """Detailed view including per‑event timestamps and severities."""
    events: List[dict] = Field(..., description="List of event summary dicts (id, timestamp, type, severity).")