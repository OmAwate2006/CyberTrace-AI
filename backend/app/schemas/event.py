"""
Event Pydantic Schemas for CyberTrace AI.
Defines request, response, and detection statistics schemas for detected security events.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class EventBase(BaseModel):
    """Base schema for normalized security event attributes."""
    event_timestamp: datetime = Field(..., description="Timestamp when security event occurred")
    event_type: str = Field(..., max_length=100, description="Normalized event type classification")
    protocol: Optional[str] = Field(None, max_length=50, description="Network or application protocol")
    port: Optional[int] = Field(None, ge=1, le=65535, description="Network destination or service port")
    source_ip: Optional[str] = Field(None, max_length=45, description="Source IPv4/IPv6 address")
    dest_ip: Optional[str] = Field(None, max_length=45, description="Destination IPv4/IPv6 address")
    username: Optional[str] = Field(None, max_length=100, description="User identity associated with event")
    action: Optional[str] = Field(None, max_length=100, description="Action or verb executed")
    severity: str = Field(
        "INFO",
        description="Severity level: 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'",
    )
    is_suspicious: bool = Field(False, description="Whether event matches suspicious detection heuristic")
    mitre_technique_id: Optional[str] = Field(
        None, max_length=50, description="Associated MITRE ATT&CK technique (e.g., T1059.001)"
    )
    normalized_details: Dict[str, Any] = Field(
        default_factory=dict, description="Rule-specific forensic telemetry and raw metadata"
    )


class EventResponse(EventBase):
    """Schema for returning event records from the database."""
    id: int
    investigation_id: str
    raw_log_id: Optional[int] = None
    source_entity_id: Optional[int] = None
    target_entity_id: Optional[int] = None
    created_at: datetime
    source_entity_label: Optional[str] = Field(None, description="Display label of source entity if resolved")
    target_entity_label: Optional[str] = Field(None, description="Display label of target entity if resolved")

    model_config = ConfigDict(from_attributes=True)


class EventDetailResponse(EventResponse):
    """Schema for detailed event view including underlying raw log content."""
    raw_log_content: Optional[str] = Field(None, description="Underlying raw log string")
    file_id: Optional[int] = Field(None, description="ID of the uploaded file containing this log")
    file_name: Optional[str] = Field(None, description="Original filename of the uploaded file")
    line_number: Optional[int] = Field(None, description="Line number within the uploaded file")


class EventDetectionStatistics(BaseModel):
    """Summary metrics produced during a security event detection run."""
    investigation_id: str
    total_raw_logs_examined: int = 0
    total_events_detected: int = 0
    new_events_inserted: int = 0
    existing_events_reused: int = 0
    events_by_severity: Dict[str, int] = Field(default_factory=dict)
    events_by_type: Dict[str, int] = Field(default_factory=dict)
    rules_triggered: Dict[str, int] = Field(default_factory=dict)
    detection_errors: List[str] = Field(default_factory=list)


class EventDetectionResponse(BaseModel):
    """Response returned upon completing event detection."""
    success: bool
    message: str
    statistics: EventDetectionStatistics
