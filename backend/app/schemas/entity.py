"""
Entity Pydantic Schemas for CyberTrace AI.
Defines request, response, and extraction statistics schemas for extracted entities.
"""

from datetime import datetime
from decimal import Decimal
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class EntityBase(BaseModel):
    """Base schema for entity attributes."""
    entity_type: str = Field(
        ...,
        description="Allowed types: 'EXTERNAL_IP', 'USER_ACCOUNT', 'WORKSTATION', 'SERVER', 'DATABASE'",
    )
    entity_value: str = Field(..., max_length=255, description="Normalized identifier value")
    display_name: str = Field(..., max_length=255, description="Human-readable label")
    criticality: str = Field(
        "MEDIUM",
        description="Criticality rating: 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'",
    )
    risk_score: Optional[Decimal] = Field(
        None, ge=0.00, le=100.00, description="Baseline risk score (0-100)"
    )
    is_compromised: bool = Field(False, description="Whether entity is flagged as compromised")
    is_quarantined: bool = Field(False, description="Whether entity is isolated/contained")
    metadata_json: Dict[str, Any] = Field(
        default_factory=dict, description="Forensic provenance and metadata"
    )


class EntityResponse(EntityBase):
    """Schema for returning entity records from the database."""
    id: int
    investigation_id: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class EntityExtractionStatistics(BaseModel):
    """Summary metrics produced during an entity extraction run."""
    investigation_id: str
    total_raw_logs_examined: int = 0
    successfully_processed_logs: int = 0
    skipped_logs: int = 0
    failed_logs: int = 0
    total_entity_occurrences: int = 0
    unique_entities_discovered: int = 0
    new_entities_inserted: int = 0
    existing_entities_reused: int = 0
    entity_counts_by_type: Dict[str, int] = Field(default_factory=dict)
    processing_errors: List[str] = Field(default_factory=list)


class EntityExtractionResponse(BaseModel):
    """Response returned upon completing entity extraction."""
    success: bool
    message: str
    statistics: EntityExtractionStatistics

