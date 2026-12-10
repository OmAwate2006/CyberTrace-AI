"""
Investigation Pydantic Schemas for CyberTrace AI.
Defines request and response schemas for incident investigations.
"""

from datetime import datetime
from decimal import Decimal
from typing import Optional
from pydantic import BaseModel, Field, ConfigDict


class InvestigationBase(BaseModel):
    organization: Optional[str] = Field(None, max_length=150, description="Organization that reported the alert")
    title: str = Field(..., min_length=3, max_length=255, description="Investigation case title")
    description: Optional[str] = Field(None, description="Detailed case description or incident notes")
    severity: str = Field("MEDIUM", description="Severity level: CRITICAL, HIGH, MEDIUM, LOW")
    status: str = Field("ACTIVE", description="Case status: ACTIVE, UNDER_REVIEW, CONTAINED, RESOLVED")
    confidence_score: Optional[Decimal] = Field(None, ge=0.00, le=100.00, description="Overall confidence score (0-100)")
    lead_investigator: str = Field(..., min_length=2, max_length=100, description="Name or callsign of lead investigator")


class InvestigationCreate(InvestigationBase):
    id: str = Field(..., min_length=2, max_length=50, pattern=r"^[A-Za-z0-9_\-]+$", description="Unique investigation identifier slug (e.g. INC-2026-8842)")


class InvestigationResponse(InvestigationBase):
    id: str
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

