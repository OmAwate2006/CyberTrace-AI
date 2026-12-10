"""
Investigation Router for CyberTrace AI.
Exposes endpoints for listing, creating, and retrieving incident investigations.
"""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import Investigation
from app.schemas.investigation import InvestigationCreate, InvestigationResponse

router = APIRouter(prefix="/api/investigations", tags=["Investigations"])


@router.get("", response_model=List[InvestigationResponse])
def list_investigations(db: Session = Depends(get_db)):
    """Retrieve all incident investigation cases ordered by creation timestamp."""
    stmt = select(Investigation).order_by(Investigation.created_at.desc())
    return db.scalars(stmt).all()


@router.post("", response_model=InvestigationResponse, status_code=status.HTTP_201_CREATED)
def create_investigation(payload: InvestigationCreate, db: Session = Depends(get_db)):
    """Create a new incident investigation case."""
    existing = db.get(Investigation, payload.id)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Investigation with ID '{payload.id}' already exists.",
        )

    investigation = Investigation(
        id=payload.id,
        organization=payload.organization,
        title=payload.title,
        description=payload.description,
        severity=payload.severity.upper(),
        status=payload.status.upper(),
        confidence_score=payload.confidence_score,
        lead_investigator=payload.lead_investigator,
    )
    db.add(investigation)
    db.commit()
    db.refresh(investigation)
    return investigation


@router.get("/{investigation_id}", response_model=InvestigationResponse)
def get_investigation(investigation_id: str, db: Session = Depends(get_db)):
    """Retrieve an investigation by its unique identifier."""
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )
    return investigation

