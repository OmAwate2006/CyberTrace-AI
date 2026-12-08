"""
Correlations Router for CyberTrace AI (Stage 9).
Provides endpoints to create/reuse correlations and retrieve them.
"""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import Investigation
from app.models.correlation import Correlation
from app.models.correlation_event import CorrelationEvent
from app.models.event import Event
from app.schemas.correlation import CorrelationResponse, CorrelationDetailResponse
from app.services.correlation_service import CorrelationService

router = APIRouter(tags=["Event Correlations"])


@router.post(
    "/api/investigations/{investigation_id}/correlate-events",
    response_model=dict,
    status_code=status.HTTP_200_OK,
    summary="Create or reuse event correlations for an investigation",
)
def correlate_events(investigation_id: str, db: Session = Depends(get_db)):
    # Verify investigation exists
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )
    result = CorrelationService.correlate_events_for_investigation(db, investigation_id)
    return result


@router.get(
    "/api/investigations/{investigation_id}/correlations",
    response_model=List[CorrelationResponse],
    summary="List all correlation groups for an investigation",
)
def list_correlations(investigation_id: str, db: Session = Depends(get_db)):
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )
    correlations = (
        db.query(Correlation)
        .filter(Correlation.investigation_id == investigation_id)
        .order_by(Correlation.id)
        .all()
    )
    response = []
    for corr in correlations:
        # Retrieve linked event ids
        event_links = (
            db.query(CorrelationEvent)
            .filter(
                CorrelationEvent.correlation_id == corr.id,
                CorrelationEvent.investigation_id == investigation_id,
            )
            .order_by(CorrelationEvent.event_order)
            .all()
        )
        event_ids = [link.event_id for link in event_links]
        response.append(
            CorrelationResponse(
                id=corr.id,
                investigation_id=corr.investigation_id,
                rule_name=corr.rule_name,
                correlation_type=corr.correlation_type,
                reason=corr.reason,
                confidence_score=float(corr.confidence_score) if corr.confidence_score is not None else None,
                time_window_seconds=corr.time_window_seconds,
                created_at=corr.created_at,
                event_ids=event_ids,
                event_count=len(event_ids),
            )
        )
    return response


@router.get(
    "/api/investigations/{investigation_id}/correlations/{correlation_id}",
    response_model=CorrelationDetailResponse,
    summary="Get detailed correlation including member events",
)
def get_correlation_detail(investigation_id: str, correlation_id: int, db: Session = Depends(get_db)):
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )
    corr = (
        db.query(Correlation)
        .filter(Correlation.id == correlation_id, Correlation.investigation_id == investigation_id)
        .first()
    )
    if not corr:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Correlation #{correlation_id} not found in investigation '{investigation_id}'.",
        )
    # Load linked events with minimal info
    links = (
        db.query(CorrelationEvent, Event)
        .join(
            Event,
            (CorrelationEvent.event_id == Event.id)
            & (CorrelationEvent.investigation_id == Event.investigation_id),
        )
        .filter(
            CorrelationEvent.correlation_id == corr.id,
            CorrelationEvent.investigation_id == investigation_id,
        )
        .order_by(CorrelationEvent.event_order)
        .all()
    )
    events = []
    for link, ev in links:
        events.append(
            {
                "id": ev.id,
                "timestamp": ev.event_timestamp,
                "type": ev.event_type,
                "severity": ev.severity,
            }
        )
    return CorrelationDetailResponse(
        id=corr.id,
        investigation_id=corr.investigation_id,
        rule_name=corr.rule_name,
        correlation_type=corr.correlation_type,
        reason=corr.reason,
        confidence_score=float(corr.confidence_score) if corr.confidence_score is not None else None,
        time_window_seconds=corr.time_window_seconds,
        created_at=corr.created_at,
        event_ids=[e["id"] for e in events],
        event_count=len(events),
        events=events,
    )
