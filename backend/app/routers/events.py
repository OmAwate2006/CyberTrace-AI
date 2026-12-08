"""
Events Router for CyberTrace AI.
Provides endpoints for triggering investigation-scoped security event detection,
listing detected events with filtering, and inspecting single event telemetry.
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.event import Event
from app.models.investigation import Investigation
from app.models.raw_log import RawLog
from app.models.uploaded_file import UploadedFile
from app.schemas.event import (
    EventDetailResponse,
    EventDetectionResponse,
    EventResponse,
)
from app.services.event_detection_service import EventDetectionService

router = APIRouter(tags=["Security Events & Detection"])


@router.post(
    "/api/investigations/{investigation_id}/detect-events",
    response_model=EventDetectionResponse,
    status_code=status.HTTP_200_OK,
    summary="Detect security events from parsed logs for an investigation",
)
def detect_investigation_events(
    investigation_id: str,
    db: Session = Depends(get_db),
):
    """
    Scans all successfully PARSED raw logs for the specified investigation,
    evaluates rule-based detection heuristics (brute force, obfuscated PowerShell,
    LSASS credential dumping, lateral movement, WinRM remote exec, DCSync, database
    extraction, data exfiltration), links events to extracted entities, and persists
    records in the PostgreSQL events table. Fully idempotent.
    """
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    try:
        stats = EventDetectionService.detect_events_for_investigation(
            db=db, investigation_id=investigation_id
        )
        return EventDetectionResponse(
            success=True,
            message=(
                f"Security event detection completed for investigation '{investigation_id}'. "
                f"Detected {stats.total_events_detected} events "
                f"({stats.new_events_inserted} new, {stats.existing_events_reused} reused) "
                f"across {stats.total_raw_logs_examined} parsed logs."
            ),
            statistics=stats,
        )
    except ValueError as val_err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(val_err),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Unexpected error during event detection: {str(exc)}",
        )


@router.get(
    "/api/investigations/{investigation_id}/events",
    response_model=List[EventResponse],
    summary="List detected security events for an investigation",
)
def list_investigation_events(
    investigation_id: str,
    severity: Optional[str] = Query(
        None,
        description="Filter by severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)",
    ),
    is_suspicious: Optional[bool] = Query(
        None,
        description="Filter by suspicious flag (true/false)",
    ),
    skip: int = Query(0, ge=0, description="Offset for pagination"),
    limit: int = Query(100, ge=1, le=500, description="Page limit"),
    db: Session = Depends(get_db),
):
    """Retrieve all detected security events for a specific investigation."""
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    if severity:
        allowed = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        if severity.upper() not in allowed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid severity '{severity}'. Allowed values: {', '.join(sorted(allowed))}",
            )

    events = EventDetectionService.get_events_by_investigation(
        db=db,
        investigation_id=investigation_id,
        severity=severity,
        is_suspicious=is_suspicious,
        skip=skip,
        limit=limit,
    )

    response_items = []
    for ev in events:
        item = EventResponse.model_validate(ev)
        if ev.source_entity:
            item.source_entity_label = ev.source_entity.display_name
        if ev.target_entity:
            item.target_entity_label = ev.target_entity.display_name
        response_items.append(item)

    return response_items


@router.get(
    "/api/investigations/{investigation_id}/events/{event_id}",
    response_model=EventDetailResponse,
    summary="Get single event details with underlying raw log provenance",
)
def get_event_detail(
    investigation_id: str,
    event_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve detailed telemetry and raw log context for a single security event."""
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    ev = EventDetectionService.get_event_by_id(
        db=db, investigation_id=investigation_id, event_id=event_id
    )
    if not ev:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Event #{event_id} not found in investigation '{investigation_id}'.",
        )

    item = EventDetailResponse.model_validate(ev)
    if ev.source_entity:
        item.source_entity_label = ev.source_entity.display_name
    if ev.target_entity:
        item.target_entity_label = ev.target_entity.display_name

    # Fetch raw log details if linked
    if ev.raw_log_id:
        rlog = db.get(RawLog, ev.raw_log_id)
        if rlog:
            item.raw_log_content = rlog.raw_content
            item.line_number = rlog.line_number
            item.file_id = rlog.uploaded_file_id
            uf = db.get(UploadedFile, rlog.uploaded_file_id)
            if uf:
                item.file_name = uf.original_filename

    return item
