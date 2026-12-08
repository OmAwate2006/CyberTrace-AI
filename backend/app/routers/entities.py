"""
Entities Router for CyberTrace AI.
Provides endpoints for triggering investigation-scoped entity extraction and listing entities.
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import Investigation
from app.schemas.entity import (
    EntityExtractionResponse,
    EntityResponse,
)
from app.services.entity_extraction_service import EntityExtractionService

router = APIRouter(tags=["Entity Extraction & Assets"])


@router.post(
    "/api/investigations/{investigation_id}/extract-entities",
    response_model=EntityExtractionResponse,
    status_code=status.HTTP_200_OK,
    summary="Extract and normalize entities from parsed logs for an investigation",
)
def extract_investigation_entities(
    investigation_id: str,
    db: Session = Depends(get_db),
):
    """
    Parses all successfully ingested RawLog records for the specified investigation,
    extracts cybersecurity entities (IPs, users, workstations, servers, databases),
    normalizes their identifiers, deduplicates within the investigation scope,
    and updates/inserts records in the PostgreSQL entities table.
    """
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    try:
        stats = EntityExtractionService.extract_entities_for_investigation(
            db=db, investigation_id=investigation_id
        )
        return EntityExtractionResponse(
            success=True,
            message=(
                f"Entity extraction completed for investigation '{investigation_id}'. "
                f"Discovered {stats.unique_entities_discovered} unique entities "
                f"({stats.new_entities_inserted} new, {stats.existing_entities_reused} reused) "
                f"across {stats.successfully_processed_logs} parsed logs."
            ),
            statistics=stats,
        )
    except ValueError as val_err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(val_err),
        )
    except RuntimeError as r_err:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(r_err),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Unexpected error during entity extraction: {str(exc)}",
        )


@router.get(
    "/api/investigations/{investigation_id}/entities",
    response_model=List[EntityResponse],
    summary="List extracted entities for an investigation",
)
def list_investigation_entities(
    investigation_id: str,
    entity_type: Optional[str] = Query(
        None,
        description="Filter by entity type (EXTERNAL_IP, USER_ACCOUNT, WORKSTATION, SERVER, DATABASE)",
    ),
    skip: int = Query(0, ge=0, description="Offset for pagination"),
    limit: int = Query(100, ge=1, le=500, description="Page limit"),
    db: Session = Depends(get_db),
):
    """Retrieve all discovered and normalized entities for a specific investigation."""
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    if entity_type:
        allowed = {"EXTERNAL_IP", "USER_ACCOUNT", "WORKSTATION", "SERVER", "DATABASE"}
        if entity_type.upper() not in allowed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid entity_type '{entity_type}'. Allowed types: {', '.join(sorted(allowed))}",
            )

    return EntityExtractionService.get_entities_by_investigation(
        db=db,
        investigation_id=investigation_id,
        entity_type=entity_type,
        skip=skip,
        limit=limit,
    )

