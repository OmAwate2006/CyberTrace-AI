"""
Attack‑Path API router.
Provides endpoints for reconstruction and retrieval of attack paths.
"""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.attack_path import AttackPath
from app.models.investigation import Investigation
from app.models.event import Event
from app.schemas.attack_path import AttackPathOut, ReconstructionResult, GraphNode, GraphEdge
from app.services.attack_path_service import reconstruct_attack_paths

router = APIRouter(tags=["Attack Paths"])


@router.post(
    "/api/investigations/{investigation_id}/reconstruct-attack-paths",
    response_model=ReconstructionResult,
    status_code=status.HTTP_200_OK,
    summary="Reconstruct attack paths for an investigation",
)
def reconstruct_paths(investigation_id: str, db: Session = Depends(get_db)):
    # Verify investigation exists
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )
    new_paths = reconstruct_attack_paths(db, investigation_id)
    # Ensure steps are loaded
    for p in new_paths:
        db.refresh(p)
        for step in p.steps:
            db.refresh(step)
    return ReconstructionResult(
        created_paths=[AttackPathOut.from_orm(p) for p in new_paths],
        message="Attack path reconstruction completed.",
    )


@router.get(
    "/api/investigations/{investigation_id}/attack-paths",
    response_model=List[AttackPathOut],
    summary="List attack paths for an investigation",
)
def list_attack_paths(investigation_id: str, db: Session = Depends(get_db)):
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )
    paths = (
        db.query(AttackPath)
        .filter(AttackPath.investigation_id == investigation_id)
        .order_by(AttackPath.id)
        .all()
    )
    return [AttackPathOut.from_orm(p) for p in paths]


@router.get(
    "/api/investigations/{investigation_id}/attack-paths/{path_id}",
    response_model=AttackPathOut,
    summary="Get a single attack path",
)
def get_attack_path(investigation_id: str, path_id: int, db: Session = Depends(get_db)):
    path = (
        db.query(AttackPath)
        .filter(
            AttackPath.id == path_id,
            AttackPath.investigation_id == investigation_id,
        )
        .first()
    )
    if not path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"AttackPath #{path_id} not found for investigation '{investigation_id}'.",
        )
    return AttackPathOut.from_orm(path)


@router.get(
    "/api/investigations/{investigation_id}/attack-paths/{path_id}/graph",
    summary="Get graph representation of a path",
)
def get_attack_path_graph(investigation_id: str, path_id: int, db: Session = Depends(get_db)):
    path = (
        db.query(AttackPath)
        .filter(
            AttackPath.id == path_id,
            AttackPath.investigation_id == investigation_id,
        )
        .first()
    )
    if not path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"AttackPath #{path_id} not found for investigation '{investigation_id}'.",
        )
    # Build node list (unique entities in steps)
    entity_ids = set()
    for step in path.steps:
        entity_ids.add(step.source_entity_id)
        entity_ids.add(step.target_entity_id)
    nodes = [GraphNode(entity_id=e) for e in sorted(entity_ids)]
    # Build edges list from steps
    edges: List[GraphEdge] = []
    for step in path.steps:
        ev = db.get(Event, step.event_id) if step.event_id else None
        edges.append(
            GraphEdge(
                source_entity_id=step.source_entity_id,
                target_entity_id=step.target_entity_id,
                event_id=step.event_id or 0,
                timestamp=ev.event_timestamp if ev else None,
                severity=ev.severity if ev else "",
                action=ev.action if ev else None,
                detection_rule=ev.event_type if ev else None,
            )
        )
    return {"nodes": nodes, "edges": edges}
