"""
Cases API: the list of reported incidents and the attack story for each.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.event import Event
from app.models.investigation import Investigation
from app.models.uploaded_file import UploadedFile
from app.services.story_service import build_story

router = APIRouter(prefix="/api/cases", tags=["Cases"])


@router.get("", summary="All cases, newest first, with attack route preview")
def list_cases(db: Session = Depends(get_db)):
    cases = []
    for inv in db.scalars(select(Investigation).order_by(Investigation.created_at.desc())).all():
        story = build_story(db, inv)
        cases.append({
            **story["case"],
            "headline": story["summary"]["headline"],
            "route": [{"name": r["name"], "kind": r["kind"]} for r in story["route"]],
            "attackSteps": story["summary"]["attackSteps"],
            "machinesCompromised": story["summary"]["machinesCompromised"],
            "logsAnalyzed": story["summary"]["logsAnalyzed"],
            "dataExfiltrated": story["summary"]["dataExfiltrated"],
        })
    return cases


@router.get("/stats", summary="Totals across all cases")
def stats(db: Session = Depends(get_db)):
    return {
        "cases": db.scalar(select(func.count(Investigation.id))) or 0,
        "openCases": db.scalar(select(func.count(Investigation.id)).where(Investigation.status.in_(("ACTIVE", "UNDER_REVIEW")))) or 0,
        "logsAnalyzed": int(db.scalar(select(func.coalesce(func.sum(UploadedFile.total_records), 0))) or 0),
        "suspiciousEvents": db.scalar(select(func.count(Event.id)).where(Event.is_suspicious.is_(True))) or 0,
    }


@router.get("/{case_id}/story", summary="How the attacker moved and how to respond")
def get_story(case_id: str, db: Session = Depends(get_db)):
    inv = db.get(Investigation, case_id)
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")
    return build_story(db, inv)


@router.patch("/{case_id}/status", summary="Update case status")
def set_status(case_id: str, payload: dict, db: Session = Depends(get_db)):
    inv = db.get(Investigation, case_id)
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case '{case_id}' not found.")
    new = str(payload.get("status", "")).upper()
    if new not in ("ACTIVE", "UNDER_REVIEW", "CONTAINED", "RESOLVED"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Status must be ACTIVE, UNDER_REVIEW, CONTAINED or RESOLVED.")
    inv.status = new
    db.commit()
    return {"id": inv.id, "status": inv.status}
