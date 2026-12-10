"""
One-click analysis for CyberTrace AI.

POST /api/investigations/{id}/analyze runs the whole chain on everything uploaded
to an investigation: parse new files -> extract entities -> detect events ->
correlate -> reconstruct attack paths. Every step is idempotent, so running it
again after another upload only adds what is new.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.event import Event
from app.models.investigation import Investigation
from app.models.uploaded_file import UploadedFile
from app.services.attack_path_service import reconstruct_attack_paths
from app.services.correlation_service import CorrelationService
from app.services.entity_extraction_service import EntityExtractionService
from app.services.event_detection_service import EventDetectionService
from app.services.log_parser_service import LogParserService

router = APIRouter(tags=["Analysis Pipeline"])


def _stat(obj, key, default=0):
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


@router.post(
    "/api/investigations/{investigation_id}/analyze",
    summary="Parse uploads and run the full detection pipeline",
)
def analyze_investigation(investigation_id: str, db: Session = Depends(get_db)):
    if not db.get(Investigation, investigation_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    steps = []
    errors = []

    def run(name, fn):
        try:
            result = fn()
            steps.append(name)
            return result
        except Exception as exc:  # keep going so later steps still use what succeeded
            db.rollback()
            errors.append(f"{name}: {exc}")
            return None

    # 1. Parse every uploaded file that hasn't been parsed yet.
    pending = db.scalars(
        select(UploadedFile).where(
            UploadedFile.investigation_id == investigation_id,
            UploadedFile.processing_status.in_(("PENDING", "FAILED")),
        )
    ).all()
    parsed_records = 0
    for up in pending:
        done = run(f"parse {up.original_filename}", lambda up_id=up.id: LogParserService.process_upload(db=db, upload_id=up_id))
        if done is not None:
            parsed_records += done.successfully_processed or 0

    # 2-5. Analysis chain.
    ent = run("extract entities", lambda: EntityExtractionService.extract_entities_for_investigation(db=db, investigation_id=investigation_id))
    evt = run("detect events", lambda: EventDetectionService.detect_events_for_investigation(db=db, investigation_id=investigation_id))
    cor = run("correlate events", lambda: CorrelationService.correlate_events_for_investigation(db, investigation_id))
    paths = run("reconstruct attack paths", lambda: reconstruct_attack_paths(db, investigation_id))

    # Case severity follows the worst suspicious activity found.
    rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    worst = db.scalars(
        select(Event.severity).where(Event.investigation_id == investigation_id, Event.is_suspicious.is_(True))
    ).all()
    worst = max((s for s in worst if s in rank), key=rank.get, default=None)
    if worst:
        inv = db.get(Investigation, investigation_id)
        inv.severity = worst
        db.commit()

    return {
        "investigationId": investigation_id,
        "filesParsed": len(pending),
        "recordsParsed": parsed_records,
        "newEntities": _stat(ent, "new_entities_inserted"),
        "newEvents": _stat(evt, "new_events_inserted"),
        "eventsBySeverity": _stat(evt, "events_by_severity", {}),
        "newCorrelations": _stat(cor, "created"),
        "newAttackPaths": len(paths) if paths else 0,
        "stepsCompleted": steps,
        "errors": errors,
    }
