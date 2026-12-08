"""
Security Log Uploads Router for CyberTrace AI.
Handles multi-source security log ingestion, forensic validation, storage, and metadata persistence.
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import Investigation
from app.models.uploaded_file import UploadedFile
from app.schemas.upload import (
    ProcessUploadResponse,
    UploadedFileResponse,
    UploadSuccessResponse,
)
from app.services.log_parser_service import LogParserService
from app.services.storage_service import StorageService
from app.services.validation_service import ValidationService

router = APIRouter(tags=["Security Log Uploads"])


@router.post(
    "/api/investigations/{investigation_id}/uploads",
    response_model=UploadSuccessResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload a security log file into an existing investigation",
)
async def upload_security_log(
    investigation_id: str,
    file: UploadFile = File(..., description="Security log file (CSV, JSON, or SYSLOG)"),
    log_source: Optional[str] = Form(
        None,
        description="Telemetry source (SIEM_CSV, SYSLOG, AUTH_LOG, FIREWALL, EDR). Auto-inferred if omitted.",
    ),
    db: Session = Depends(get_db),
):
    """
    Ingest, validate, store, and register a raw security telemetry file.
    - Enforces 10 MB maximum size limit
    - Validates file format and content structure (CSV, JSON, SYSLOG)
    - Rejects binary, executable, and empty files
    - Stores file outside public web root with collision-resistant naming
    - Atomically registers file metadata in PostgreSQL with transactional rollback cleanup
    """
    # 1. Verify that parent investigation exists
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    # 2. Validate file extension
    try:
        ValidationService.validate_extension(file.filename or "")
    except ValueError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err),
        )

    # 3. Read content securely
    try:
        content = await file.read()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to read uploaded file stream.",
        ) from exc

    # 4. Content Inspection & Format Validation
    try:
        detected_format, record_count = ValidationService.validate_and_inspect_content(
            file.filename or "unknown.log", content
        )
    except ValueError as val_err:
        err_msg = str(val_err)
        status_code = (
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            if "exceeds maximum allowed limit" in err_msg
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(status_code=status_code, detail=err_msg)

    # 5. Resolve Log Source
    try:
        resolved_source = ValidationService.resolve_log_source(log_source, detected_format)
    except ValueError as src_err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(src_err),
        )

    # 6. Physical File Storage
    saved_path = None
    try:
        saved_path, stored_filename = StorageService.save_file(
            investigation_id=investigation_id,
            original_filename=file.filename or "security_log.log",
            content=content,
        )
    except Exception as store_err:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Secure storage failure: {str(store_err)}",
        )

    # 7. PostgreSQL Database Ingestion Metadata
    try:
        uploaded_file = UploadedFile(
            investigation_id=investigation_id,
            original_filename=file.filename or "security_log.log",
            stored_filename=stored_filename,
            log_source=resolved_source,
            file_format=detected_format,
            file_size=len(content),
            processing_status="PENDING",
            total_records=record_count,
            successfully_processed=0,
            failed_records=0,
            error_message=None,
        )
        db.add(uploaded_file)
        db.commit()
        db.refresh(uploaded_file)
    except Exception as db_exc:
        # Atomic rollback: remove stored physical file to prevent orphaned storage
        db.rollback()
        StorageService.delete_file(saved_path)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database transaction failure while registering upload metadata.",
        ) from db_exc

    return UploadSuccessResponse(
        success=True,
        message=f"Log file '{file.filename}' successfully validated, stored, and queued for processing.",
        file=uploaded_file,
    )


@router.get(
    "/api/investigations/{investigation_id}/uploads",
    response_model=List[UploadedFileResponse],
    summary="List all uploaded security logs for an investigation",
)
def list_investigation_uploads(
    investigation_id: str,
    db: Session = Depends(get_db),
):
    """Retrieve all uploaded files belonging to a specific investigation."""
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    stmt = (
        select(UploadedFile)
        .where(UploadedFile.investigation_id == investigation_id)
        .order_by(UploadedFile.upload_timestamp.desc())
    )
    return db.scalars(stmt).all()


@router.get(
    "/api/uploads/{upload_id}",
    response_model=UploadedFileResponse,
    summary="Retrieve details of a single uploaded file by ID",
)
def get_upload_details(
    upload_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve metadata and ingestion metrics for an uploaded log file."""
    uploaded_file = db.get(UploadedFile, upload_id)
    if not uploaded_file:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Uploaded file with ID '{upload_id}' not found.",
        )
    return uploaded_file


@router.post(
    "/api/uploads/{upload_id}/process",
    response_model=ProcessUploadResponse,
    status_code=status.HTTP_200_OK,
    summary="Parse an uploaded security log file and ingest records into raw_logs",
)
def process_upload_log(
    upload_id: int,
    db: Session = Depends(get_db),
):
    """
    Triggers parsing of raw uploaded telemetry and persists individual log entries into the raw_logs table.
    - Resolves file using persisted stored_filename
    - Parses CSV, JSON, JSON Lines, or SYSLOG formats
    - Ingests raw lines with physical line numbers
    - Enforces strict accounting metrics and idempotent execution
    """
    uploaded_file = db.get(UploadedFile, upload_id)
    if not uploaded_file:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Uploaded file with ID '{upload_id}' not found.",
        )

    if not uploaded_file.stored_filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Uploaded file ID '{upload_id}' has no stored_filename record. Physical file cannot be resolved.",
        )

    try:
        updated_file = LogParserService.process_upload(db=db, upload_id=upload_id)
        return ProcessUploadResponse(
            success=True,
            message=(
                f"Log file '{updated_file.original_filename}' parsed successfully. "
                f"{updated_file.successfully_processed} records ingested into raw_logs."
            ),
            upload=updated_file,
        )
    except FileNotFoundError as fnf_err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(fnf_err),
        )
    except RuntimeError as r_err:
        if "currently being processed" in str(r_err):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(r_err),
            )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(r_err),
        )
    except ValueError as v_err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(v_err),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Internal error processing log upload: {str(exc)}",
        )


@router.delete(
    "/api/uploads/{upload_id}",
    status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
    summary="Individual uploaded log deletion policy enforcement",
)
def delete_uploaded_file(upload_id: int):
    """
    Enforces forensic retention policy:
    Individual deletion of ingested telemetry logs is restricted to prevent forensic evidence tampering.
    Uploaded files are purged strictly in accordance with case-level lifecycle management when an
    entire investigation is deleted.
    """
    raise HTTPException(
        status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
        detail=(
            "Individual deletion of uploaded security logs is restricted by CyberTrace AI "
            "forensic retention policy. Security logs serve as immutable forensic evidence "
            "and can only be purged as part of full investigation deletion."
        ),
    )

