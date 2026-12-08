"""
ML Flow Inference Router for CyberTrace AI (Stage 11.5).
Exposes stateless, advisory network-flow inference using trusted Stage 11.4 models.
"""

from fastapi import APIRouter, File, HTTPException, UploadFile, status

from app.schemas.ml_inference import FlowAnalysisResponse
from app.services.ml_inference_service import (
    MLArtifactError,
    MLInferenceService,
    MLInputValidationError,
)

router = APIRouter(tags=["ML Flow Inference"])


@router.post(
    "/api/ml/flow-analysis",
    response_model=FlowAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze CICIDS2017-compatible network flow CSV using trained ML models",
)
async def analyze_network_flows(
    file: UploadFile = File(
        ...,
        description="UTF-8 CSV containing the 28 CICIDS2017 numerical flow features (no label/target columns).",
    ),
):
    """
    Run stateless, advisory ML inference (Random Forest + One-Class SVM) on an uploaded
    network-flow CSV matching the 28-feature CICIDS2017 schema.
    - Does not persist uploaded data or touch PostgreSQL.
    - Does not accept model paths or retrain/modify thresholds.
    """
    try:
        content = await file.read()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to read uploaded CSV stream.",
        ) from exc

    try:
        result = MLInferenceService.analyze_flow_csv(
            filename=file.filename or "",
            content=content,
        )
        return result
    except MLInputValidationError as val_err:
        code = (
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            if val_err.is_too_large
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(status_code=code, detail=str(val_err))
    except MLArtifactError as art_err:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(art_err),
        )
