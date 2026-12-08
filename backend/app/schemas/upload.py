"""
Upload Pydantic Schemas for CyberTrace AI.
Defines schemas for security log uploads and metadata responses.
"""

from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, ConfigDict


class UploadedFileResponse(BaseModel):
    """Schema representing an ingested security log file and its processing status."""
    id: int = Field(..., description="Unique uploaded file identifier")
    investigation_id: str = Field(..., description="Associated investigation ID")
    original_filename: str = Field(..., description="Original filename submitted by user")
    stored_filename: Optional[str] = Field(None, description="Physical on-disk stored filename")
    log_source: str = Field(..., description="Log telemetry source (SIEM_CSV, SYSLOG, AUTH_LOG, FIREWALL, EDR)")
    file_format: str = Field(..., description="Detected and verified file format (CSV, JSON, SYSLOG)")
    file_size: int = Field(..., ge=0, description="Size of file in bytes")
    upload_timestamp: datetime = Field(..., description="Timestamp when file was uploaded and stored")
    processing_status: str = Field(..., description="Processing status (PENDING, PROCESSING, COMPLETED, FAILED)")
    total_records: int = Field(..., ge=0, description="Total verified log record count")
    successfully_processed: int = Field(0, ge=0, description="Count of successfully processed records")
    failed_records: int = Field(0, ge=0, description="Count of failed or rejected records")
    error_message: Optional[str] = Field(None, description="Diagnostic error message if processing failed")

    model_config = ConfigDict(from_attributes=True)


class UploadSuccessResponse(BaseModel):
    """Structured response returned upon successful file upload and registration."""
    success: bool = True
    message: str = "Security log file uploaded, validated, and stored successfully."
    file: UploadedFileResponse


class ProcessUploadResponse(BaseModel):
    """Structured response returned upon parsing and raw log ingestion."""
    success: bool = True
    message: str = "Log file parsed and raw records ingested into database successfully."
    upload: UploadedFileResponse
