"""
UploadedFile Model for CyberTrace AI.
Represents an ingested batch of log records with processing metrics.
"""

from datetime import datetime
from typing import TYPE_CHECKING, List, Optional
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

if TYPE_CHECKING:
    from app.models.investigation import Investigation
    from app.models.raw_log import RawLog


class UploadedFile(Base):
    """File-level metadata and ingestion accounting metrics."""

    __tablename__ = "uploaded_files"

    # Primary Key
    id: Mapped[int] = mapped_column(
        BigInteger, Identity(always=False), primary_key=True
    )

    # Scoped Investigation
    investigation_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )

    # File Attributes
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_filename: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    log_source: Mapped[str] = mapped_column(String(100), nullable=False)
    file_format: Mapped[str] = mapped_column(String(50), nullable=False)
    file_size: Mapped[int] = mapped_column(BigInteger, nullable=False)

    # Timestamps & Status
    upload_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    processing_status: Mapped[str] = mapped_column(
        String(50), nullable=False, server_default="PENDING"
    )

    # Parsing Accounting Metrics
    total_records: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0"
    )
    successfully_processed: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0"
    )
    failed_records: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0"
    )
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Table Constraints & Indexes
    __table_args__ = (
        UniqueConstraint("id", "investigation_id", name="uq_uploaded_files_id_inv"),
        CheckConstraint(
            "log_source IN ('SIEM_CSV', 'SYSLOG', 'AUTH_LOG', 'FIREWALL', 'EDR')",
            name="chk_files_log_source",
        ),
        CheckConstraint(
            "file_format IN ('CSV', 'JSON', 'SYSLOG')",
            name="chk_files_file_format",
        ),
        CheckConstraint("file_size >= 0", name="chk_files_file_size"),
        CheckConstraint(
            "processing_status IN ('PENDING', 'PROCESSING', 'COMPLETED', 'FAILED')",
            name="chk_files_proc_status",
        ),
        CheckConstraint("total_records >= 0", name="chk_files_total_records"),
        CheckConstraint(
            "successfully_processed >= 0 AND successfully_processed <= total_records",
            name="chk_files_success_records",
        ),
        CheckConstraint(
            "failed_records >= 0 AND failed_records <= total_records",
            name="chk_files_failed_records",
        ),
        CheckConstraint(
            "successfully_processed + failed_records <= total_records",
            name="chk_files_sum_records",
        ),
        CheckConstraint(
            "processing_status <> 'COMPLETED' OR successfully_processed + failed_records = total_records",
            name="chk_files_completed_integrity",
        ),
        Index("idx_files_inv", "investigation_id"),
    )

    # Relationships
    investigation: Mapped["Investigation"] = relationship(
        "Investigation",
        back_populates="uploaded_files",
        foreign_keys=[investigation_id],
    )
    raw_logs: Mapped[List["RawLog"]] = relationship(
        "RawLog",
        back_populates="uploaded_file",
        cascade="all, delete-orphan",
        primaryjoin="and_(RawLog.uploaded_file_id == UploadedFile.id, RawLog.investigation_id == UploadedFile.investigation_id)",
        foreign_keys="[RawLog.uploaded_file_id]",
    )
