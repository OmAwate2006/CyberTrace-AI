"""
RawLog Model for CyberTrace AI.
Stores immutable line-by-line raw text of uploaded logs.
"""

from datetime import datetime
from typing import TYPE_CHECKING, List
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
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
    from app.models.uploaded_file import UploadedFile
    from app.models.event import Event
    from app.models.evidence import Evidence


class RawLog(Base):
    """Raw textual log line for forensic audit integrity."""

    __tablename__ = "raw_logs"

    # Primary Key
    id: Mapped[int] = mapped_column(
        BigInteger, Identity(always=False), primary_key=True
    )

    # Scoped Investigation & File
    investigation_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )
    uploaded_file_id: Mapped[int] = mapped_column(BigInteger, nullable=False)

    # Log Line Content
    line_number: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_content: Mapped[str] = mapped_column(Text, nullable=False)
    processing_status: Mapped[str] = mapped_column(
        String(50), nullable=False, server_default="PENDING"
    )
    upload_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # Table Constraints & Composite FKs
    __table_args__ = (
        UniqueConstraint(
            "uploaded_file_id", "line_number", name="uq_raw_logs_file_line"
        ),
        UniqueConstraint("id", "investigation_id", name="uq_raw_logs_id_inv"),
        ForeignKeyConstraint(
            ["uploaded_file_id", "investigation_id"],
            ["uploaded_files.id", "uploaded_files.investigation_id"],
            ondelete="CASCADE",
            name="fk_raw_logs_file_inv",
        ),
        CheckConstraint("line_number >= 1", name="chk_raw_logs_line_number"),
        CheckConstraint(
            "processing_status IN ('PENDING', 'PARSED', 'FAILED', 'SKIPPED')",
            name="chk_raw_logs_proc_status",
        ),
    )

    # Relationships
    investigation: Mapped["Investigation"] = relationship(
        "Investigation",
        back_populates="raw_logs",
        foreign_keys=[investigation_id],
    )
    uploaded_file: Mapped["UploadedFile"] = relationship(
        "UploadedFile",
        back_populates="raw_logs",
        primaryjoin="and_(RawLog.uploaded_file_id == UploadedFile.id, RawLog.investigation_id == UploadedFile.investigation_id)",
        foreign_keys=[uploaded_file_id],
    )
    events: Mapped[List["Event"]] = relationship(
        "Event",
        back_populates="raw_log",
        primaryjoin="and_(Event.raw_log_id == RawLog.id, Event.investigation_id == RawLog.investigation_id)",
        foreign_keys="[Event.raw_log_id]",
    )
    evidence_records: Mapped[List["Evidence"]] = relationship(
        "Evidence",
        back_populates="raw_log",
        primaryjoin="and_(Evidence.raw_log_id == RawLog.id, Evidence.investigation_id == RawLog.investigation_id)",
        foreign_keys="[Evidence.raw_log_id]",
    )
