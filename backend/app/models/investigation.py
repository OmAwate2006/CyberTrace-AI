"""
Investigation Model for CyberTrace AI.
Represents the root incident investigation container.
"""

from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING, List, Optional
from sqlalchemy import (
    CheckConstraint,
    func,
    Numeric,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base, UTCDateTime

if TYPE_CHECKING:
    from app.models.uploaded_file import UploadedFile
    from app.models.raw_log import RawLog
    from app.models.entity import Entity
    from app.models.event import Event
    from app.models.correlation import Correlation
    from app.models.attack_path import AttackPath
    from app.models.evidence import Evidence
    from app.models.risk_assessment import RiskAssessment


class Investigation(Base):
    """Root incident investigation case record."""

    __tablename__ = "investigations"

    # Primary Key
    id: Mapped[str] = mapped_column(String(50), primary_key=True)

    # Incident Metadata
    organization: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(
        String(20), nullable=False, server_default="MEDIUM"
    )
    status: Mapped[str] = mapped_column(
        String(50), nullable=False, server_default="ACTIVE"
    )
    confidence_score: Mapped[Optional[Decimal]] = mapped_column(
        Numeric(5, 2), nullable=True
    )
    lead_investigator: Mapped[str] = mapped_column(String(100), nullable=False)

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime,
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    # Table Constraints
    __table_args__ = (
        CheckConstraint(
            "severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')",
            name="chk_inv_severity",
        ),
        CheckConstraint(
            "status IN ('ACTIVE', 'UNDER_REVIEW', 'CONTAINED', 'RESOLVED')",
            name="chk_inv_status",
        ),
        CheckConstraint(
            "confidence_score IS NULL OR (confidence_score >= 0.00 AND confidence_score <= 100.00)",
            name="chk_inv_confidence",
        ),
    )

    # Relationships (Cascading on Investigation deletion)
    uploaded_files: Mapped[List["UploadedFile"]] = relationship(
        "UploadedFile",
        back_populates="investigation",
        cascade="all, delete-orphan",
        foreign_keys="[UploadedFile.investigation_id]",
    )
    raw_logs: Mapped[List["RawLog"]] = relationship(
        "RawLog",
        back_populates="investigation",
        cascade="all, delete-orphan",
        foreign_keys="[RawLog.investigation_id]",
    )
    entities: Mapped[List["Entity"]] = relationship(
        "Entity",
        back_populates="investigation",
        cascade="all, delete-orphan",
        foreign_keys="[Entity.investigation_id]",
    )
    events: Mapped[List["Event"]] = relationship(
        "Event",
        back_populates="investigation",
        cascade="all, delete-orphan",
        foreign_keys="[Event.investigation_id]",
    )
    correlations: Mapped[List["Correlation"]] = relationship(
        "Correlation",
        back_populates="investigation",
        cascade="all, delete-orphan",
        foreign_keys="[Correlation.investigation_id]",
    )
    attack_paths: Mapped[List["AttackPath"]] = relationship(
        "AttackPath",
        back_populates="investigation",
        cascade="all, delete-orphan",
        foreign_keys="[AttackPath.investigation_id]",
    )
    evidence_records: Mapped[List["Evidence"]] = relationship(
        "Evidence",
        back_populates="investigation",
        cascade="all, delete-orphan",
        foreign_keys="[Evidence.investigation_id]",
    )
    risk_assessments: Mapped[List["RiskAssessment"]] = relationship(
        "RiskAssessment",
        back_populates="investigation",
        cascade="all, delete-orphan",
        foreign_keys="[RiskAssessment.investigation_id]",
    )

