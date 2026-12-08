"""
Evidence Model for CyberTrace AI.
Represents explainable forensic proofs, raw log excerpts, and MITRE ATT&CK technique links.
"""

from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Optional
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

if TYPE_CHECKING:
    from app.models.investigation import Investigation
    from app.models.event import Event
    from app.models.raw_log import RawLog
    from app.models.attack_path_step import AttackPathStep


class Evidence(Base):
    """Forensic evidence card supporting SOC analysis and incident reporting."""

    __tablename__ = "evidence"

    # Primary Key
    id: Mapped[int] = mapped_column(
        BigInteger, Identity(always=False), primary_key=True
    )

    # Scoped Investigation
    investigation_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )

    # Evidence Identifiers
    evidence_code: Mapped[str] = mapped_column(String(50), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(50), nullable=False)

    # Corroborating Provenance References
    event_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    raw_log_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    attack_path_step_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, nullable=True
    )

    # Explainable AI & Forensic Content
    raw_log_excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    ai_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    confidence_score: Mapped[Optional[Decimal]] = mapped_column(
        Numeric(5, 2), nullable=True
    )
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # Table Constraints & Composite FKs with Column-Specific SET NULL
    __table_args__ = (
        UniqueConstraint(
            "investigation_id", "evidence_code", name="uq_evidence_code_inv"
        ),
        ForeignKeyConstraint(
            ["event_id", "investigation_id"],
            ["events.id", "events.investigation_id"],
            ondelete="SET NULL (event_id)",
            name="fk_evidence_event_inv",
        ),
        ForeignKeyConstraint(
            ["raw_log_id", "investigation_id"],
            ["raw_logs.id", "raw_logs.investigation_id"],
            ondelete="SET NULL (raw_log_id)",
            name="fk_evidence_raw_log_inv",
        ),
        ForeignKeyConstraint(
            ["attack_path_step_id", "investigation_id"],
            ["attack_path_steps.id", "attack_path_steps.investigation_id"],
            ondelete="SET NULL (attack_path_step_id)",
            name="fk_evidence_path_step_inv",
        ),
        CheckConstraint(
            "evidence_type IN ('MALICIOUS_PROCESS', 'LATERAL_PIVOT', 'CREDENTIAL_DUMP', 'EXFILTRATION_BEACON')",
            name="chk_evidence_type",
        ),
        CheckConstraint(
            "confidence_score IS NULL OR (confidence_score >= 0.00 AND confidence_score <= 100.00)",
            name="chk_evidence_confidence",
        ),
    )

    # Relationships
    investigation: Mapped["Investigation"] = relationship(
        "Investigation",
        back_populates="evidence_records",
        foreign_keys=[investigation_id],
    )
    event: Mapped[Optional["Event"]] = relationship(
        "Event",
        back_populates="evidence_records",
        primaryjoin="and_(Evidence.event_id == Event.id, Evidence.investigation_id == Event.investigation_id)",
        foreign_keys=[event_id],
    )
    raw_log: Mapped[Optional["RawLog"]] = relationship(
        "RawLog",
        back_populates="evidence_records",
        primaryjoin="and_(Evidence.raw_log_id == RawLog.id, Evidence.investigation_id == RawLog.investigation_id)",
        foreign_keys=[raw_log_id],
    )
    attack_path_step: Mapped[Optional["AttackPathStep"]] = relationship(
        "AttackPathStep",
        back_populates="evidence_records",
        primaryjoin="and_(Evidence.attack_path_step_id == AttackPathStep.id, Evidence.investigation_id == AttackPathStep.investigation_id)",
        foreign_keys=[attack_path_step_id],
    )
