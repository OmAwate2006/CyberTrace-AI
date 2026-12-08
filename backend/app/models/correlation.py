"""
Correlation Model for CyberTrace AI.
Represents high-order composite threat patterns correlating multiple related events.
"""

from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING, List, Optional
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Integer,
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
    from app.models.correlation_event import CorrelationEvent


class Correlation(Base):
    """High-order composite attack pattern grouping multiple events."""

    __tablename__ = "correlations"

    # Primary Key
    id: Mapped[int] = mapped_column(
        BigInteger, Identity(always=False), primary_key=True
    )

    # Scoped Investigation
    investigation_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )

    # Correlation Pattern Metadata
    rule_name: Mapped[str] = mapped_column(String(150), nullable=False)
    correlation_type: Mapped[str] = mapped_column(String(100), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    confidence_score: Mapped[Optional[Decimal]] = mapped_column(
        Numeric(5, 2), nullable=True
    )
    time_window_seconds: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # Table Constraints & Composite Uniques
    __table_args__ = (
        UniqueConstraint("id", "investigation_id", name="uq_correlations_id_inv"),
        CheckConstraint(
            "correlation_type IN ('TEMPORAL_PROXIMITY', 'CREDENTIAL_PIVOT', 'C2_BEACON', 'DATA_STAGING_EXFIL')",
            name="chk_correlations_type",
        ),
        CheckConstraint(
            "confidence_score IS NULL OR (confidence_score >= 0.00 AND confidence_score <= 100.00)",
            name="chk_correlations_confidence",
        ),
        CheckConstraint(
            "time_window_seconds IS NULL OR time_window_seconds >= 1",
            name="chk_correlations_window",
        ),
    )

    # Relationships
    investigation: Mapped["Investigation"] = relationship(
        "Investigation",
        back_populates="correlations",
        foreign_keys=[investigation_id],
    )
    correlation_events: Mapped[List["CorrelationEvent"]] = relationship(
        "CorrelationEvent",
        back_populates="correlation",
        cascade="all, delete-orphan",
        primaryjoin="and_(CorrelationEvent.correlation_id == Correlation.id, CorrelationEvent.investigation_id == Correlation.investigation_id)",
        foreign_keys="[CorrelationEvent.correlation_id]",
    )
