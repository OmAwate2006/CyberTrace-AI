"""
CorrelationEvent Model for CyberTrace AI.
Junction model mapping N ordered events to a correlation within the same investigation.
"""

from typing import TYPE_CHECKING
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    ForeignKeyConstraint,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

if TYPE_CHECKING:
    from app.models.correlation import Correlation
    from app.models.event import Event


class CorrelationEvent(Base):
    """Ordered event participating in a composite correlation chain."""

    __tablename__ = "correlation_events"

    # Composite Primary Key
    correlation_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    event_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)

    # Scoped Investigation Key
    investigation_id: Mapped[str] = mapped_column(String(50), nullable=False)

    # Ordering & Role in Chain
    event_order: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="1"
    )
    role_in_correlation: Mapped[str] = mapped_column(
        String(50), nullable=False, server_default="STEP"
    )

    # Table Constraints & Composite FKs
    __table_args__ = (
        UniqueConstraint(
            "correlation_id", "event_order", name="uq_correlation_events_order"
        ),
        ForeignKeyConstraint(
            ["correlation_id", "investigation_id"],
            ["correlations.id", "correlations.investigation_id"],
            ondelete="CASCADE",
            name="fk_corr_events_correlation_inv",
        ),
        ForeignKeyConstraint(
            ["event_id", "investigation_id"],
            ["events.id", "events.investigation_id"],
            ondelete="CASCADE",
            name="fk_corr_events_event_inv",
        ),
        CheckConstraint("event_order >= 1", name="chk_corr_events_order"),
        CheckConstraint(
            "role_in_correlation IN ('TRIGGER', 'PIVOT', 'INTERMEDIATE', 'OBJECTIVE')",
            name="chk_corr_events_role",
        ),
    )

    # Relationships
    correlation: Mapped["Correlation"] = relationship(
        "Correlation",
        back_populates="correlation_events",
        primaryjoin="and_(CorrelationEvent.correlation_id == Correlation.id, CorrelationEvent.investigation_id == Correlation.investigation_id)",
        foreign_keys=[correlation_id],
    )
    event: Mapped["Event"] = relationship(
        "Event",
        back_populates="correlation_links",
        primaryjoin="and_(CorrelationEvent.event_id == Event.id, CorrelationEvent.investigation_id == Event.investigation_id)",
        foreign_keys=[event_id],
    )
