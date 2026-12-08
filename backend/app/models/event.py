"""
Event Model for CyberTrace AI.
Normalized security actions connecting entities as candidate directed graph edges.
"""

from datetime import datetime
from typing import TYPE_CHECKING, List, Optional
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

if TYPE_CHECKING:
    from app.models.investigation import Investigation
    from app.models.raw_log import RawLog
    from app.models.entity import Entity
    from app.models.correlation_event import CorrelationEvent
    from app.models.attack_path_step import AttackPathStep
    from app.models.evidence import Evidence


class Event(Base):
    """Normalized security event acting as a candidate graph edge."""

    __tablename__ = "events"

    # Primary Key
    id: Mapped[int] = mapped_column(
        BigInteger, Identity(always=False), primary_key=True
    )

    # Scoped Investigation
    investigation_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )

    # Provenance and Linked Entities
    raw_log_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    source_entity_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    target_entity_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)

    # Telemetry Attributes
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    protocol: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    # Denormalized Forensic Snapshots
    source_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    dest_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    action: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    # Severity & Detection Indicators
    severity: Mapped[str] = mapped_column(
        String(20), nullable=False, server_default="INFO"
    )
    is_suspicious: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false"
    )
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(
        String(50), nullable=True
    )
    normalized_details: Mapped[dict] = mapped_column(
        JSONB, nullable=False, server_default="{}"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # Table Constraints & Composite FKs with Column-Specific SET NULL
    __table_args__ = (
        UniqueConstraint("id", "investigation_id", name="uq_events_id_inv"),
        ForeignKeyConstraint(
            ["raw_log_id", "investigation_id"],
            ["raw_logs.id", "raw_logs.investigation_id"],
            ondelete="SET NULL (raw_log_id)",
            name="fk_events_raw_log_inv",
        ),
        ForeignKeyConstraint(
            ["source_entity_id", "investigation_id"],
            ["entities.id", "entities.investigation_id"],
            ondelete="SET NULL (source_entity_id)",
            name="fk_events_source_entity_inv",
        ),
        ForeignKeyConstraint(
            ["target_entity_id", "investigation_id"],
            ["entities.id", "entities.investigation_id"],
            ondelete="SET NULL (target_entity_id)",
            name="fk_events_target_entity_inv",
        ),
        CheckConstraint(
            "port IS NULL OR (port >= 1 AND port <= 65535)",
            name="chk_events_port",
        ),
        CheckConstraint(
            "severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')",
            name="chk_events_severity",
        ),
        Index("idx_events_timeline", "investigation_id", event_timestamp.desc()),
        Index(
            "idx_events_graph_edges",
            "investigation_id",
            "source_entity_id",
            "target_entity_id",
        ),
        Index(
            "idx_events_suspicious",
            "investigation_id",
            postgresql_where=(is_suspicious.is_(True)),
        ),
    )

    # Relationships
    investigation: Mapped["Investigation"] = relationship(
        "Investigation",
        back_populates="events",
        foreign_keys=[investigation_id],
    )
    raw_log: Mapped[Optional["RawLog"]] = relationship(
        "RawLog",
        back_populates="events",
        primaryjoin="and_(Event.raw_log_id == RawLog.id, Event.investigation_id == RawLog.investigation_id)",
        foreign_keys=[raw_log_id],
    )
    source_entity: Mapped[Optional["Entity"]] = relationship(
        "Entity",
        back_populates="source_events",
        primaryjoin="and_(Event.source_entity_id == Entity.id, Event.investigation_id == Entity.investigation_id)",
        foreign_keys=[source_entity_id],
    )
    target_entity: Mapped[Optional["Entity"]] = relationship(
        "Entity",
        back_populates="target_events",
        primaryjoin="and_(Event.target_entity_id == Entity.id, Event.investigation_id == Entity.investigation_id)",
        foreign_keys=[target_entity_id],
    )
    correlation_links: Mapped[List["CorrelationEvent"]] = relationship(
        "CorrelationEvent",
        back_populates="event",
        primaryjoin="and_(CorrelationEvent.event_id == Event.id, CorrelationEvent.investigation_id == Event.investigation_id)",
        foreign_keys="[CorrelationEvent.event_id]",
    )
    attack_path_steps: Mapped[List["AttackPathStep"]] = relationship(
        "AttackPathStep",
        back_populates="representative_event",
        primaryjoin="and_(AttackPathStep.event_id == Event.id, AttackPathStep.investigation_id == Event.investigation_id)",
        foreign_keys="[AttackPathStep.event_id]",
    )
    evidence_records: Mapped[List["Evidence"]] = relationship(
        "Evidence",
        back_populates="event",
        primaryjoin="and_(Evidence.event_id == Event.id, Evidence.investigation_id == Event.investigation_id)",
        foreign_keys="[Evidence.event_id]",
    )
