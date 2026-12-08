"""
AttackPathStep Model for CyberTrace AI.
Represents an ordered linear hop (1..N) along a reconstructed attack path.
"""

from decimal import Decimal
from typing import TYPE_CHECKING, List, Optional
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    ForeignKeyConstraint,
    Identity,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

if TYPE_CHECKING:
    from app.models.attack_path import AttackPath
    from app.models.entity import Entity
    from app.models.event import Event
    from app.models.evidence import Evidence


class AttackPathStep(Base):
    """Linear ordered transition along a reconstructed multi-hop path."""

    __tablename__ = "attack_path_steps"

    # Primary Key
    id: Mapped[int] = mapped_column(
        BigInteger, Identity(always=False), primary_key=True
    )

    # Scoped Path and Investigation
    attack_path_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    investigation_id: Mapped[str] = mapped_column(String(50), nullable=False)

    # Hop Sequence & Participating Entities
    step_number: Mapped[int] = mapped_column(Integer, nullable=False)
    source_entity_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    target_entity_id: Mapped[int] = mapped_column(BigInteger, nullable=False)

    # Supporting Telemetry
    event_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    supporting_event_ids: Mapped[list] = mapped_column(
        JSONB, nullable=False, server_default="[]"
    )

    # Step Forensic Detail
    action: Mapped[str] = mapped_column(String(255), nullable=False)
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mitre_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    causal_confidence: Mapped[Optional[Decimal]] = mapped_column(
        Numeric(5, 2), nullable=True
    )
    step_description: Mapped[str] = mapped_column(Text, nullable=False)
    detection_rule: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)

    # Table Constraints & Composite FKs with Column-Specific SET NULL & Deferred Protection
    __table_args__ = (
        UniqueConstraint(
            "attack_path_id", "step_number", name="uq_path_step_order"
        ),
        UniqueConstraint("id", "investigation_id", name="uq_attack_path_steps_id_inv"),
        ForeignKeyConstraint(
            ["attack_path_id", "investigation_id"],
            ["attack_paths.id", "attack_paths.investigation_id"],
            ondelete="CASCADE",
            name="fk_path_steps_path_inv",
        ),
        ForeignKeyConstraint(
            ["source_entity_id", "investigation_id"],
            ["entities.id", "entities.investigation_id"],
            ondelete="NO ACTION",
            deferrable=True,
            initially="DEFERRED",
            name="fk_path_steps_source_entity_inv",
        ),
        ForeignKeyConstraint(
            ["target_entity_id", "investigation_id"],
            ["entities.id", "entities.investigation_id"],
            ondelete="NO ACTION",
            deferrable=True,
            initially="DEFERRED",
            name="fk_path_steps_target_entity_inv",
        ),
        ForeignKeyConstraint(
            ["event_id", "investigation_id"],
            ["events.id", "events.investigation_id"],
            ondelete="SET NULL (event_id)",
            name="fk_path_steps_event_inv",
        ),
        CheckConstraint(
            "source_entity_id <> target_entity_id",
            name="chk_path_steps_no_self_loop",
        ),
        CheckConstraint("step_number >= 1", name="chk_path_steps_step_number"),
        CheckConstraint(
            "port IS NULL OR (port >= 1 AND port <= 65535)",
            name="chk_path_steps_port",
        ),
        CheckConstraint(
            "causal_confidence IS NULL OR (causal_confidence >= 0.00 AND causal_confidence <= 100.00)",
            name="chk_path_steps_confidence",
        ),
        CheckConstraint(
            "jsonb_typeof(supporting_event_ids) = 'array'",
            name="chk_path_steps_jsonb_array",
        ),
    )

    # Relationships
    attack_path: Mapped["AttackPath"] = relationship(
        "AttackPath",
        back_populates="steps",
        primaryjoin="and_(AttackPathStep.attack_path_id == AttackPath.id, AttackPathStep.investigation_id == AttackPath.investigation_id)",
        foreign_keys=[attack_path_id],
    )
    source_entity: Mapped["Entity"] = relationship(
        "Entity",
        back_populates="source_path_steps",
        primaryjoin="and_(AttackPathStep.source_entity_id == Entity.id, AttackPathStep.investigation_id == Entity.investigation_id)",
        foreign_keys=[source_entity_id],
    )
    target_entity: Mapped["Entity"] = relationship(
        "Entity",
        back_populates="target_path_steps",
        primaryjoin="and_(AttackPathStep.target_entity_id == Entity.id, AttackPathStep.investigation_id == Entity.investigation_id)",
        foreign_keys=[target_entity_id],
    )
    representative_event: Mapped[Optional["Event"]] = relationship(
        "Event",
        back_populates="attack_path_steps",
        primaryjoin="and_(AttackPathStep.event_id == Event.id, AttackPathStep.investigation_id == Event.investigation_id)",
        foreign_keys=[event_id],
    )
    evidence_records: Mapped[List["Evidence"]] = relationship(
        "Evidence",
        back_populates="attack_path_step",
        primaryjoin="and_(Evidence.attack_path_step_id == AttackPathStep.id, Evidence.investigation_id == AttackPathStep.investigation_id)",
        foreign_keys="[Evidence.attack_path_step_id]",
    )
