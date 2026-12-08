"""
Entity Model for CyberTrace AI.
Represents graph nodes: attacker IPs, user accounts, workstations, servers, and databases.
"""

from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING, List, Optional
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Numeric,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

if TYPE_CHECKING:
    from app.models.investigation import Investigation
    from app.models.event import Event
    from app.models.attack_path import AttackPath
    from app.models.attack_path_step import AttackPathStep
    from app.models.risk_assessment import RiskAssessment


class Entity(Base):
    """Network asset, host, IP, or identity acting as a graph node."""

    __tablename__ = "entities"

    # Primary Key
    id: Mapped[int] = mapped_column(
        BigInteger, Identity(always=False), primary_key=True
    )

    # Scoped Investigation
    investigation_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )

    # Entity Attributes
    entity_type: Mapped[str] = mapped_column(String(50), nullable=False)
    entity_value: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    criticality: Mapped[str] = mapped_column(
        String(20), nullable=False, server_default="MEDIUM"
    )
    risk_score: Mapped[Optional[Decimal]] = mapped_column(
        Numeric(5, 2), nullable=True
    )
    is_compromised: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false"
    )
    is_quarantined: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false"
    )
    metadata_json: Mapped[dict] = mapped_column(
        JSONB, nullable=False, server_default="{}"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # Table Constraints & Composite Uniques
    __table_args__ = (
        UniqueConstraint("id", "investigation_id", name="uq_entities_id_inv"),
        UniqueConstraint(
            "investigation_id",
            "entity_type",
            "entity_value",
            name="uq_entities_inv_type_val",
        ),
        CheckConstraint(
            "entity_type IN ('EXTERNAL_IP', 'USER_ACCOUNT', 'WORKSTATION', 'SERVER', 'DATABASE')",
            name="chk_entities_type",
        ),
        CheckConstraint(
            "criticality IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')",
            name="chk_entities_criticality",
        ),
        CheckConstraint(
            "risk_score IS NULL OR (risk_score >= 0.00 AND risk_score <= 100.00)",
            name="chk_entities_risk_score",
        ),
    )

    # Relationships
    investigation: Mapped["Investigation"] = relationship(
        "Investigation",
        back_populates="entities",
        foreign_keys=[investigation_id],
    )
    source_events: Mapped[List["Event"]] = relationship(
        "Event",
        back_populates="source_entity",
        primaryjoin="and_(Event.source_entity_id == Entity.id, Event.investigation_id == Entity.investigation_id)",
        foreign_keys="[Event.source_entity_id]",
    )
    target_events: Mapped[List["Event"]] = relationship(
        "Event",
        back_populates="target_entity",
        primaryjoin="and_(Event.target_entity_id == Entity.id, Event.investigation_id == Entity.investigation_id)",
        foreign_keys="[Event.target_entity_id]",
    )
    start_attack_paths: Mapped[List["AttackPath"]] = relationship(
        "AttackPath",
        back_populates="start_entity",
        primaryjoin="and_(AttackPath.start_entity_id == Entity.id, AttackPath.investigation_id == Entity.investigation_id)",
        foreign_keys="[AttackPath.start_entity_id]",
    )
    end_attack_paths: Mapped[List["AttackPath"]] = relationship(
        "AttackPath",
        back_populates="end_entity",
        primaryjoin="and_(AttackPath.end_entity_id == Entity.id, AttackPath.investigation_id == Entity.investigation_id)",
        foreign_keys="[AttackPath.end_entity_id]",
    )
    source_path_steps: Mapped[List["AttackPathStep"]] = relationship(
        "AttackPathStep",
        back_populates="source_entity",
        primaryjoin="and_(AttackPathStep.source_entity_id == Entity.id, AttackPathStep.investigation_id == Entity.investigation_id)",
        foreign_keys="[AttackPathStep.source_entity_id]",
    )
    target_path_steps: Mapped[List["AttackPathStep"]] = relationship(
        "AttackPathStep",
        back_populates="target_entity",
        primaryjoin="and_(AttackPathStep.target_entity_id == Entity.id, AttackPathStep.investigation_id == Entity.investigation_id)",
        foreign_keys="[AttackPathStep.target_entity_id]",
    )
    risk_assessments: Mapped[List["RiskAssessment"]] = relationship(
        "RiskAssessment",
        back_populates="entity",
        primaryjoin="and_(RiskAssessment.entity_id == Entity.id, RiskAssessment.investigation_id == Entity.investigation_id)",
        foreign_keys="[RiskAssessment.entity_id]",
    )
