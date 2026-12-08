"""
AttackPath Model for CyberTrace AI.
Represents reconstructed multi-hop causal attack sequences.
"""

from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING, List, Optional
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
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
    from app.models.entity import Entity
    from app.models.attack_path_step import AttackPathStep
    from app.models.risk_assessment import RiskAssessment


class AttackPath(Base):
    """Reconstructed end-to-end multi-hop causal attack path."""

    __tablename__ = "attack_paths"

    # Primary Key
    id: Mapped[int] = mapped_column(
        BigInteger, Identity(always=False), primary_key=True
    )

    # Scoped Investigation
    investigation_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )

    # Path Details
    path_name: Mapped[str] = mapped_column(String(255), nullable=False)
    start_entity_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    end_entity_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    hop_count: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(
        String(20), nullable=False, server_default="HIGH"
    )
    path_score: Mapped[Optional[Decimal]] = mapped_column(
        Numeric(5, 2), nullable=True
    )
    algorithm_used: Mapped[str] = mapped_column(
        String(50), nullable=False, server_default="SHORTEST_PATH"
    )
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # Table Constraints & Composite FKs with Deferred Protection
    __table_args__ = (
        UniqueConstraint("id", "investigation_id", name="uq_attack_paths_id_inv"),
        ForeignKeyConstraint(
            ["start_entity_id", "investigation_id"],
            ["entities.id", "entities.investigation_id"],
            ondelete="NO ACTION",
            deferrable=True,
            initially="DEFERRED",
            name="fk_attack_paths_start_entity_inv",
        ),
        ForeignKeyConstraint(
            ["end_entity_id", "investigation_id"],
            ["entities.id", "entities.investigation_id"],
            ondelete="NO ACTION",
            deferrable=True,
            initially="DEFERRED",
            name="fk_attack_paths_end_entity_inv",
        ),
        CheckConstraint("hop_count >= 1", name="chk_attack_paths_hop_count"),
        CheckConstraint(
            "risk_level IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')",
            name="chk_attack_paths_risk_level",
        ),
        CheckConstraint(
            "path_score IS NULL OR (path_score >= 0.00 AND path_score <= 100.00)",
            name="chk_attack_paths_score_range",
        ),
        CheckConstraint(
            "algorithm_used IN ('SHORTEST_PATH', 'ALL_SIMPLE_PATHS', 'WEIGHTED_DIJKSTRA')",
            name="chk_attack_paths_algorithm",
        ),
        CheckConstraint(
            "path_score IS NULL OR "
            "(path_score >= 80.00 AND risk_level = 'CRITICAL') OR "
            "(path_score >= 60.00 AND path_score < 80.00 AND risk_level = 'HIGH') OR "
            "(path_score >= 30.00 AND path_score < 60.00 AND risk_level = 'MEDIUM') OR "
            "(path_score >= 0.00 AND path_score < 30.00 AND risk_level = 'LOW')",
            name="chk_attack_paths_score_consistency",
        ),
    )

    # Relationships
    investigation: Mapped["Investigation"] = relationship(
        "Investigation",
        back_populates="attack_paths",
        foreign_keys=[investigation_id],
    )
    start_entity: Mapped["Entity"] = relationship(
        "Entity",
        back_populates="start_attack_paths",
        primaryjoin="and_(AttackPath.start_entity_id == Entity.id, AttackPath.investigation_id == Entity.investigation_id)",
        foreign_keys=[start_entity_id],
    )
    end_entity: Mapped["Entity"] = relationship(
        "Entity",
        back_populates="end_attack_paths",
        primaryjoin="and_(AttackPath.end_entity_id == Entity.id, AttackPath.investigation_id == Entity.investigation_id)",
        foreign_keys=[end_entity_id],
    )
    steps: Mapped[List["AttackPathStep"]] = relationship(
        "AttackPathStep",
        back_populates="attack_path",
        cascade="all, delete-orphan",
        primaryjoin="and_(AttackPathStep.attack_path_id == AttackPath.id, AttackPathStep.investigation_id == AttackPath.investigation_id)",
        foreign_keys="[AttackPathStep.attack_path_id]",
    )
    risk_assessments: Mapped[List["RiskAssessment"]] = relationship(
        "RiskAssessment",
        back_populates="attack_path",
        cascade="all, delete-orphan",
        primaryjoin="and_(RiskAssessment.attack_path_id == AttackPath.id, RiskAssessment.investigation_id == AttackPath.investigation_id)",
        foreign_keys="[RiskAssessment.attack_path_id]",
    )
