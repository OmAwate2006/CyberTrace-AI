"""
RiskAssessment Model for CyberTrace AI.
Represents quantitative risk scoring targeting entities, attack paths, or overall incidents.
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
    Index,
    Numeric,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

if TYPE_CHECKING:
    from app.models.investigation import Investigation
    from app.models.entity import Entity
    from app.models.attack_path import AttackPath


class RiskAssessment(Base):
    """Formal risk scoring evaluated against entities, paths, or overall incidents."""

    __tablename__ = "risk_assessments"

    # Primary Key
    id: Mapped[int] = mapped_column(
        BigInteger, Identity(always=False), primary_key=True
    )

    # Scoped Investigation
    investigation_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False
    )

    # Assessment Scope & Target
    assessment_type: Mapped[str] = mapped_column(String(50), nullable=False)
    entity_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    attack_path_id: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)

    # Risk Metrics
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False)
    risk_score: Mapped[Decimal] = mapped_column(Numeric(5, 2), nullable=False)
    likelihood_score: Mapped[Optional[Decimal]] = mapped_column(
        Numeric(5, 2), nullable=True
    )
    impact_score: Mapped[Optional[Decimal]] = mapped_column(
        Numeric(5, 2), nullable=True
    )

    # Explanations & Remediation Guidance
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    mitigation_steps: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # Table Constraints & Composite FKs
    __table_args__ = (
        ForeignKeyConstraint(
            ["entity_id", "investigation_id"],
            ["entities.id", "entities.investigation_id"],
            ondelete="CASCADE",
            name="fk_risk_assessment_entity_inv",
        ),
        ForeignKeyConstraint(
            ["attack_path_id", "investigation_id"],
            ["attack_paths.id", "attack_paths.investigation_id"],
            ondelete="CASCADE",
            name="fk_risk_assessment_path_inv",
        ),
        CheckConstraint(
            "assessment_type IN ('ASSET_RISK', 'PATH_RISK', 'INCIDENT_OVERVIEW')",
            name="chk_risk_assessment_type",
        ),
        CheckConstraint(
            "risk_level IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')",
            name="chk_risk_assessment_level",
        ),
        CheckConstraint(
            "risk_score >= 0.00 AND risk_score <= 100.00",
            name="chk_risk_assessment_score_range",
        ),
        CheckConstraint(
            "likelihood_score IS NULL OR (likelihood_score >= 0.00 AND likelihood_score <= 100.00)",
            name="chk_risk_assessment_likelihood",
        ),
        CheckConstraint(
            "impact_score IS NULL OR (impact_score >= 0.00 AND impact_score <= 100.00)",
            name="chk_risk_assessment_impact",
        ),
        CheckConstraint(
            "(risk_score >= 80.00 AND risk_level = 'CRITICAL') OR "
            "(risk_score >= 60.00 AND risk_score < 80.00 AND risk_level = 'HIGH') OR "
            "(risk_score >= 30.00 AND risk_score < 60.00 AND risk_level = 'MEDIUM') OR "
            "(risk_score >= 0.00 AND risk_score < 30.00 AND risk_level = 'LOW')",
            name="chk_risk_assessment_score_consistency",
        ),
        CheckConstraint(
            "(assessment_type = 'ASSET_RISK' AND entity_id IS NOT NULL AND attack_path_id IS NULL) OR "
            "(assessment_type = 'PATH_RISK' AND attack_path_id IS NOT NULL AND entity_id IS NULL) OR "
            "(assessment_type = 'INCIDENT_OVERVIEW' AND entity_id IS NULL AND attack_path_id IS NULL)",
            name="chk_risk_assessment_target",
        ),
        Index("idx_risk_assessments_type", "investigation_id", "assessment_type"),
    )

    # Relationships
    investigation: Mapped["Investigation"] = relationship(
        "Investigation",
        back_populates="risk_assessments",
        foreign_keys=[investigation_id],
    )
    entity: Mapped[Optional["Entity"]] = relationship(
        "Entity",
        back_populates="risk_assessments",
        primaryjoin="and_(RiskAssessment.entity_id == Entity.id, RiskAssessment.investigation_id == Entity.investigation_id)",
        foreign_keys=[entity_id],
    )
    attack_path: Mapped[Optional["AttackPath"]] = relationship(
        "AttackPath",
        back_populates="risk_assessments",
        primaryjoin="and_(RiskAssessment.attack_path_id == AttackPath.id, RiskAssessment.investigation_id == AttackPath.investigation_id)",
        foreign_keys=[attack_path_id],
    )
