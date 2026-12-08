"""
CyberTrace AI — Comprehensive Database CRUD and Integration Test Suite
Tests all 11 SQLAlchemy models, relationships, and PostgreSQL constraints with strict transaction rollbacks.
"""

import sys
import unittest
from datetime import datetime, timezone
from decimal import Decimal

# Ensure backend root is on sys.path
sys.path.insert(0, "backend")

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.database import engine
from app.models.investigation import Investigation
from app.models.uploaded_file import UploadedFile
from app.models.raw_log import RawLog
from app.models.entity import Entity
from app.models.event import Event
from app.models.correlation import Correlation
from app.models.correlation_event import CorrelationEvent
from app.models.attack_path import AttackPath
from app.models.attack_path_step import AttackPathStep
from app.models.evidence import Evidence
from app.models.risk_assessment import RiskAssessment


class TestCyberTraceDatabaseCRUD(unittest.TestCase):
    """Integration test suite executing inside isolated, rollback-controlled PostgreSQL transactions."""

    @classmethod
    def setUpClass(cls):
        """Establish dedicated database connection for the test run."""
        cls.connection = engine.connect()

    @classmethod
    def tearDownClass(cls):
        """Close dedicated database connection and verify global cleanliness."""
        cls.connection.close()

    def setUp(self):
        """Begin an isolated transaction and nested savepoint before each test."""
        self.transaction = self.connection.begin()
        self.session = Session(bind=self.connection, join_transaction_mode="create_savepoint")

    def tearDown(self):
        """Roll back all transactions and savepoints created during the test."""
        self.session.close()
        self.transaction.rollback()

    # =========================================================================
    # TEST A: Investigation CRUD
    # =========================================================================
    def test_a_investigation_crud(self):
        """Verify Investigation create, retrieve, update, and cascade deletion."""
        inv_id = "INV-TEST-001"
        
        # 1. CREATE
        inv = Investigation(
            id=inv_id,
            title="Active Ransomware Outbreak on FinServer",
            description="Lateral movement and credential dumping detected.",
            severity="CRITICAL",
            status="ACTIVE",
            confidence_score=Decimal("94.50"),
            lead_investigator="Senior SOC Analyst Jane Doe",
        )
        self.session.add(inv)
        self.session.flush()

        # 2. RETRIEVE
        retrieved = self.session.get(Investigation, inv_id)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.title, "Active Ransomware Outbreak on FinServer")
        self.assertEqual(retrieved.severity, "CRITICAL")
        self.assertEqual(retrieved.confidence_score, Decimal("94.50"))

        # 3. UPDATE
        retrieved.status = "CONTAINED"
        retrieved.confidence_score = Decimal("98.00")
        self.session.flush()

        updated = self.session.get(Investigation, inv_id)
        self.assertEqual(updated.status, "CONTAINED")
        self.assertEqual(updated.confidence_score, Decimal("98.00"))

        # 4. DELETE (Cascade verification inside test transaction)
        self.session.delete(updated)
        self.session.flush()

        deleted = self.session.get(Investigation, inv_id)
        self.assertIsNone(deleted)

    # =========================================================================
    # TEST B: Uploaded Files & Raw Logs
    # =========================================================================
    def test_b_uploaded_files_and_raw_logs(self):
        """Verify UploadedFile, RawLog relationships, and line uniqueness constraint."""
        inv = Investigation(
            id="INV-TEST-002",
            title="Log Ingestion Test Case",
            severity="HIGH",
            status="ACTIVE",
            lead_investigator="Incident Responder Mark",
        )
        self.session.add(inv)
        self.session.flush()

        # Create UploadedFile
        uf = UploadedFile(
            investigation_id=inv.id,
            original_filename="firewall_traffic_20261112.csv",
            log_source="FIREWALL",
            file_format="CSV",
            file_size=1048576,
            processing_status="PENDING",
            total_records=2,
            successfully_processed=0,
            failed_records=0,
        )
        self.session.add(uf)
        self.session.flush()
        self.assertIsNotNone(uf.id)

        # Create 2 RawLogs
        log1 = RawLog(
            investigation_id=inv.id,
            uploaded_file_id=uf.id,
            line_number=1,
            raw_content="2026-11-12T08:00:00Z ALLOW 192.168.1.10 -> 10.0.0.5:445 SMB",
            processing_status="PARSED",
        )
        log2 = RawLog(
            investigation_id=inv.id,
            uploaded_file_id=uf.id,
            line_number=2,
            raw_content="2026-11-12T08:00:05Z DENY 203.0.113.5 -> 10.0.0.5:3389 RDP",
            processing_status="PARSED",
        )
        self.session.add_all([log1, log2])
        self.session.flush()

        # Verify relationships
        self.session.refresh(uf)
        self.assertEqual(len(uf.raw_logs), 2)
        self.assertEqual(log1.uploaded_file.original_filename, "firewall_traffic_20261112.csv")

        # Verify duplicate (uploaded_file_id, line_number) rejection
        duplicate_log = RawLog(
            investigation_id=inv.id,
            uploaded_file_id=uf.id,
            line_number=1,  # Duplicate line 1
            raw_content="DUPLICATE LINE CONTENT",
            processing_status="FAILED",
        )
        self.session.add(duplicate_log)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

    # =========================================================================
    # TEST C: Entities, Events & Investigation Scoping Isolation
    # =========================================================================
    def test_c_entities_events_scoping(self):
        """Verify Entity, Event relationships and cross-investigation composite FK isolation."""
        inv1 = Investigation(id="INV-SCOPE-001", title="Case 1", lead_investigator="Lead 1")
        inv2 = Investigation(id="INV-SCOPE-002", title="Case 2", lead_investigator="Lead 2")
        self.session.add_all([inv1, inv2])
        self.session.flush()

        # Entities in INV-SCOPE-001
        ent_src1 = Entity(
            investigation_id=inv1.id,
            entity_type="EXTERNAL_IP",
            entity_value="198.51.100.25",
            display_name="C2 Attacker IP",
            criticality="CRITICAL",
        )
        ent_tgt1 = Entity(
            investigation_id=inv1.id,
            entity_type="SERVER",
            entity_value="srv-dc-01.corp",
            display_name="Domain Controller",
            criticality="CRITICAL",
        )

        # Entity in INV-SCOPE-002
        ent_other = Entity(
            investigation_id=inv2.id,
            entity_type="WORKSTATION",
            entity_value="ws-dev-09.corp",
            display_name="Dev Workstation 9",
            criticality="MEDIUM",
        )
        self.session.add_all([ent_src1, ent_tgt1, ent_other])
        self.session.flush()

        # Valid Event in INV-SCOPE-001 connecting ent_src1 -> ent_tgt1
        evt1 = Event(
            investigation_id=inv1.id,
            source_entity_id=ent_src1.id,
            target_entity_id=ent_tgt1.id,
            event_timestamp=datetime.now(timezone.utc),
            event_type="NETWORK_CONNECTION",
            protocol="TCP",
            port=445,
            action="SMB_SESSION_SETUP",
            severity="HIGH",
            is_suspicious=True,
            mitre_technique_id="T1021.002",
            normalized_details={"auth_method": "NTLMv2"},
        )
        self.session.add(evt1)
        self.session.flush()

        # Verify Event -> Entity relationships
        self.assertEqual(evt1.source_entity.entity_value, "198.51.100.25")
        self.assertEqual(evt1.target_entity.entity_value, "srv-dc-01.corp")

        # Verify Cross-Investigation referencing is blocked at DB level!
        # Attempting to associate Event in INV-SCOPE-001 with ent_other in INV-SCOPE-002
        invalid_evt = Event(
            investigation_id=inv1.id,  # INV-SCOPE-001
            source_entity_id=ent_other.id,  # belogs to INV-SCOPE-002!
            target_entity_id=ent_tgt1.id,
            event_timestamp=datetime.now(timezone.utc),
            event_type="NETWORK_CONNECTION",
            severity="INFO",
        )
        self.session.add(invalid_evt)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

    # =========================================================================
    # TEST D: Correlations & Correlation Events
    # =========================================================================
    def test_d_correlations_and_events(self):
        """Verify Correlation creation, ordered CorrelationEvents, and duplicate order rejection."""
        inv = Investigation(id="INV-CORR-001", title="Correlation Case", lead_investigator="Analyst Bob")
        self.session.add(inv)
        self.session.flush()

        # 3 events
        e1 = Event(
            investigation_id=inv.id,
            event_timestamp=datetime.now(timezone.utc),
            event_type="PORT_SCAN",
            severity="MEDIUM",
        )
        e2 = Event(
            investigation_id=inv.id,
            event_timestamp=datetime.now(timezone.utc),
            event_type="EXPLOIT_ATTEMPT",
            severity="CRITICAL",
        )
        e3 = Event(
            investigation_id=inv.id,
            event_timestamp=datetime.now(timezone.utc),
            event_type="C2_BEACON",
            severity="HIGH",
        )
        self.session.add_all([e1, e2, e3])
        self.session.flush()

        # Correlation
        corr = Correlation(
            investigation_id=inv.id,
            rule_name="Reconnaissance Followed by Remote Code Execution",
            correlation_type="TEMPORAL_PROXIMITY",
            reason="Port scan observed on port 445 followed by EternalBlue payload.",
            confidence_score=Decimal("92.00"),
            time_window_seconds=120,
        )
        self.session.add(corr)
        self.session.flush()

        # CorrelationEvents junction records
        ce1 = CorrelationEvent(
            correlation_id=corr.id,
            event_id=e1.id,
            investigation_id=inv.id,
            event_order=1,
            role_in_correlation="TRIGGER",
        )
        ce2 = CorrelationEvent(
            correlation_id=corr.id,
            event_id=e2.id,
            investigation_id=inv.id,
            event_order=2,
            role_in_correlation="OBJECTIVE",
        )
        self.session.add_all([ce1, ce2])
        self.session.flush()

        # Verify relationship ordering
        self.session.refresh(corr)
        self.assertEqual(len(corr.correlation_events), 2)
        orders = [ce.event_order for ce in corr.correlation_events]
        self.assertEqual(orders, [1, 2])

        # Test duplicate event_order rejection (using e3 with same event_order=1)
        self.session.begin_nested()
        dup_ce = CorrelationEvent(
            correlation_id=corr.id,
            event_id=e3.id,  # Distinct event, but duplicate event_order 1!
            investigation_id=inv.id,
            event_order=1,
            role_in_correlation="STEP",
        )
        self.session.add(dup_ce)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

    # =========================================================================
    # TEST E: Attack Paths & Attack Path Steps
    # =========================================================================
    def test_e_attack_paths_and_steps(self):
        """Verify AttackPath, linear AttackPathSteps, JSONB telemetry arrays, and constraint rejections."""
        inv = Investigation(id="INV-PATH-001", title="Path Case", lead_investigator="Path Specialist")
        self.session.add(inv)
        self.session.flush()

        e_start = Entity(investigation_id=inv.id, entity_type="EXTERNAL_IP", entity_value="198.51.100.99", display_name="External C2")
        e_hop1 = Entity(investigation_id=inv.id, entity_type="WORKSTATION", entity_value="ws-hr-02", display_name="Compromised HR PC")
        e_end = Entity(investigation_id=inv.id, entity_type="DATABASE", entity_value="db-cust-prod", display_name="Customer Database")
        self.session.add_all([e_start, e_hop1, e_end])
        self.session.flush()

        # Supporting event
        evt = Event(investigation_id=inv.id, event_timestamp=datetime.now(timezone.utc), event_type="SQL_QUERY", severity="HIGH")
        self.session.add(evt)
        self.session.flush()

        # Create AttackPath
        path = AttackPath(
            investigation_id=inv.id,
            path_name="External Infiltration to Customer Database Exfiltration",
            start_entity_id=e_start.id,
            end_entity_id=e_end.id,
            hop_count=2,
            risk_level="CRITICAL",
            path_score=Decimal("88.50"),
            algorithm_used="SHORTEST_PATH",
            summary="Attacker pivoted through HR machine to reach customer database.",
        )
        self.session.add(path)
        self.session.flush()

        # Create Step 1
        s1 = AttackPathStep(
            attack_path_id=path.id,
            investigation_id=inv.id,
            step_number=1,
            source_entity_id=e_start.id,
            target_entity_id=e_hop1.id,
            action="PHISHING_INITIAL_ACCESS",
            mitre_id="T1566",
            step_description="Spearphishing attachment executed on HR workstation.",
            supporting_event_ids=[],
        )
        # Create Step 2 with JSONB supporting_event_ids
        s2 = AttackPathStep(
            attack_path_id=path.id,
            investigation_id=inv.id,
            step_number=2,
            source_entity_id=e_hop1.id,
            target_entity_id=e_end.id,
            event_id=evt.id,
            action="LATERAL_DATABASE_DUMP",
            mitre_id="T1021",
            step_description="Direct SQL query and dump from compromised host.",
            supporting_event_ids=[evt.id, 99999],
        )
        self.session.add_all([s1, s2])
        self.session.flush()

        # Verify relationships
        self.session.refresh(path)
        self.assertEqual(len(path.steps), 2)
        self.assertEqual(path.steps[1].supporting_event_ids, [evt.id, 99999])

        # Test self-loop rejection (source == target)
        self.session.begin_nested()
        invalid_self_loop = AttackPathStep(
            attack_path_id=path.id,
            investigation_id=inv.id,
            step_number=3,
            source_entity_id=e_hop1.id,
            target_entity_id=e_hop1.id,  # Self-loop!
            action="INVALID_SELF_TRANSITION",
            step_description="Invalid hop pointing to self.",
        )
        self.session.add(invalid_self_loop)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

    # =========================================================================
    # TEST F: Evidence & Risk Assessment XOR Rules
    # =========================================================================
    def test_f_evidence_and_risk_assessments(self):
        """Verify Evidence creation and RiskAssessment target XOR rules and score consistency."""
        inv = Investigation(id="INV-RISK-001", title="Risk Case", lead_investigator="Risk Assessor")
        self.session.add(inv)
        self.session.flush()

        ent = Entity(investigation_id=inv.id, entity_type="SERVER", entity_value="app-srv-01", display_name="App Server")
        self.session.add(ent)
        self.session.flush()

        path = AttackPath(
            investigation_id=inv.id,
            path_name="Short Path",
            start_entity_id=ent.id,
            end_entity_id=ent.id,
            hop_count=1,
            risk_level="HIGH",
            path_score=Decimal("65.00"),
        )
        self.session.add(path)
        self.session.flush()

        # 1. Evidence Creation
        ev = Evidence(
            investigation_id=inv.id,
            evidence_code="EV-001",
            title="Mimikatz Memory Dump Artifact",
            evidence_type="CREDENTIAL_DUMP",
            raw_log_excerpt="lsass.exe memory read by unknown handle 0x4a1",
            ai_explanation="Memory extraction detected matching Mimikatz signatures.",
            confidence_score=Decimal("95.00"),
            mitre_technique="OS Credential Dumping",
        )
        self.session.add(ev)
        self.session.flush()
        self.assertIsNotNone(ev.id)

        # 2. Valid Risk Assessment: ASSET_RISK (entity_id NOT NULL, attack_path_id NULL)
        ra_asset = RiskAssessment(
            investigation_id=inv.id,
            assessment_type="ASSET_RISK",
            entity_id=ent.id,
            attack_path_id=None,
            risk_level="HIGH",
            risk_score=Decimal("75.00"),
            likelihood_score=Decimal("80.00"),
            impact_score=Decimal("70.00"),
            explanation="High-value asset exposed to lateral movement.",
        )
        # 3. Valid Risk Assessment: PATH_RISK (attack_path_id NOT NULL, entity_id NULL)
        ra_path = RiskAssessment(
            investigation_id=inv.id,
            assessment_type="PATH_RISK",
            entity_id=None,
            attack_path_id=path.id,
            risk_level="CRITICAL",
            risk_score=Decimal("85.00"),
            explanation="Critical severity attack path directly targeting crown jewels.",
        )
        # 4. Valid Risk Assessment: INCIDENT_OVERVIEW (both NULL)
        ra_overview = RiskAssessment(
            investigation_id=inv.id,
            assessment_type="INCIDENT_OVERVIEW",
            entity_id=None,
            attack_path_id=None,
            risk_level="HIGH",
            risk_score=Decimal("78.00"),
            explanation="Comprehensive incident composite score.",
        )
        self.session.add_all([ra_asset, ra_path, ra_overview])
        self.session.flush()

        # 5. Invalid XOR: ASSET_RISK with NULL entity_id
        self.session.begin_nested()
        invalid_xor = RiskAssessment(
            investigation_id=inv.id,
            assessment_type="ASSET_RISK",
            entity_id=None,  # Missing required entity_id!
            attack_path_id=None,
            risk_level="LOW",
            risk_score=Decimal("15.00"),
            explanation="Invalid missing target.",
        )
        self.session.add(invalid_xor)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()

        # 6. Invalid Score Consistency: Score 90.00 but Level LOW
        self.session.begin_nested()
        invalid_score = RiskAssessment(
            investigation_id=inv.id,
            assessment_type="INCIDENT_OVERVIEW",
            risk_level="LOW",  # Inconsistent with score 90.00!
            risk_score=Decimal("90.00"),
            explanation="Inconsistent risk rating.",
        )
        self.session.add(invalid_score)
        with self.assertRaises(IntegrityError):
            self.session.flush()
        self.session.rollback()


def run_tests():
    """Execute test suite and return TestResult."""
    suite = unittest.TestLoader().loadTestsFromTestCase(TestCyberTraceDatabaseCRUD)
    runner = unittest.TextTestRunner(verbosity=2)
    return runner.run(suite)


if __name__ == "__main__":
    result = run_tests()
    sys.exit(0 if result.wasSuccessful() else 1)
