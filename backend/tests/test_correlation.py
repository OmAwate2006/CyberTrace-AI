"""
Stage 9 Correlation Service Regression Suite (Rollback-Isolated).
Executes inside nested PostgreSQL savepoints via engine.connect() and rolls back
all changes on tearDown so cybertrace_db remains completely unmodified.
"""

import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import engine
from app.main import app
from app.models.correlation import Correlation
from app.models.correlation_event import CorrelationEvent
from app.models.entity import Entity
from app.models.event import Event
from app.models.investigation import Investigation
from app.routers.correlations import correlate_events, list_correlations, get_correlation_detail
from app.services.correlation_service import CorrelationService


class TestCorrelationService(unittest.TestCase):
    """Rollback-isolated tests for Stage 9 CorrelationService."""

    @classmethod
    def setUpClass(cls):
        cls.connection = engine.connect()

    @classmethod
    def tearDownClass(cls):
        cls.connection.close()

    def setUp(self):
        self.transaction = self.connection.begin()
        self.db = Session(bind=self.connection, join_transaction_mode="create_savepoint")
        self.inv_id = f"INV-CORR-{uuid.uuid4().hex[:8].upper()}"
        self.other_inv_id = f"INV-CORR-ISO-{uuid.uuid4().hex[:6].upper()}"
        self.db.add(
            Investigation(
                id=self.inv_id,
                title="Correlation Test Case",
                description="Rollback-isolated test",
                severity="HIGH",
                status="ACTIVE",
                lead_investigator="Auditor",
            )
        )
        self.db.add(
            Investigation(
                id=self.other_inv_id,
                title="Isolation Test Case",
                description="Cross-investigation isolation",
                severity="LOW",
                status="ACTIVE",
                lead_investigator="Auditor",
            )
        )
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.transaction.rollback()

    def _add_entity(self, inv_id: str, etype: str, val: str) -> Entity:
        ent = Entity(
            investigation_id=inv_id,
            entity_type=etype,
            entity_value=val,
            display_name=val,
            criticality="HIGH",
            metadata_json={},
        )
        self.db.add(ent)
        self.db.flush()
        return ent

    def _add_event(
        self,
        inv_id: str,
        ts: datetime,
        ev_type: str,
        src_ent: Entity,
        tgt_ent: Entity,
        src_ip: str,
        dst_ip: str,
        user: str = None,
        rule_id: str = "TEST_RULE",
    ) -> Event:
        ev = Event(
            investigation_id=inv_id,
            source_entity_id=src_ent.id,
            target_entity_id=tgt_ent.id,
            event_timestamp=ts,
            event_type=ev_type,
            protocol="HTTPS",
            port=443,
            source_ip=src_ip,
            dest_ip=dst_ip,
            username=user,
            action="ALLOW",
            severity="HIGH",
            is_suspicious=True,
            normalized_details={"rule_id": rule_id},
        )
        self.db.add(ev)
        self.db.flush()
        return ev

    def test_exact_idempotency_and_subset_non_reuse(self):
        """First run creates with reused=0; repeat run reuses exact groups; subset does not match superset."""
        pc01 = self._add_entity(self.inv_id, "WORKSTATION", "PC-01")
        ext = self._add_entity(self.inv_id, "EXTERNAL_IP", "198.51.100.45")
        t0 = datetime(2026, 10, 11, 1, 0, 0, tzinfo=timezone.utc)

        e1 = self._add_event(self.inv_id, t0, "Failed_Logon", ext, pc01, "198.51.100.45", "10.0.1.15", user="jdoe")
        e2 = self._add_event(self.inv_id, t0 + timedelta(minutes=2), "Suspicious_Process_Execution", pc01, ext, "10.0.1.15", "198.51.100.45", user="jdoe")
        e3 = self._add_event(self.inv_id, t0 + timedelta(minutes=4), "Credential_Dumping", pc01, pc01, "10.0.1.15", "10.0.1.15", user="jdoe")
        self.db.commit()

        # Manually pre-insert a 3-event correlation for C1, while a separate investigation/scenario checks exact match
        res1 = CorrelationService.correlate_events_for_investigation(self.db, self.inv_id)
        self.assertGreaterEqual(res1["created"], 1)
        self.assertEqual(res1["reused"], 0)

        # Second run must create 0 and reuse exact count created on first run
        res2 = CorrelationService.correlate_events_for_investigation(self.db, self.inv_id)
        self.assertEqual(res2["created"], 0)
        self.assertEqual(res2["reused"], res1["created"])

        # Now add an event e4 in the same 30-min window -> wait: if we create a fresh inv with superset pre-existing,
        # subset [e1, e2] must NOT reuse superset [e1, e2, e3]!
        sub_inv = f"INV-SUB-{uuid.uuid4().hex[:6].upper()}"
        self.db.add(Investigation(id=sub_inv, title="Subset Check", severity="LOW", status="ACTIVE", lead_investigator="Auditor"))
        s_pc = self._add_entity(sub_inv, "WORKSTATION", "PC-01")
        s_ext = self._add_entity(sub_inv, "EXTERNAL_IP", "198.51.100.45")
        se1 = self._add_event(sub_inv, t0, "Failed_Logon", s_ext, s_pc, "198.51.100.45", "10.0.1.15", user="alice")
        se2 = self._add_event(sub_inv, t0 + timedelta(minutes=1), "Failed_Logon", s_ext, s_pc, "198.51.100.45", "10.0.1.15", user="alice")
        se3 = self._add_event(sub_inv, t0 + timedelta(minutes=2), "Failed_Logon", s_ext, s_pc, "198.51.100.45", "10.0.1.15", user="bob")
        self.db.flush()

        # Pre-create a superset correlation {se1, se2, se3} with rule C1
        sup = Correlation(
            investigation_id=sub_inv,
            rule_name="C1",
            correlation_type="CREDENTIAL_PIVOT",
            reason="Superset C1",
            confidence_score=80.0,
            time_window_seconds=1800,
        )
        self.db.add(sup)
        self.db.flush()
        for idx, ev in enumerate([se1, se2, se3], start=1):
            role = "TRIGGER" if idx == 1 else ("OBJECTIVE" if idx == 3 else "INTERMEDIATE")
            self.db.add(CorrelationEvent(correlation_id=sup.id, event_id=ev.id, investigation_id=sub_inv, event_order=idx, role_in_correlation=role))
        self.db.commit()

        # Running correlation produces C1 group {se1, se2} (for alice). It must NOT reuse superset {se1, se2, se3}!
        sub_res = CorrelationService.correlate_events_for_investigation(self.db, sub_inv)
        self.assertEqual(sub_res["reused"], 0)
        self.assertGreaterEqual(sub_res["created"], 1)
        all_corrs = self.db.scalars(select(Correlation).where(Correlation.investigation_id == sub_inv)).all()
        self.assertGreaterEqual(len(all_corrs), 2)

    def test_c2_beacon_precedence_and_mixed_ip_group_semantics(self):
        """Genuine C2 groups get C2_BEACON (not overwritten by C2 entity rule); mixed groups stay TEMPORAL_PROXIMITY."""
        pc01 = self._add_entity(self.inv_id, "WORKSTATION", "PC-01")
        mail = self._add_entity(self.inv_id, "SERVER", "MAIL-GW-01")
        c2 = self._add_entity(self.inv_id, "EXTERNAL_IP", "198.51.100.45")
        t0 = datetime(2026, 10, 11, 1, 5, 0, tzinfo=timezone.utc)

        # Two genuine C2_Network_Beacon events -> must be classified C2_BEACON (not TEMPORAL_PROXIMITY)
        b1 = self._add_event(self.inv_id, t0, "C2_Network_Beacon", pc01, c2, "10.0.1.15", "198.51.100.45", rule_id="RULE_C2_BEACON")
        b2 = self._add_event(self.inv_id, t0 + timedelta(minutes=2), "C2_Network_Beacon", pc01, c2, "10.0.1.15", "198.51.100.45", rule_id="RULE_SYSLOG_FW_C2")
        # Mixed non-C2 event sharing 198.51.100.45 -> whole mixed group [phish, b1, b2] must NOT be labeled C2_BEACON
        phish = self._add_event(self.inv_id, t0 - timedelta(minutes=1), "Phishing_Email_Delivery", c2, mail, "198.51.100.45", "10.0.0.10", rule_id="RULE_PHISHING_ATTACHMENT")
        self.db.commit()

        CorrelationService.correlate_events_for_investigation(self.db, self.inv_id)
        corrs = self.db.scalars(select(Correlation).where(Correlation.investigation_id == self.inv_id)).all()

        c2_beacon_groups = [c for c in corrs if c.correlation_type == "C2_BEACON"]
        self.assertGreaterEqual(len(c2_beacon_groups), 1)
        for cg in c2_beacon_groups:
            member_ids = {
                l.event_id
                for l in self.db.scalars(select(CorrelationEvent).where(CorrelationEvent.correlation_id == cg.id)).all()
            }
            self.assertEqual(member_ids, {b1.id, b2.id})

        # Ensure mixed group containing phish is TEMPORAL_PROXIMITY, not C2_BEACON
        for cg in corrs:
            member_ids = {
                l.event_id
                for l in self.db.scalars(select(CorrelationEvent).where(CorrelationEvent.correlation_id == cg.id)).all()
            }
            if phish.id in member_ids:
                self.assertEqual(cg.correlation_type, "TEMPORAL_PROXIMITY")

    def test_cross_investigation_isolation_and_window(self):
        """Events >30 min apart do not correlate; other investigations remain isolated."""
        pc01 = self._add_entity(self.inv_id, "WORKSTATION", "PC-01")
        c2 = self._add_entity(self.inv_id, "EXTERNAL_IP", "198.51.100.45")
        t0 = datetime(2026, 10, 11, 1, 0, 0, tzinfo=timezone.utc)
        self._add_event(self.inv_id, t0, "Failed_Logon", c2, pc01, "198.51.100.45", "10.0.1.15", user="jdoe")
        self._add_event(self.inv_id, t0 + timedelta(minutes=35), "Failed_Logon", c2, pc01, "198.51.100.45", "10.0.1.15", user="jdoe")
        self.db.commit()

        res = CorrelationService.correlate_events_for_investigation(self.db, self.inv_id)
        self.assertEqual(res["created"], 0)

        iso_res = CorrelationService.correlate_events_for_investigation(self.db, self.other_inv_id)
        self.assertEqual(iso_res["created"], 0)

    def test_c2_false_positive_prevention_and_router_endpoints(self):
        """Benign events containing 'c2' substring (EC2_Instance_Launch, C2_Firewall_Block) must not yield C2_BEACON."""
        pc01 = self._add_entity(self.inv_id, "WORKSTATION", "PC-01")
        fw = self._add_entity(self.inv_id, "SERVER", "EDGE-FW-01")
        ext = self._add_entity(self.inv_id, "EXTERNAL_IP", "198.51.100.45")
        t0 = datetime(2026, 10, 11, 2, 0, 0, tzinfo=timezone.utc)

        # Benign/blocked events whose event_type contains 'c2'
        self._add_event(self.inv_id, t0, "EC2_Instance_Launch", pc01, fw, "10.0.1.15", "192.168.1.1", rule_id="CLOUD_AUDIT")
        self._add_event(self.inv_id, t0 + timedelta(minutes=1), "EC2_Instance_Launch", pc01, fw, "10.0.1.15", "192.168.1.1", rule_id="CLOUD_AUDIT")
        self._add_event(self.inv_id, t0 + timedelta(minutes=2), "C2_Firewall_Block", ext, fw, "198.51.100.45", "192.168.1.1", rule_id="FW_BLOCK")
        self._add_event(self.inv_id, t0 + timedelta(minutes=3), "C2_Firewall_Block", ext, fw, "198.51.100.45", "192.168.1.1", rule_id="FW_BLOCK")
        self.db.commit()

        res = CorrelationService.correlate_events_for_investigation(self.db, self.inv_id)
        self.assertGreaterEqual(res["created"], 1)
        corrs = self.db.scalars(select(Correlation).where(Correlation.investigation_id == self.inv_id)).all()
        self.assertFalse(
            any(c.correlation_type == "C2_BEACON" for c in corrs),
            f"Unexpected C2_BEACON false positive in {[c.correlation_type for c in corrs]}",
        )

        # Verify Stage 9 correlations router is safely registered in FastAPI app and handlers work end-to-end
        openapi_paths = set(app.openapi().get("paths", {}).keys())
        self.assertIn("/api/investigations/{investigation_id}/correlate-events", openapi_paths)
        self.assertIn("/api/investigations/{investigation_id}/correlations", openapi_paths)
        self.assertIn("/api/investigations/{investigation_id}/correlations/{correlation_id}", openapi_paths)

        # Verify existing routers remain registered
        self.assertIn("/api/investigations/{investigation_id}/attack-paths", openapi_paths)
        self.assertIn("/api/investigations/{investigation_id}/events", openapi_paths)

        listed = list_correlations(self.inv_id, db=self.db)
        self.assertEqual(len(listed), len(corrs))
        detail = get_correlation_detail(self.inv_id, listed[0].id, db=self.db)
        self.assertEqual(detail.id, listed[0].id)
        self.assertEqual(detail.event_count, len(detail.events))
        post_repeat = correlate_events(self.inv_id, db=self.db)
        self.assertEqual(post_repeat["created"], 0)
        self.assertEqual(post_repeat["reused"], len(corrs))


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(TestCorrelationService)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
