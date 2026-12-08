"""
Stage 10 Attack-Path Reconstruction Regression Suite (Rollback-Isolated).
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

from sqlalchemy.orm import Session

from app.core.database import engine
from app.models.entity import Entity
from app.models.event import Event
from app.models.investigation import Investigation
from app.routers.attack_paths import get_attack_path, get_attack_path_graph
from app.schemas.attack_path import AttackPathOut, AttackPathStepOut
from app.services.attack_path_service import reconstruct_attack_paths


class TestAttackPathService(unittest.TestCase):
    """Rollback-isolated tests for Stage 10 attack-path reconstruction."""

    @classmethod
    def setUpClass(cls):
        cls.connection = engine.connect()

    @classmethod
    def tearDownClass(cls):
        cls.connection.close()

    def setUp(self):
        self.transaction = self.connection.begin()
        self.db = Session(bind=self.connection, join_transaction_mode="create_savepoint")
        self.inv_id = f"INV-AP-{uuid.uuid4().hex[:8].upper()}"
        self.other_inv_id = f"INV-AP-ISO-{uuid.uuid4().hex[:6].upper()}"
        self.db.add(
            Investigation(
                id=self.inv_id,
                title="Attack Path Test Case",
                description="Rollback-isolated test",
                severity="CRITICAL",
                status="ACTIVE",
                lead_investigator="Auditor",
            )
        )
        self.db.add(
            Investigation(
                id=self.other_inv_id,
                title="Isolation Case",
                description="Empty case",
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
        severity: str = "HIGH",
        mitre: str = "T1021.002",
        action: str = "EXECUTE",
    ) -> Event:
        ev = Event(
            investigation_id=inv_id,
            source_entity_id=src_ent.id,
            target_entity_id=tgt_ent.id,
            event_timestamp=ts,
            event_type=ev_type,
            protocol="TCP",
            port=445,
            action=action,
            severity=severity,
            is_suspicious=True,
            mitre_technique_id=mitre,
            normalized_details={"description": f"{ev_type} test"},
        )
        self.db.add(ev)
        self.db.flush()
        return ev

    def test_maximal_paths_parallel_support_self_loops_and_idempotency(self):
        """Verify maximal paths, PC-02 inclusion, supporting_event_ids, self-loop exclusion, and graph integrity."""
        att2 = self._add_entity(self.inv_id, "EXTERNAL_IP", "198.51.100.99")
        c2 = self._add_entity(self.inv_id, "EXTERNAL_IP", "198.51.100.45")
        pc01 = self._add_entity(self.inv_id, "WORKSTATION", "PC-01")
        pc02 = self._add_entity(self.inv_id, "WORKSTATION", "PC-02")
        srv01 = self._add_entity(self.inv_id, "SERVER", "SERVER-01")
        db_ent = self._add_entity(self.inv_id, "DATABASE", "DATABASE")
        t0 = datetime(2026, 10, 11, 1, 5, 0, tzinfo=timezone.utc)

        # Parallel events on att2 -> pc01
        ev_f1 = self._add_event(self.inv_id, t0, "Failed_Logon", att2, pc01, "MEDIUM", "T1110.003", "AUTH_FAILED")
        ev_f2 = self._add_event(self.inv_id, t0 + timedelta(seconds=12), "Failed_Logon", att2, pc01, "MEDIUM", "T1110.003", "AUTH_FAILED")
        # Alternative branch pc01 -> c2 (with parallel C2 event)
        ev_pwsh = self._add_event(self.inv_id, t0 + timedelta(minutes=9), "Suspicious_Process_Execution", pc01, c2, "CRITICAL", "T1059.001", "EXECUTE")
        ev_c2 = self._add_event(self.inv_id, t0 + timedelta(minutes=9, seconds=15), "C2_Network_Beacon", pc01, c2, "HIGH", "T1071.001", "ALLOW")
        # Self-loop on pc01 (Credential_Dumping) - must NOT appear in simple paths
        ev_lsass = self._add_event(self.inv_id, t0 + timedelta(minutes=24), "Credential_Dumping", pc01, pc01, "CRITICAL", "T1003.001", "SUSPICIOUS")
        # Lateral movement pc01 -> pc02 (parallel PsExec events)
        ev_smb1 = self._add_event(self.inv_id, t0 + timedelta(minutes=33), "Lateral_Movement_PsExec", pc01, pc02, "HIGH", "T1021.002", "AUTHENTICATE")
        ev_smb2 = self._add_event(self.inv_id, t0 + timedelta(minutes=34), "Lateral_Movement_PsExec", pc01, pc02, "CRITICAL", "T1021.002", "CREATE_SERVICE")
        # WinRM pc02 -> srv01
        ev_winrm = self._add_event(self.inv_id, t0 + timedelta(minutes=60), "Remote_Execution_WinRM", pc02, srv01, "CRITICAL", "T1021.006", "ELEVATE")
        # Self-loop DCSync on srv01
        ev_dc = self._add_event(self.inv_id, t0 + timedelta(minutes=73), "DCSync_Credential_Theft", srv01, srv01, "CRITICAL", "T1003.006", "EXPLOIT")
        # DB Query srv01 -> db_ent
        ev_db = self._add_event(self.inv_id, t0 + timedelta(minutes=77), "Database_Bulk_Query", srv01, db_ent, "HIGH", "T1005", "QUERY")
        # Exfil db_ent -> c2
        ev_exfil = self._add_event(self.inv_id, t0 + timedelta(minutes=88), "Data_Exfiltration", db_ent, c2, "CRITICAL", "T1048", "BURST_SEND")
        self.db.commit()

        paths = reconstruct_attack_paths(self.db, self.inv_id)
        # Should produce ONLY the 2 maximal paths (att2 -> pc01 -> c2 and att2 -> pc01 -> pc02 -> srv01 -> db_ent -> c2)
        self.assertEqual(len(paths), 2, f"Expected 2 maximal paths, got {len(paths)}")

        full_chain = next((p for p in paths if p.hop_count == 5), None)
        self.assertIsNotNone(full_chain, "5-hop chain through PC-02 must be reconstructed")
        alt_branch = next((p for p in paths if p.hop_count == 2), None)
        self.assertIsNotNone(alt_branch, "2-hop alternative branch att2 -> pc01 -> c2 must be retained")

        for p in paths:
            self.db.refresh(p)
            steps = sorted(p.steps, key=lambda s: s.step_number)
            self.assertEqual(len(steps), p.hop_count)
            self.assertEqual(p.algorithm_used, "ALL_SIMPLE_PATHS")

            # Verify no self-loop events and no cyclic/repeated entity nodes
            visited = [p.start_entity_id] + [s.target_entity_id for s in steps]
            self.assertEqual(len(visited), len(set(visited)), "Cycle/repeated entity found in simple path")

            prev_ts = None
            for s in steps:
                ev = self.db.get(Event, s.event_id)
                self.assertEqual(ev.investigation_id, self.inv_id)
                self.assertNotIn(ev.id, [ev_lsass.id, ev_dc.id])
                self.assertEqual(s.source_entity_id, ev.source_entity_id)
                self.assertEqual(s.target_entity_id, ev.target_entity_id)
                self.assertNotIn(s.event_id, s.supporting_event_ids)
                self.assertEqual(len(s.supporting_event_ids), len(set(s.supporting_event_ids)))
                if prev_ts is not None:
                    self.assertGreater(ev.event_timestamp, prev_ts)
                prev_ts = ev.event_timestamp

            # Graph API integrity
            graph = get_attack_path_graph(investigation_id=self.inv_id, path_id=p.id, db=self.db)
            node_ids = {n.entity_id for n in graph["nodes"]}
            for edge in graph["edges"]:
                self.assertIn(edge.source_entity_id, node_ids)
                self.assertIn(edge.target_entity_id, node_ids)

        # Verify PC-02 and parallel supporting_event_ids on 5-hop chain
        full_steps = sorted(full_chain.steps, key=lambda s: s.step_number)
        self.assertEqual(full_steps[0].supporting_event_ids, [ev_f2.id])
        self.assertEqual(full_steps[1].target_entity_id, pc02.id)
        self.assertEqual(full_steps[1].supporting_event_ids, [ev_smb2.id])
        self.assertEqual(full_steps[2].source_entity_id, pc02.id)
        self.assertEqual(full_steps[2].target_entity_id, srv01.id)

        # Verify C2 parallel event captured on 2-hop branch
        alt_steps = sorted(alt_branch.steps, key=lambda s: s.step_number)
        self.assertEqual(alt_steps[1].event_id, ev_pwsh.id)
        self.assertEqual(alt_steps[1].supporting_event_ids, [ev_c2.id])

        # Idempotency check
        repeat_paths = reconstruct_attack_paths(self.db, self.inv_id)
        self.assertEqual(len(repeat_paths), 0)

        # Cross-investigation isolation check
        iso_paths = reconstruct_attack_paths(self.db, self.other_inv_id)
        self.assertEqual(len(iso_paths), 0)

        # UI / backend schema alignment check for AttackPathDetail
        detail_schema = get_attack_path(investigation_id=self.inv_id, path_id=full_chain.id, db=self.db)
        self.assertIsInstance(detail_schema, AttackPathOut)
        self.assertNotIn("timestamp", AttackPathStepOut.model_fields)
        self.assertIn("supporting_event_ids", AttackPathStepOut.model_fields)
        self.assertIn("event_id", AttackPathStepOut.model_fields)
        self.assertEqual(detail_schema.steps[0].supporting_event_ids, [ev_f2.id])
        self.assertIsNotNone(detail_schema.steps[0].event_id)

        detail_jsx = (backend_dir.parent / "src" / "pages" / "AttackPathDetail.jsx").read_text(encoding="utf-8")
        self.assertNotIn(".timestamp", detail_jsx)
        self.assertIn("supporting_event_ids", detail_jsx)


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(TestAttackPathService)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
