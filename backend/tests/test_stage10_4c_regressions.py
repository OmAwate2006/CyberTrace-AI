"""
Stage 10.4C Full Rollback-Isolated End-to-End Pipeline & Regression Suite.

Tests Stage 7 entity IP association fixes, Stage 8 entity resolution fixes,
Stage 9 exact-match correlation fixes, and Stage 10 maximal attack-path
reconstruction + /graph integrity against the real synthetic SIEM CSV dataset,
inside an isolated rollback transaction (zero committed DB rows, zero disk writes).
"""

import sys
import unittest
import uuid
from pathlib import Path

backend_dir = Path(__file__).resolve().parent.parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import engine
from app.models.attack_path import AttackPath
from app.models.correlation import Correlation
from app.models.entity import Entity
from app.models.event import Event
from app.models.investigation import Investigation
from app.models.raw_log import RawLog
from app.models.uploaded_file import UploadedFile
from app.routers.attack_paths import get_attack_path_graph
from app.services.attack_path_service import reconstruct_attack_paths
from app.services.correlation_service import CorrelationService
from app.services.entity_extraction_service import EntityExtractionService
from app.services.event_detection_service import EventDetectionService
from app.services.log_parser_service import LogParserService


class TestStage104CPipelineAndRegressions(unittest.TestCase):
    """Rollback-isolated Stage 7 -> 8 -> 9 -> 10 verification suite."""

    @classmethod
    def setUpClass(cls):
        cls.connection = engine.connect()

    @classmethod
    def tearDownClass(cls):
        cls.connection.close()

    def setUp(self):
        self.transaction = self.connection.begin()
        self.db = Session(bind=self.connection, join_transaction_mode="create_savepoint")
        self.inv_id = f"INV-104C-{uuid.uuid4().hex[:8].upper()}"
        self.iso_inv_id = f"INV-104C-ISO-{uuid.uuid4().hex[:6].upper()}"
        self.db.add(
            Investigation(
                id=self.inv_id,
                title="Stage 10.4C E2E Rollback Verification",
                description="Full pipeline test inside savepoint rollback",
                severity="CRITICAL",
                status="ACTIVE",
                lead_investigator="Auditor",
            )
        )
        self.db.add(
            Investigation(
                id=self.iso_inv_id,
                title="Isolation Check",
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

    def _ingest_siem_csv_in_tx(self, inv_id: str) -> int:
        siem_path = backend_dir.parent / "datasets" / "prepared" / "synthetic" / "scenario_apt_style_siem.csv"
        self.assertTrue(siem_path.exists(), f"Missing {siem_path}")
        raw_text = siem_path.read_text(encoding="utf-8")
        parsed = LogParserService.parse_csv(raw_text)

        uf = UploadedFile(
            investigation_id=inv_id,
            original_filename="scenario_apt_style_siem.csv",
            stored_filename="rollback_test_siem.csv",
            file_format="CSV",
            log_source="SIEM_CSV",
            file_size=siem_path.stat().st_size,
            processing_status="COMPLETED",
            total_records=len(parsed),
            successfully_processed=len(parsed),
            failed_records=0,
        )
        self.db.add(uf)
        self.db.flush()

        for line_num, content, status in parsed:
            self.db.add(
                RawLog(
                    investigation_id=inv_id,
                    uploaded_file_id=uf.id,
                    line_number=line_num,
                    raw_content=content,
                    processing_status=status,
                )
            )
        self.db.commit()
        return len(parsed)

    def test_stage7_known_asset_ip_associations_not_poisoned(self):
        """Verify PC-02, SERVER-01, DATABASE do not inherit upstream source IPs and remain idempotent."""
        row_count = self._ingest_siem_csv_in_tx(self.inv_id)
        self.assertEqual(row_count, 140)

        stats1 = EntityExtractionService.extract_entities_for_investigation(self.db, self.inv_id)
        self.assertEqual(stats1.unique_entities_discovered, 20)

        entities = {
            e.entity_value: e
            for e in self.db.scalars(select(Entity).where(Entity.investigation_id == self.inv_id)).all()
        }
        expected_ips = {
            "PC-01": ["10.0.1.15"],
            "PC-02": ["10.0.1.28"],
            "SERVER-01": ["10.0.2.5"],
            "DATABASE": ["10.0.3.100"],
            "MAIL-GW-01": ["10.0.0.10"],
            "EDGE-FW-01": ["192.168.1.1"],
            "JUMPBOX-DEV": ["10.0.1.99"],
        }
        for host, exp_list in expected_ips.items():
            self.assertIn(host, entities)
            self.assertEqual(entities[host].metadata_json.get("associated_ips"), exp_list, f"IP poisoning on {host}")

        # Cross-investigation isolation & idempotency
        self.assertEqual(
            len(self.db.scalars(select(Entity).where(Entity.investigation_id == self.iso_inv_id)).all()),
            0,
        )
        stats2 = EntityExtractionService.extract_entities_for_investigation(self.db, self.inv_id)
        self.assertEqual(stats2.new_entities_inserted, 0)

    def test_stage7_reextraction_purges_stale_poisoned_ips_and_preserves_valid_ips(self):
        """Simulate pre-existing poisoned associated_ips on entities and verify re-extraction cleans them."""
        self._ingest_siem_csv_in_tx(self.inv_id)
        EntityExtractionService.extract_entities_for_investigation(self.db, self.inv_id)

        entities = {
            e.entity_value: e
            for e in self.db.scalars(select(Entity).where(Entity.investigation_id == self.inv_id)).all()
        }
        # Inject stale poisoned upstream IPs simulating legacy Stage 7 contamination
        for host, poisoned in [
            ("PC-02", ["10.0.1.15", "10.0.1.28"]),
            ("SERVER-01", ["10.0.1.15", "10.0.1.28", "10.0.2.5"]),
            ("DATABASE", ["10.0.2.5", "10.0.3.100", "198.51.100.45"]),
        ]:
            meta = dict(entities[host].metadata_json or {})
            meta["associated_ips"] = poisoned
            entities[host].metadata_json = meta
        self.db.commit()

        # Re-running Stage 7 extraction must purge poisoned IPs and retain exact known asset IPs
        re_stats = EntityExtractionService.extract_entities_for_investigation(self.db, self.inv_id)
        self.assertEqual(re_stats.new_entities_inserted, 0)

        cleaned = {
            e.entity_value: e
            for e in self.db.scalars(select(Entity).where(Entity.investigation_id == self.inv_id)).all()
        }
        self.assertEqual(cleaned["PC-02"].metadata_json.get("associated_ips"), ["10.0.1.28"])
        self.assertEqual(cleaned["SERVER-01"].metadata_json.get("associated_ips"), ["10.0.2.5"])
        self.assertEqual(cleaned["DATABASE"].metadata_json.get("associated_ips"), ["10.0.3.100"])
        self.assertEqual(cleaned["PC-01"].metadata_json.get("associated_ips"), ["10.0.1.15"])

    def test_full_siem_pipeline_e2e_events_correlations_and_paths(self):
        """Verify complete Stage 7 -> 8 -> 9 -> 10 flow with exact event attribution and 5-hop attack path."""
        self._ingest_siem_csv_in_tx(self.inv_id)
        EntityExtractionService.extract_entities_for_investigation(self.db, self.inv_id)

        entities_by_id = {
            e.id: e
            for e in self.db.scalars(select(Entity).where(Entity.investigation_id == self.inv_id)).all()
        }

        # Stage 8 Event Detection
        det1 = EventDetectionService.detect_events_for_investigation(self.db, self.inv_id)
        self.assertEqual(det1.new_events_inserted, 15)

        events = self.db.scalars(
            select(Event).where(Event.investigation_id == self.inv_id).order_by(Event.event_timestamp, Event.id)
        ).all()
        by_type = {}
        for ev in events:
            by_type.setdefault(ev.event_type, []).append(ev)

        def pair(ev):
            return (
                entities_by_id[ev.source_entity_id].entity_value,
                entities_by_id[ev.target_entity_id].entity_value,
            )

        # Verify exact Stage 8 source/target attribution
        self.assertEqual([pair(e) for e in by_type["Lateral_Movement_PsExec"]], [("PC-01", "PC-02"), ("PC-01", "PC-02")])
        self.assertEqual([pair(e) for e in by_type["Remote_Execution_WinRM"]], [("PC-02", "SERVER-01")])
        self.assertEqual([pair(e) for e in by_type["DCSync_Credential_Theft"]], [("SERVER-01", "SERVER-01")])
        self.assertEqual([pair(e) for e in by_type["Database_Bulk_Query"]], [("SERVER-01", "DATABASE")])
        self.assertEqual([pair(e) for e in by_type["Data_Exfiltration"]], [("DATABASE", "198.51.100.45")])

        # Detection idempotency
        det2 = EventDetectionService.detect_events_for_investigation(self.db, self.inv_id)
        self.assertEqual(det2.new_events_inserted, 0)
        self.assertEqual(det2.existing_events_reused, 15)

        # Stage 9 Correlations
        corr1 = CorrelationService.correlate_events_for_investigation(self.db, self.inv_id)
        self.assertEqual(corr1["reused"], 0)
        self.assertGreater(corr1["created"], 0)

        corr2 = CorrelationService.correlate_events_for_investigation(self.db, self.inv_id)
        self.assertEqual(corr2["created"], 0)
        self.assertEqual(corr2["reused"], corr1["created"])

        # Stage 10 Attack Paths
        paths1 = reconstruct_attack_paths(self.db, self.inv_id)
        self.assertEqual(len(paths1), 3, f"Expected 3 maximal paths, got {len(paths1)}")

        path_sequences = []
        for p in paths1:
            self.db.refresh(p)
            steps = sorted(p.steps, key=lambda s: s.step_number)
            seq = [entities_by_id[p.start_entity_id].entity_value] + [
                entities_by_id[s.target_entity_id].entity_value for s in steps
            ]
            path_sequences.append(seq)

            # Graph API verification
            graph = get_attack_path_graph(investigation_id=self.inv_id, path_id=p.id, db=self.db)
            nids = {n.entity_id for n in graph["nodes"]}
            for edge in graph["edges"]:
                self.assertIn(edge.source_entity_id, nids)
                self.assertIn(edge.target_entity_id, nids)

        expected_main = ["198.51.100.99", "PC-01", "PC-02", "SERVER-01", "DATABASE", "198.51.100.45"]
        expected_alt = ["198.51.100.99", "PC-01", "198.51.100.45"]
        expected_phish = ["198.51.100.45", "MAIL-GW-01"]
        self.assertIn(expected_main, path_sequences)
        self.assertIn(expected_alt, path_sequences)
        self.assertIn(expected_phish, path_sequences)

        # Attack-path idempotency
        paths2 = reconstruct_attack_paths(self.db, self.inv_id)
        self.assertEqual(len(paths2), 0)


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(TestStage104CPipelineAndRegressions)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
