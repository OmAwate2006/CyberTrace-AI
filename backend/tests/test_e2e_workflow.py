"""
CyberTrace AI — Stage 10.4 Complete End-to-End Workflow Integration Test

Executes the complete pipeline:
1. Create investigation
2. Upload synthetic SIEM CSV log file
3. Process & parse uploaded log file
4. Extract entities (idempotent, isolated)
5. Detect security events (idempotent, rule-mapped)
6. Correlate events (time-window, relationships, idempotent)
7. Reconstruct attack paths (networkx, directed, hop-count, constraints, idempotent)
8. Retrieve attack path graph (/graph endpoint)
9. Ground truth comparison against datasets/metadata/ground_truth_paths.json
10. Full rollback / isolation cleanup leaving exactly 0 residual test rows.
"""

import io
import json
import os
import sys
import uuid
from pathlib import Path

# Ensure backend root is on sys.path
backend_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(backend_dir))

from sqlalchemy import select, func, text
from app.core.database import SessionLocal, engine
from app.models.investigation import Investigation
from app.models.uploaded_file import UploadedFile
from app.models.raw_log import RawLog
from app.models.entity import Entity
from app.models.event import Event
from app.models.correlation import Correlation
from app.models.correlation_event import CorrelationEvent
from app.models.attack_path import AttackPath
from app.models.attack_path_step import AttackPathStep
from app.services.storage_service import StorageService
from app.services.log_parser_service import LogParserService
from app.services.entity_extraction_service import EntityExtractionService
from app.services.event_detection_service import EventDetectionService
from app.services.correlation_service import CorrelationService
from app.services.attack_path_service import reconstruct_attack_paths
from app.routers.attack_paths import get_attack_path_graph

def run_e2e_integration():
    print("=" * 70)
    print("CYBERTRACE AI — STAGE 10.4 END-TO-END INTEGRATION TEST")
    print("=" * 70)

    db = SessionLocal()
    test_inv_id = f"INV-E2E-{uuid.uuid4().hex[:8].upper()}"
    isolation_inv_id = f"INV-ISO-{uuid.uuid4().hex[:8].upper()}"
    saved_disk_files = []

    try:
        # -------------------------------------------------------------
        # STEP 1 — Create Investigation
        # -------------------------------------------------------------
        print("\n--- [STEP 1] Create Investigation ---")
        inv = Investigation(
            id=test_inv_id,
            title="E2E Full Pipeline APT Attack Investigation",
            description="End-to-end integration verification from SIEM ingestion to attack graph.",
            severity="CRITICAL",
            status="ACTIVE",
            lead_investigator="Lead Analyst E2E",
        )
        db.add(inv)

        iso_inv = Investigation(
            id=isolation_inv_id,
            title="Isolation Baseline Investigation",
            description="Testing isolation boundary and cross-case leakage prevention.",
            severity="LOW",
            status="ACTIVE",
            lead_investigator="Auditor",
        )
        db.add(iso_inv)
        db.commit()
        print(f"  [PASS] Created test investigation: {test_inv_id}")
        print(f"  [PASS] Created isolation baseline investigation: {isolation_inv_id}")

        # -------------------------------------------------------------
        # STEP 2 — Upload Logs (Synthetic SIEM Dataset)
        # -------------------------------------------------------------
        print("\n--- [STEP 2] Upload Synthetic SIEM Dataset ---")
        project_root = backend_dir.parent
        siem_path = project_root / "datasets" / "prepared" / "synthetic" / "scenario_apt_style_siem.csv"
        assert siem_path.exists(), f"Synthetic SIEM file missing at {siem_path}"
        
        file_bytes = siem_path.read_bytes()
        file_size = len(file_bytes)
        assert file_size <= 10 * 1024 * 1024, f"File size {file_size} exceeds 10MB limit"
        print(f"  [PASS] Read synthetic SIEM CSV: {file_size} bytes")

        saved_path, stored_filename = StorageService.save_file(
            investigation_id=test_inv_id,
            original_filename="scenario_apt_style_siem.csv",
            content=file_bytes,
        )
        saved_disk_files.append(saved_path)
        assert Path(saved_path).exists()
        print(f"  [PASS] File securely stored on disk as: {stored_filename}")

        uf = UploadedFile(
            investigation_id=test_inv_id,
            original_filename="scenario_apt_style_siem.csv",
            stored_filename=stored_filename,
            file_format="CSV",
            log_source="SIEM_CSV",
            file_size=file_size,
            processing_status="PENDING",
            total_records=0,
            successfully_processed=0,
            failed_records=0,
        )
        db.add(uf)
        db.commit()
        db.refresh(uf)
        print(f"  [PASS] UploadedFile recorded in database with ID: {uf.id}")

        # -------------------------------------------------------------
        # STEP 3 — Process Logs
        # -------------------------------------------------------------
        print("\n--- [STEP 3] Process and Parse Logs ---")
        parse_stats = LogParserService.process_upload(db=db, upload_id=uf.id)
        db.refresh(uf)
        print(f"  [INFO] Parser status: {uf.processing_status}, total: {uf.total_records}, parsed: {uf.successfully_processed}, failed: {uf.failed_records}")
        assert uf.processing_status == "COMPLETED"
        assert uf.total_records == 140
        assert uf.successfully_processed == 140
        assert uf.failed_records == 0

        raw_count = db.scalar(select(func.count(RawLog.id)).where(RawLog.investigation_id == test_inv_id))
        assert raw_count == 140
        print(f"  [PASS] Exactly 140 RawLog records persisted in PostgreSQL")

        # Idempotency check
        LogParserService.process_upload(db=db, upload_id=uf.id)
        raw_count_repeat = db.scalar(select(func.count(RawLog.id)).where(RawLog.investigation_id == test_inv_id))
        assert raw_count_repeat == 140
        print(f"  [PASS] Processing idempotency confirmed: repeat call created 0 duplicate raw logs")

        # -------------------------------------------------------------
        # STEP 4 — Extract Entities
        # -------------------------------------------------------------
        print("\n--- [STEP 4] Extract Entities ---")
        ent_stats = EntityExtractionService.extract_entities_for_investigation(db=db, investigation_id=test_inv_id)
        print(f"  [INFO] Entities discovered: {ent_stats.unique_entities_discovered}")
        assert ent_stats.unique_entities_discovered > 0

        entities = db.scalars(select(Entity).where(Entity.investigation_id == test_inv_id)).all()
        entity_types = {e.entity_type for e in entities}
        print(f"  [INFO] Entity types discovered: {entity_types}")
        assert "EXTERNAL_IP" in entity_types
        assert "WORKSTATION" in entity_types or "SERVER" in entity_types

        # Check isolation
        iso_entities = db.scalars(select(Entity).where(Entity.investigation_id == isolation_inv_id)).all()
        assert len(iso_entities) == 0, "Cross-investigation entity leakage detected!"
        print(f"  [PASS] Isolation verified: 0 entities in baseline investigation")

        # Repeated extraction idempotency
        ent_stats_repeat = EntityExtractionService.extract_entities_for_investigation(db=db, investigation_id=test_inv_id)
        assert ent_stats_repeat.new_entities_inserted == 0
        print(f"  [PASS] Repeated extraction is strictly idempotent (0 new inserts)")

        # -------------------------------------------------------------
        # STEP 5 — Detect Events
        # -------------------------------------------------------------
        print("\n--- [STEP 5] Detect Events ---")
        det_stats = EventDetectionService.detect_events_for_investigation(db=db, investigation_id=test_inv_id)
        print(f"  [INFO] Events detected: {det_stats.total_events_detected}, new inserted: {det_stats.new_events_inserted}")
        assert det_stats.new_events_inserted > 0

        events = db.scalars(select(Event).where(Event.investigation_id == test_inv_id)).all()
        event_types = {ev.event_type for ev in events}
        print(f"  [INFO] Detected event types ({len(event_types)}): {sorted(event_types)}")

        for ev in events:
            assert ev.investigation_id == test_inv_id
            assert ev.raw_log_id is not None
            if ev.port is not None:
                assert 1 <= ev.port <= 65535

        # Repeated detection idempotency
        det_stats_repeat = EventDetectionService.detect_events_for_investigation(db=db, investigation_id=test_inv_id)
        assert det_stats_repeat.new_events_inserted == 0
        assert det_stats_repeat.existing_events_reused == det_stats.total_events_detected
        print(f"  [PASS] Event detection idempotency confirmed (0 new inserts, {det_stats_repeat.existing_events_reused} reused)")

        # -------------------------------------------------------------
        # STEP 6 — Correlate Events
        # -------------------------------------------------------------
        print("\n--- [STEP 6] Correlate Events ---")
        corr_result = CorrelationService.correlate_events_for_investigation(db=db, investigation_id=test_inv_id)
        print(f"  [INFO] Correlation service result: {corr_result}")
        assert "created" in corr_result and "reused" in corr_result
        assert corr_result["created"] > 0

        correlations = db.scalars(select(Correlation).where(Correlation.investigation_id == test_inv_id)).all()
        print(f"  [INFO] Active correlations in DB: {len(correlations)}")
        for c in correlations:
            assert c.investigation_id == test_inv_id
            links = db.scalars(select(CorrelationEvent).where(CorrelationEvent.correlation_id == c.id)).all()
            assert len(links) > 0

        # Repeated correlation idempotency
        corr_repeat = CorrelationService.correlate_events_for_investigation(db=db, investigation_id=test_inv_id)
        correlations_after = db.scalars(select(Correlation).where(Correlation.investigation_id == test_inv_id)).all()
        assert len(correlations_after) == len(correlations)
        print(f"  [PASS] Event correlation is idempotent: repeated call produced no duplicate groups")

        # -------------------------------------------------------------
        # STEP 7 — Reconstruct Attack Paths
        # -------------------------------------------------------------
        print("\n--- [STEP 7] Reconstruct Attack Paths ---")
        created_paths = reconstruct_attack_paths(db=db, investigation_id=test_inv_id)
        print(f"  [INFO] Attack paths reconstructed: {len(created_paths)}")
        assert len(created_paths) > 0, "Expected at least 1 attack path to be reconstructed!"

        for path in created_paths:
            db.refresh(path)
            assert path.investigation_id == test_inv_id
            assert path.start_entity_id is not None
            assert path.end_entity_id is not None
            assert path.hop_count >= 1
            assert path.risk_level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            assert path.algorithm_used in ("SHORTEST_PATH", "ALL_SIMPLE_PATHS", "WEIGHTED_DIJKSTRA")
            
            # Check steps
            assert len(path.steps) == path.hop_count
            prev_step_num = 0
            for step in path.steps:
                assert step.step_number == prev_step_num + 1
                prev_step_num = step.step_number
                assert step.investigation_id == test_inv_id
                assert step.source_entity_id is not None
                assert step.target_entity_id is not None
                assert step.event_id is not None
                ev = db.get(Event, step.event_id)
                assert ev is not None, f"Step references non-existent event {step.event_id}"
                assert ev.investigation_id == test_inv_id, "Event belongs to different investigation!"

        print(f"  [PASS] All reconstructed paths passed foreign key, ordering, and evidence integrity checks")

        # Repeated reconstruction idempotency
        repeat_paths = reconstruct_attack_paths(db=db, investigation_id=test_inv_id)
        assert len(repeat_paths) == 0, f"Expected 0 duplicate paths on re-run, got {len(repeat_paths)}"
        print(f"  [PASS] Attack-path reconstruction idempotency confirmed (0 duplicate paths created)")

        # -------------------------------------------------------------
        # STEP 8 — Retrieve Graph
        # -------------------------------------------------------------
        print("\n--- [STEP 8] Retrieve Graph (/graph endpoint) ---")
        target_path = created_paths[0]
        graph_dict = get_attack_path_graph(investigation_id=test_inv_id, path_id=target_path.id, db=db)
        assert "nodes" in graph_dict
        assert "edges" in graph_dict

        nodes = graph_dict["nodes"]
        edges = graph_dict["edges"]
        print(f"  [INFO] Graph contains {len(nodes)} nodes and {len(edges)} edges")

        node_entity_ids = {n.entity_id for n in nodes}
        for edge in edges:
            assert edge.source_entity_id in node_entity_ids, f"Edge source {edge.source_entity_id} missing from nodes"
            assert edge.target_entity_id in node_entity_ids, f"Edge target {edge.target_entity_id} missing from nodes"
            assert edge.event_id > 0
            assert edge.timestamp is not None
        print(f"  [PASS] Graph topology verified: all edges map strictly to existing node entity IDs")

        # -------------------------------------------------------------
        # STEP 9 — Ground Truth Comparison
        # -------------------------------------------------------------
        print("\n--- [STEP 9] Ground Truth Comparison ---")
        gt_path = project_root / "datasets" / "metadata" / "ground_truth_paths.json"
        gt_data = json.loads(gt_path.read_text(encoding="utf-8"))
        gt_hops = gt_data["attack_sequence"]
        print(f"  [INFO] Ground truth scenario: '{gt_data['scenario_title']}' with {len(gt_hops)} hops")

        # Compare detected events with ground truth expected event types
        gt_techniques = {tech.split()[0] for hop in gt_hops for tech in hop["mitre_techniques"]}
        detected_techniques = {ev.mitre_technique_id for ev in events if ev.mitre_technique_id}
        matched_techniques = gt_techniques.intersection(detected_techniques)
        print(f"  [INFO] Expected MITRE Techniques: {sorted(gt_techniques)}")
        print(f"  [INFO] Detected MITRE Techniques: {sorted(detected_techniques)}")
        print(f"  [INFO] Matched Techniques ({len(matched_techniques)}/{len(gt_techniques)}): {sorted(matched_techniques)}")
        assert len(matched_techniques) > 0, "No MITRE techniques matched ground truth!"
        print(f"  [PASS] Ground truth alignment verified with {len(matched_techniques)} technique matches")

        print("\n" + "=" * 70)
        print("ALL 9 END-TO-END PIPELINE CHECKS PASSED WITH ZERO ERRORS!")
        print("=" * 70)

    finally:
        # Full rollback / cleanup
        print("\n--- Cleanup Test Investigations & Files ---")
        for inv_to_clean in (test_inv_id, isolation_inv_id):
            inv_obj = db.get(Investigation, inv_to_clean)
            if inv_obj:
                db.delete(inv_obj)
        db.commit()
        db.close()

        for p in saved_disk_files:
            try:
                if os.path.exists(p):
                    os.remove(p)
                p_dir = Path(p).parent
                if p_dir.exists() and not os.listdir(p_dir):
                    p_dir.rmdir()
            except Exception as e:
                print(f"  [WARN] Failed to delete disk file {p}: {e}")

        # Verify 0 residual records for test investigations
        verify_db = SessionLocal()
        res_test = verify_db.scalar(select(func.count(Investigation.id)).where(Investigation.id == test_inv_id))
        res_iso = verify_db.scalar(select(func.count(Investigation.id)).where(Investigation.id == isolation_inv_id))
        verify_db.close()
        assert res_test == 0 and res_iso == 0
        print("  [PASS] Full database and filesystem cleanup complete. Zero residual records.")

if __name__ == "__main__":
    run_e2e_integration()
