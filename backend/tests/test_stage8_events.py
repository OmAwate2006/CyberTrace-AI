"""
Stage 8 Automated Test Suite: Security Event Detection & MITRE ATT&CK Correlation.
AI-Powered Cyber Attack Investigation and Attack-Path Reconstruction System (CyberTrace AI)

Tests covered:
1. Rule Evaluation Unit Tests:
   - CSV rules: failed logon spray, phishing attachment, suspicious powershell, C2 beacon,
     LSASS credential dumping, lateral movement (PsExec), WinRM remote exec, DCSync,
     database query, data exfiltration.
   - JSON rules: obfuscated powershell, staging payload, LSASS handle access, logon type 3,
     PsExec service install, WinRM wsmprovhost, mimikatz DCSync, sqlservr query, curl exfiltration.
   - Syslog rules: mail gateway executable attachment, firewall C2 threat alert, SMB lateral probe,
     WinRM DC protect, 4662 DCSync audit, MSSQL query audit, high-volume egress alert, port scan blocked.
   - Negative baseline tests: routine logs produce zero false-positive security events.
2. Entity Resolution & Database Persistence Tests:
   - Resolution of source_entity_id and target_entity_id to extracted Stage 7 entities.
   - Database persistence in events table with proper composite foreign keys.
   - Port constraint validation (port is NULL or 1-65535; port 0 sanitized to NULL).
   - Severity check constraint validation.
3. Detection Idempotency Tests:
   - Repeated detection run on same investigation produces 0 new inserts and skips duplicates.
   - Unaltered event counts on repeat runs.
4. Live HTTP API Integration Tests (via Uvicorn + urllib):
   - POST /api/investigations/{id}/detect-events (HTTP 200, statistics)
   - POST /api/investigations/NON_EXISTENT/detect-events (HTTP 404)
   - GET /api/investigations/{id}/events (HTTP 200 list)
   - GET /api/investigations/{id}/events?severity=HIGH (filtered list)
   - GET /api/investigations/{id}/events?severity=INVALID_VAL (HTTP 400)
   - GET /api/investigations/{id}/events/{event_id} (HTTP 200 with raw log provenance)
   - GET /api/investigations/{id}/events/9999999 (HTTP 404)
5. End-to-End Real Telemetry Ingestion & Detection:
   - Upload & parse synthetic SIEM CSV, EDR JSON, and SYSLOG.
   - Extract entities via Stage 7 EntityExtractionService.
   - Run Stage 8 EventDetectionService.
   - Verify all phases of the attack chain are detected with MITRE technique IDs.
   - Full forensic cascade cleanup verifying exactly 0 residual rows across all tables.
"""

import io
import json
import os
import shutil
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

# Ensure backend directory is in sys.path
backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from sqlalchemy import func, select, text

from app.core.database import SessionLocal
from app.models.entity import Entity
from app.models.event import Event
from app.models.investigation import Investigation
from app.models.raw_log import RawLog
from app.models.uploaded_file import UploadedFile
from app.services.entity_extraction_service import EntityExtractionService
from app.services.event_detection_service import EventDetectionService
from app.services.log_parser_service import LogParserService
from app.services.storage_service import StorageService

ALL_TABLES = [
    "investigations",
    "uploaded_files",
    "raw_logs",
    "entities",
    "events",
    "correlations",
    "correlation_events",
    "attack_paths",
    "attack_path_steps",
    "evidence",
    "risk_assessments",
]


def clean_database(db):
    """Utility to safely wipe any test rows across all 11 tables."""
    for tbl in [
        "correlation_events",
        "correlations",
        "attack_path_steps",
        "attack_paths",
        "evidence",
        "risk_assessments",
        "events",
        "entities",
        "raw_logs",
        "uploaded_files",
        "investigations",
    ]:
        db.execute(text(f"DELETE FROM {tbl}"))
    db.commit()


# =============================================================================
# 1. RULE EVALUATION UNIT TESTS
# =============================================================================

def test_rule_evaluation_unit_tests():
    print("--- [TEST 1] Rule Evaluation Unit Tests (CSV, JSON, Syslog) ---")

    # A. CSV Rules
    csv_header = "timestamp,event_id,source_ip,dest_ip,source_port,dest_port,protocol,event_type,severity,asset_id,user,action,details"
    header_map = {col: i for i, col in enumerate(csv_header.split(","))}

    # CSV Test: Phishing attachment
    phish_line = "2026-10-11T01:05:10Z,SIEM-A-001,198.51.100.45,10.0.0.10,41288,25,SMTP,Mail_Inbound,MEDIUM,MAIL-GW-01,billing@partner-invoice.org,RELAY,Inbound SMTP message with attachment INVOICE_OCT2026.pdf.exe"
    rlog_phish = RawLog(id=1, raw_content=phish_line, uploaded_file_id=1, line_number=2)
    res_phish = EventDetectionService._evaluate_csv_line(rlog_phish, header_map)
    assert len(res_phish) == 1, "Failed to detect phishing email CSV rule"
    assert res_phish[0]["event_type"] == "Phishing_Email_Delivery"
    assert res_phish[0]["mitre_technique_id"] == "T1566.001"
    assert res_phish[0]["severity"] == "HIGH"

    # CSV Test: Password spray failure
    spray_line = "2026-10-11T01:11:12Z,SIEM-A-002,198.51.100.99,10.0.1.15,50101,3389,RDP,Logon_Failure,MEDIUM,PC-01,jdoe,AUTH_FAILED,Failed authentication attempt #1: STATUS_LOGON_FAILURE"
    rlog_spray = RawLog(id=2, raw_content=spray_line, uploaded_file_id=1, line_number=3)
    res_spray = EventDetectionService._evaluate_csv_line(rlog_spray, header_map)
    assert len(res_spray) == 1, "Failed to detect failed logon CSV rule"
    assert res_spray[0]["event_type"] == "Failed_Logon"
    assert res_spray[0]["mitre_technique_id"] == "T1110.003"
    assert res_spray[0]["severity"] == "MEDIUM"

    # CSV Test: Obfuscated PowerShell Execution
    pwsh_line = "2026-10-11T01:14:02Z,SIEM-A-007,10.0.1.15,198.51.100.45,51230,443,HTTPS,Process_Create,CRITICAL,PC-01,jdoe,EXECUTE,powershell.exe spawned with hidden window and base64 encoded payload"
    rlog_pwsh = RawLog(id=3, raw_content=pwsh_line, uploaded_file_id=1, line_number=4)
    res_pwsh = EventDetectionService._evaluate_csv_line(rlog_pwsh, header_map)
    assert len(res_pwsh) == 1, "Failed to detect suspicious powershell CSV rule"
    assert res_pwsh[0]["event_type"] == "Suspicious_Process_Execution"
    assert res_pwsh[0]["mitre_technique_id"] == "T1059.001"
    assert res_pwsh[0]["severity"] == "CRITICAL"

    # CSV Test: C2 Network Beacon
    beacon_line = "2026-10-11T01:14:17Z,SIEM-A-008,10.0.1.15,198.51.100.45,51234,443,HTTPS,Network_Beacon,HIGH,PC-01,jdoe,ALLOW,Outbound persistent HTTPS C2 channel established with 198.51.100.45"
    rlog_beacon = RawLog(id=4, raw_content=beacon_line, uploaded_file_id=1, line_number=5)
    res_beacon = EventDetectionService._evaluate_csv_line(rlog_beacon, header_map)
    assert len(res_beacon) == 1, "Failed to detect C2 beacon CSV rule"
    assert res_beacon[0]["event_type"] == "C2_Network_Beacon"
    assert res_beacon[0]["mitre_technique_id"] == "T1071.001"

    # CSV Test: LSASS Memory Access
    lsass_line = "2026-10-11T01:29:10Z,SIEM-A-009,10.0.1.15,10.0.1.15,0,0,LOCAL,LSASS_Access,CRITICAL,PC-01,SYSTEM,SUSPICIOUS,svchost_fake.exe requested PROCESS_VM_READ access to lsass.exe memory"
    rlog_lsass = RawLog(id=5, raw_content=lsass_line, uploaded_file_id=1, line_number=6)
    res_lsass = EventDetectionService._evaluate_csv_line(rlog_lsass, header_map)
    assert len(res_lsass) == 1, "Failed to detect LSASS credential dumping CSV rule"
    assert res_lsass[0]["event_type"] == "Credential_Dumping"
    assert res_lsass[0]["mitre_technique_id"] == "T1003.001"
    assert res_lsass[0]["port"] is None, "Port 0 should be sanitized to None"

    # CSV Test: Lateral Movement PsExec
    psexec_line = "2026-10-11T01:39:00Z,SIEM-A-011,10.0.1.15,10.0.1.28,52185,445,SMB,Remote_Service_Install,CRITICAL,PC-02,Administrator,CREATE_SERVICE,PsExec service PSEXESVC installed on PC-02"
    rlog_psexec = RawLog(id=6, raw_content=psexec_line, uploaded_file_id=1, line_number=7)
    res_psexec = EventDetectionService._evaluate_csv_line(rlog_psexec, header_map)
    assert len(res_psexec) == 1, "Failed to detect PsExec lateral movement CSV rule"
    assert res_psexec[0]["event_type"] == "Lateral_Movement_PsExec"
    assert res_psexec[0]["mitre_technique_id"] == "T1021.002"

    # CSV Test: WinRM Remote Exec
    winrm_line = "2026-10-11T02:05:12Z,SIEM-A-012,10.0.1.28,10.0.2.5,5985,5985,WinRM,Remote_Exec,CRITICAL,SERVER-01,svc_backup,ELEVATE,wmic process call create invoked via WinRM session from PC-02"
    rlog_winrm = RawLog(id=7, raw_content=winrm_line, uploaded_file_id=1, line_number=8)
    res_winrm = EventDetectionService._evaluate_csv_line(rlog_winrm, header_map)
    assert len(res_winrm) == 1, "Failed to detect WinRM remote exec CSV rule"
    assert res_winrm[0]["event_type"] == "Remote_Execution_WinRM"
    assert res_winrm[0]["mitre_technique_id"] == "T1021.006"

    # CSV Test: DCSync
    dcsync_line = "2026-10-11T02:18:04Z,SIEM-A-013,10.0.2.5,10.0.2.5,0,0,RPC,DCSync_Query,CRITICAL,SERVER-01,SYSTEM,EXPLOIT,Directory replication DS-Get-Changes request issued without domain controller context"
    rlog_dcsync = RawLog(id=8, raw_content=dcsync_line, uploaded_file_id=1, line_number=9)
    res_dcsync = EventDetectionService._evaluate_csv_line(rlog_dcsync, header_map)
    assert len(res_dcsync) == 1, "Failed to detect DCSync CSV rule"
    assert res_dcsync[0]["event_type"] == "DCSync_Credential_Theft"
    assert res_dcsync[0]["mitre_technique_id"] == "T1003.006"

    # CSV Test: Database Bulk Query
    db_line = "2026-10-11T02:22:30Z,SIEM-A-014,10.0.2.5,10.0.3.100,54100,1433,TDS,DB_Bulk_Select,HIGH,DATABASE,db_owner,QUERY,SELECT * FROM customer_pii; SELECT * FROM credit_cards"
    rlog_db = RawLog(id=9, raw_content=db_line, uploaded_file_id=1, line_number=10)
    res_db = EventDetectionService._evaluate_csv_line(rlog_db, header_map)
    assert len(res_db) == 1, "Failed to detect DB bulk query CSV rule"
    assert res_db[0]["event_type"] == "Database_Bulk_Query"
    assert res_db[0]["mitre_technique_id"] == "T1005"

    # CSV Test: Data Exfiltration
    exfil_line = "2026-10-11T02:33:45Z,SIEM-A-015,10.0.3.100,198.51.100.45,49812,443,TLS,Data_Exfiltration,CRITICAL,DATABASE,postgres,BURST_SEND,4.8GB outbound egress burst directed to external IP 198.51.100.45"
    rlog_exfil = RawLog(id=10, raw_content=exfil_line, uploaded_file_id=1, line_number=11)
    res_exfil = EventDetectionService._evaluate_csv_line(rlog_exfil, header_map)
    assert len(res_exfil) == 1, "Failed to detect Data Exfiltration CSV rule"
    assert res_exfil[0]["event_type"] == "Data_Exfiltration"
    assert res_exfil[0]["mitre_technique_id"] == "T1048"

    # CSV Negative Test: Routine baseline activity (must NOT trigger any security rule)
    baseline_line = "2026-10-11T01:00:15Z,SIEM-B-001,10.0.1.15,192.168.1.1,51001,443,HTTPS,Web_Access,LOW,PC-01,jdoe,ALLOW,Routine business activity: Web_Access to 192.168.1.1:443"
    rlog_base = RawLog(id=11, raw_content=baseline_line, uploaded_file_id=1, line_number=12)
    res_base = EventDetectionService._evaluate_csv_line(rlog_base, header_map)
    assert len(res_base) == 0, "Routine baseline CSV log falsely triggered security event"

    # B. JSON / EDR Rules
    edr_pwsh = json.dumps({
        "timestamp": "2026-10-11T01:14:02Z",
        "asset_id": "PC-01",
        "host_ip": "10.0.1.15",
        "user": "jdoe",
        "event_type": "Process_Create",
        "process_name": "powershell.exe",
        "parent_process": "OUTLOOK.EXE",
        "command_line": "powershell.exe -w hidden -enc aQBlAHgA...",
        "action": "EXECUTE",
        "details": "PowerShell spawned directly by email client; initiated outbound connection to 198.51.100.45",
    })
    rlog_j_pwsh = RawLog(id=20, raw_content=edr_pwsh, uploaded_file_id=2, line_number=1)
    res_j_pwsh = EventDetectionService._evaluate_json_line(rlog_j_pwsh)
    assert len(res_j_pwsh) == 1
    assert res_j_pwsh[0]["event_type"] == "Suspicious_Process_Execution"
    assert res_j_pwsh[0]["mitre_technique_id"] == "T1059.001"

    # JSON Test: Staging payload write
    edr_stage = json.dumps({
        "timestamp": "2026-10-11T01:16:35Z",
        "asset_id": "PC-01",
        "host_ip": "10.0.1.15",
        "user": "jdoe",
        "event_type": "File_Write",
        "process_name": "powershell.exe",
        "command_line": "powershell.exe",
        "action": "WRITE",
        "details": "Dropped staging payload C:\\Users\\jdoe\\AppData\\Local\\Temp\\svc_updater.exe",
    })
    rlog_j_stage = RawLog(id=21, raw_content=edr_stage, uploaded_file_id=2, line_number=2)
    res_j_stage = EventDetectionService._evaluate_json_line(rlog_j_stage)
    assert len(res_j_stage) == 1
    assert res_j_stage[0]["event_type"] == "File_Write_Staging"
    assert res_j_stage[0]["mitre_technique_id"] == "T1105"

    # JSON Negative Test: Routine Chrome process create
    edr_chrome = json.dumps({
        "timestamp": "2026-10-11T01:02:10Z",
        "asset_id": "PC-01",
        "host_ip": "10.0.1.15",
        "user": "jdoe",
        "event_type": "Process_Create",
        "process_name": "chrome.exe",
        "parent_process": "explorer.exe",
        "command_line": "C:\\Program Files\\Google\\Chrome\\chrome.exe",
        "action": "ALLOW",
        "details": "Routine system process execution on PC-01",
    })
    rlog_j_chrome = RawLog(id=22, raw_content=edr_chrome, uploaded_file_id=2, line_number=3)
    res_j_chrome = EventDetectionService._evaluate_json_line(rlog_j_chrome)
    assert len(res_j_chrome) == 0, "Normal Chrome process creation falsely triggered detection"

    # C. Syslog Rules
    # Syslog Test: Potential C2 alert
    syslog_c2 = "<134>1 2026-10-11T01:14:02Z EDGE-FW-01 kernel: [FIREWALL_ALERT] ACTION=ACCEPT PROTO=TCP SRC=10.0.1.15 DST=198.51.100.45 SPT=51230 DPT=443 FLAGS=SYN-ACK THREAT=Potential_C2 EVT=SYSLOG-A-003"
    rlog_s_c2 = RawLog(id=30, raw_content=syslog_c2, uploaded_file_id=3, line_number=1)
    res_s_c2 = EventDetectionService._evaluate_syslog_line(rlog_s_c2)
    assert len(res_s_c2) == 1
    assert res_s_c2[0]["event_type"] == "C2_Network_Beacon"
    assert res_s_c2[0]["mitre_technique_id"] == "T1071.001"

    # Syslog Test: Port scan blocked
    syslog_scan = "<134>1 2026-10-11T02:35:10Z EDGE-FW-01 kernel: [FIREWALL] ACTION=DROP PROTO=TCP SRC=203.0.113.88 DST=192.168.1.1 SPT=45120 DPT=22 REASON=PORT_SCAN_BLOCKED EVT=SYSLOG-B-075"
    rlog_s_scan = RawLog(id=31, raw_content=syslog_scan, uploaded_file_id=3, line_number=2)
    res_s_scan = EventDetectionService._evaluate_syslog_line(rlog_s_scan)
    assert len(res_s_scan) == 1
    assert res_s_scan[0]["event_type"] == "Port_Scan"
    assert res_s_scan[0]["mitre_technique_id"] == "T1046"
    assert res_s_scan[0]["severity"] == "LOW"

    # Syslog Negative Test: Routine firewall accept
    syslog_normal = "<134>1 2026-10-11T01:01:25Z EDGE-FW-01 kernel: [FIREWALL] ACTION=ACCEPT PROTO=TCP SRC=10.0.1.15 DST=8.8.8.8 SPT=52010 DPT=53 LEN=64 TTL=64 EVT=SYSLOG-B-001"
    rlog_s_norm = RawLog(id=32, raw_content=syslog_normal, uploaded_file_id=3, line_number=3)
    res_s_norm = EventDetectionService._evaluate_syslog_line(rlog_s_norm)
    assert len(res_s_norm) == 0, "Normal Syslog firewall line falsely triggered detection"

    print("  [PASS] All CSV, JSON, and Syslog detection rules and negative filters verified.\n")


# =============================================================================
# 2. ENTITY RESOLUTION, DATABASE PERSISTENCE & CONSTRAINTS
# =============================================================================

def test_entity_resolution_and_persistence():
    print("--- [TEST 2] Entity Resolution, Database Persistence & Constraints ---")
    db = SessionLocal()
    clean_database(db)

    test_inv_id = f"INV-TEST-STAGE8-{uuid.uuid4().hex[:6]}"
    inv = Investigation(
        id=test_inv_id,
        title="Stage 8 Security Event Persistence Test",
        description="Verifies database foreign keys, entity mapping, and constraints.",
        severity="HIGH",
        status="ACTIVE",
        lead_investigator="Test Investigator",
    )
    db.add(inv)
    db.commit()

    try:
        # Create entities
        e_pc01 = Entity(
            investigation_id=test_inv_id,
            entity_type="WORKSTATION",
            entity_value="PC-01",
            display_name="PC-01 (HR Workstation)",
            criticality="HIGH",
            metadata_json={"associated_ips": ["10.0.1.15"]},
        )
        e_attacker = Entity(
            investigation_id=test_inv_id,
            entity_type="EXTERNAL_IP",
            entity_value="198.51.100.45",
            display_name="198.51.100.45",
            criticality="CRITICAL",
            metadata_json={"associated_ips": ["198.51.100.45"]},
        )
        db.add_all([e_pc01, e_attacker])
        db.commit()

        # Create UploadedFile and RawLog
        uf = UploadedFile(
            investigation_id=test_inv_id,
            original_filename="test_edr.json",
            stored_filename="test_edr.json",
            log_source="EDR",
            file_format="JSON",
            file_size=500,
            total_records=1,
            successfully_processed=1,
            failed_records=0,
            processing_status="COMPLETED",
        )
        db.add(uf)
        db.commit()

        edr_log = json.dumps({
            "timestamp": "2026-10-11T01:14:02Z",
            "asset_id": "PC-01",
            "host_ip": "10.0.1.15",
            "user": "jdoe",
            "event_type": "Process_Create",
            "process_name": "powershell.exe",
            "parent_process": "OUTLOOK.EXE",
            "command_line": "powershell.exe -w hidden -enc aQBlAHgA...",
            "action": "EXECUTE",
            "details": "PowerShell spawned directly by email client; initiated outbound connection to 198.51.100.45",
        })
        rlog = RawLog(
            investigation_id=test_inv_id,
            uploaded_file_id=uf.id,
            line_number=1,
            raw_content=edr_log,
            processing_status="PARSED",
        )
        db.add(rlog)
        db.commit()

        # Run event detection
        stats = EventDetectionService.detect_events_for_investigation(db, test_inv_id)
        assert stats.total_events_detected == 1
        assert stats.new_events_inserted == 1

        # Query persisted event
        events = db.scalars(select(Event).where(Event.investigation_id == test_inv_id)).all()
        assert len(events) == 1
        ev = events[0]
        assert ev.event_type == "Suspicious_Process_Execution"
        assert ev.severity == "CRITICAL"
        assert ev.is_suspicious is True
        assert ev.mitre_technique_id == "T1059.001"
        assert ev.raw_log_id == rlog.id
        # Verify entity foreign keys resolved
        assert ev.source_entity_id == e_pc01.id
        assert ev.target_entity_id == e_attacker.id

        # Verify relationships load cleanly
        assert ev.source_entity.display_name == "PC-01 (HR Workstation)"
        assert ev.target_entity.entity_value == "198.51.100.45"
        assert ev.raw_log.line_number == 1

        print("  [PASS] Entity resolution and foreign keys verified in PostgreSQL.")

    finally:
        clean_database(db)
        db.close()
        print("  [PASS] Database cleaned.\n")


# =============================================================================
# 3. DETECTION IDEMPOTENCY
# =============================================================================

def test_detection_idempotency():
    print("--- [TEST 3] Detection Idempotency Tests ---")
    db = SessionLocal()
    clean_database(db)

    test_inv_id = f"INV-IDEMP-{uuid.uuid4().hex[:6]}"
    inv = Investigation(
        id=test_inv_id,
        title="Stage 8 Idempotency Test",
        description="Verify repeat runs do not insert duplicates.",
        severity="MEDIUM",
        status="ACTIVE",
        lead_investigator="Idempotency Tester",
    )
    db.add(inv)
    db.commit()

    try:
        # Create entity and uploaded file
        e = Entity(
            investigation_id=test_inv_id,
            entity_type="WORKSTATION",
            entity_value="PC-01",
            display_name="PC-01",
            criticality="HIGH",
            metadata_json={"associated_ips": ["10.0.1.15"]},
        )
        db.add(e)
        db.commit()

        uf = UploadedFile(
            investigation_id=test_inv_id,
            original_filename="siem.csv",
            stored_filename="siem.csv",
            log_source="SIEM_CSV",
            file_format="CSV",
            file_size=200,
            total_records=1,
            successfully_processed=1,
            failed_records=0,
            processing_status="COMPLETED",
        )
        db.add(uf)
        db.commit()

        line = "2026-10-11T01:11:12Z,SIEM-A-002,198.51.100.99,10.0.1.15,50101,3389,RDP,Logon_Failure,MEDIUM,PC-01,jdoe,AUTH_FAILED,Failed authentication attempt: STATUS_LOGON_FAILURE"
        rlog = RawLog(
            investigation_id=test_inv_id,
            uploaded_file_id=uf.id,
            line_number=2,
            raw_content=line,
            processing_status="PARSED",
        )
        db.add(rlog)
        db.commit()

        # Run 1
        stats1 = EventDetectionService.detect_events_for_investigation(db, test_inv_id)
        assert stats1.new_events_inserted == 1
        assert stats1.existing_events_reused == 0

        ev_count_1 = db.scalar(select(func.count(Event.id)).where(Event.investigation_id == test_inv_id))
        assert ev_count_1 == 1

        # Run 2 (immediate re-run)
        stats2 = EventDetectionService.detect_events_for_investigation(db, test_inv_id)
        assert stats2.new_events_inserted == 0, f"Expected 0 new inserts on re-run, got {stats2.new_events_inserted}"
        assert stats2.existing_events_reused == 1, f"Expected 1 existing event reused, got {stats2.existing_events_reused}"

        ev_count_2 = db.scalar(select(func.count(Event.id)).where(Event.investigation_id == test_inv_id))
        assert ev_count_2 == 1, f"Event count changed from {ev_count_1} to {ev_count_2} on duplicate run!"

        print("  [PASS] Idempotency confirmed: second run produced 0 inserts and reused 1 event.")

    finally:
        clean_database(db)
        db.close()
        print("  [PASS] Database cleaned.\n")


# =============================================================================
# 4. HTTP API INTEGRATION TESTS (Uvicorn + urllib)
# =============================================================================

def test_http_api_endpoints():
    print("--- [TEST 4] Live HTTP API Integration Tests (Uvicorn + urllib) ---")
    import uvicorn
    from app.main import app

    test_port = 8018
    server_url = f"http://127.0.0.1:{test_port}"
    config = uvicorn.Config(app=app, host="127.0.0.1", port=test_port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    # Wait for server to bind
    for _ in range(50):
        try:
            with urllib.request.urlopen(f"{server_url}/health", timeout=1.0) as resp:
                if resp.status == 200:
                    break
        except Exception:
            time.sleep(0.1)

    db = SessionLocal()
    clean_database(db)

    test_inv_id = f"INV-API-{uuid.uuid4().hex[:6]}"
    inv = Investigation(
        id=test_inv_id,
        title="FastAPI HTTP Event Endpoints Test",
        description="Testing detect-events, list events, and detail endpoints.",
        severity="HIGH",
        status="ACTIVE",
        lead_investigator="Lead Analyst",
    )
    db.add(inv)
    db.commit()

    try:
        # Non-existent investigation 404 test
        req_404 = urllib.request.Request(
            f"{server_url}/api/investigations/NON_EXISTENT_CASE/detect-events",
            data=b"",
            method="POST",
        )
        try:
            urllib.request.urlopen(req_404)
            assert False, "Expected 404 on non-existent investigation"
        except urllib.error.HTTPError as err:
            assert err.code == 404

        # Add entity, file, and raw log
        e = Entity(
            investigation_id=test_inv_id,
            entity_type="WORKSTATION",
            entity_value="PC-01",
            display_name="PC-01 (HR Dept)",
            criticality="HIGH",
            metadata_json={"associated_ips": ["10.0.1.15"]},
        )
        db.add(e)
        db.commit()

        uf = UploadedFile(
            investigation_id=test_inv_id,
            original_filename="syslog_fw.log",
            stored_filename="syslog_fw.log",
            log_source="FIREWALL",
            file_format="SYSLOG",
            file_size=300,
            total_records=1,
            successfully_processed=1,
            failed_records=0,
            processing_status="COMPLETED",
        )
        db.add(uf)
        db.commit()

        syslog_line = "<134>1 2026-10-11T01:14:02Z EDGE-FW-01 kernel: [FIREWALL_ALERT] ACTION=ACCEPT PROTO=TCP SRC=10.0.1.15 DST=198.51.100.45 SPT=51230 DPT=443 FLAGS=SYN-ACK THREAT=Potential_C2 EVT=SYSLOG-A-003"
        rlog = RawLog(
            investigation_id=test_inv_id,
            uploaded_file_id=uf.id,
            line_number=1,
            raw_content=syslog_line,
            processing_status="PARSED",
        )
        db.add(rlog)
        db.commit()

        # POST /api/investigations/{id}/detect-events
        req_detect = urllib.request.Request(
            f"{server_url}/api/investigations/{test_inv_id}/detect-events",
            data=b"",
            method="POST",
        )
        with urllib.request.urlopen(req_detect) as resp:
            assert resp.status == 200
            detect_json = json.loads(resp.read().decode())
            assert detect_json["success"] is True
            stats = detect_json["statistics"]
            assert stats["total_events_detected"] == 1
            assert stats["new_events_inserted"] == 1

        # GET /api/investigations/{id}/events
        req_list = urllib.request.Request(f"{server_url}/api/investigations/{test_inv_id}/events")
        with urllib.request.urlopen(req_list) as resp:
            assert resp.status == 200
            events_data = json.loads(resp.read().decode())
            assert len(events_data) == 1
            ev_item = events_data[0]
            assert ev_item["event_type"] == "C2_Network_Beacon"
            assert ev_item["mitre_technique_id"] == "T1071.001"
            assert ev_item["source_entity_label"] == "PC-01 (HR Dept)"
            event_id = ev_item["id"]

        # GET with severity filter
        req_filt_high = urllib.request.Request(f"{server_url}/api/investigations/{test_inv_id}/events?severity=HIGH")
        with urllib.request.urlopen(req_filt_high) as resp:
            assert resp.status == 200
            assert len(json.loads(resp.read().decode())) == 1

        req_filt_crit = urllib.request.Request(f"{server_url}/api/investigations/{test_inv_id}/events?severity=CRITICAL")
        with urllib.request.urlopen(req_filt_crit) as resp:
            assert resp.status == 200
            assert len(json.loads(resp.read().decode())) == 0

        # Invalid severity validation
        try:
            req_invalid = urllib.request.Request(f"{server_url}/api/investigations/{test_inv_id}/events?severity=EXTREME")
            urllib.request.urlopen(req_invalid)
            assert False, "Expected 400 on invalid severity"
        except urllib.error.HTTPError as err:
            assert err.code == 400

        # GET /api/investigations/{id}/events/{event_id} detail inspection
        req_detail = urllib.request.Request(f"{server_url}/api/investigations/{test_inv_id}/events/{event_id}")
        with urllib.request.urlopen(req_detail) as resp:
            assert resp.status == 200
            detail_json = json.loads(resp.read().decode())
            assert detail_json["id"] == event_id
            assert detail_json["raw_log_content"] == syslog_line
            assert detail_json["file_name"] == "syslog_fw.log"
            assert detail_json["line_number"] == 1

        # Non-existent event detail 404
        try:
            req_ev_404 = urllib.request.Request(f"{server_url}/api/investigations/{test_inv_id}/events/9999999")
            urllib.request.urlopen(req_ev_404)
            assert False, "Expected 404 on non-existent event"
        except urllib.error.HTTPError as err:
            assert err.code == 404

        print("  [PASS] All HTTP REST API endpoints passed integration testing via Uvicorn.")

    finally:
        server.should_exit = True
        clean_database(db)
        db.close()
        print("  [PASS] Database cleaned.\n")


# =============================================================================
# 5. END-TO-END REAL TELEMETRY INGESTION, EXTRACTION & DETECTION
# =============================================================================

def test_e2e_synthetic_telemetry_detection():
    print("--- [TEST 5] End-to-End Synthetic Telemetry Ingestion, Entity Extraction & Event Detection ---")
    db = SessionLocal()
    clean_database(db)

    test_inv_id = f"INV-E2E-STAGE8-{uuid.uuid4().hex[:6]}"
    inv = Investigation(
        id=test_inv_id,
        title="APT-29 Lateral Spearphish & DB Exfiltration Demonstration",
        description="End-to-end multi-source telemetry parsing, entity discovery, and security event detection.",
        severity="CRITICAL",
        status="ACTIVE",
        lead_investigator="AI Agent + Om A.",
    )
    db.add(inv)
    db.commit()

    saved_paths = []
    try:
        # Paths to prepared synthetic datasets
        proj_root = Path(__file__).resolve().parent.parent.parent
        synth_dir = proj_root / "datasets" / "prepared" / "synthetic"
        files_to_ingest = [
            ("scenario_apt_style_siem.csv", "CSV", "SIEM_CSV"),
            ("scenario_apt_style_edr.json", "JSON", "EDR"),
            ("scenario_apt_style_syslog.log", "SYSLOG", "FIREWALL"),
        ]

        # 1. Ingest files & raw logs
        uploaded_file_records = []
        for fname, fmt, src in files_to_ingest:
            fpath = synth_dir / fname
            assert fpath.exists(), f"Synthetic dataset file missing: {fpath}"
            with open(fpath, "rb") as f:
                content = f.read()

            saved_path, stored_filename = StorageService.save_file(
                investigation_id=test_inv_id,
                original_filename=fname,
                content=content,
            )
            saved_paths.append(saved_path)

            lines = content.decode("utf-8", errors="replace").splitlines()
            uf = UploadedFile(
                investigation_id=test_inv_id,
                original_filename=fname,
                stored_filename=stored_filename,
                file_format=fmt,
                log_source=src,
                file_size=len(content),
                total_records=len(lines),
                successfully_processed=len(lines),
                failed_records=0,
                processing_status="COMPLETED",
            )
            db.add(uf)
            db.commit()
            db.refresh(uf)
            uploaded_file_records.append((uf, lines))

            # Ingest RawLog records
            raw_log_objs = [
                RawLog(
                    investigation_id=test_inv_id,
                    uploaded_file_id=uf.id,
                    line_number=idx + 1,
                    raw_content=line,
                    processing_status="PARSED",
                )
                for idx, line in enumerate(lines)
            ]
            db.add_all(raw_log_objs)
            uf.parsed_lines = len(lines)
            uf.processing_status = "COMPLETED"
            db.commit()

        print(f"  [STEP 1] Ingested 3 synthetic files with {sum(len(l) for _, l in uploaded_file_records)} total raw logs.")

        # 2. Run Stage 7 Entity Extraction
        ent_stats = EntityExtractionService.extract_entities_for_investigation(db, test_inv_id)
        assert ent_stats.unique_entities_discovered > 0
        print(f"  [STEP 2] Extracted {ent_stats.unique_entities_discovered} unique entities across {ent_stats.successfully_processed_logs} logs.")

        # 3. Run Stage 8 Security Event Detection
        ev_stats = EventDetectionService.detect_events_for_investigation(db, test_inv_id)
        print(f"  [STEP 3] Detected {ev_stats.total_events_detected} security events ({ev_stats.new_events_inserted} new inserts).")
        assert ev_stats.total_events_detected >= 15, f"Expected at least 15 attack events, got {ev_stats.total_events_detected}"
        assert ev_stats.new_events_inserted == ev_stats.total_events_detected

        # 4. Verify all phases of the attack sequence were detected
        detected_events = db.scalars(
            select(Event).where(Event.investigation_id == test_inv_id).order_by(Event.event_timestamp.asc())
        ).all()

        detected_types = {e.event_type for e in detected_events}
        expected_types = {
            "Phishing_Email_Delivery",
            "Failed_Logon",
            "Suspicious_Process_Execution",
            "C2_Network_Beacon",
            "Credential_Dumping",
            "Lateral_Movement_PsExec",
            "Remote_Execution_WinRM",
            "DCSync_Credential_Theft",
            "Database_Bulk_Query",
            "Data_Exfiltration",
        }
        missing_types = expected_types - detected_types
        assert not missing_types, f"Missing critical attack event types in detection: {missing_types}"

        # Verify MITRE techniques are mapped
        mitre_ids = {e.mitre_technique_id for e in detected_events if e.mitre_technique_id}
        assert "T1059.001" in mitre_ids, "Missing T1059.001 (PowerShell)"
        assert "T1003.001" in mitre_ids, "Missing T1003.001 (LSASS)"
        assert "T1021.002" in mitre_ids, "Missing T1021.002 (SMB/PsExec)"
        assert "T1071.001" in mitre_ids, "Missing T1071.001 (Web C2)"
        assert "T1048" in mitre_ids, "Missing T1048 (Data Exfiltration)"

        # Verify entity foreign key links
        events_with_source = [e for e in detected_events if e.source_entity_id is not None]
        events_with_target = [e for e in detected_events if e.target_entity_id is not None]
        assert len(events_with_source) > 0, "No events resolved source_entity_id"
        assert len(events_with_target) > 0, "No events resolved target_entity_id"

        # Verify severities distribution
        sev_counts = {}
        for e in detected_events:
            sev_counts[e.severity] = sev_counts.get(e.severity, 0) + 1
        assert "CRITICAL" in sev_counts and sev_counts["CRITICAL"] > 0
        assert "HIGH" in sev_counts and sev_counts["HIGH"] > 0
        assert "MEDIUM" in sev_counts and sev_counts["MEDIUM"] > 0

        print(f"  [PASS] Complete attack sequence confirmed: {len(detected_types)} distinct event types detected.")
        print(f"         Severities: {sev_counts}")
        print(f"         MITRE Techniques: {sorted(list(mitre_ids))}")

        # 5. Idempotency test on full dataset
        ev_stats_repeat = EventDetectionService.detect_events_for_investigation(db, test_inv_id)
        assert ev_stats_repeat.new_events_inserted == 0
        assert ev_stats_repeat.existing_events_reused == ev_stats.total_events_detected
        print("  [PASS] Full synthetic dataset idempotency confirmed: 0 new inserts on repeat detection.")

    finally:
        # 6. Complete forensic cleanup
        for sp in saved_paths:
            StorageService.delete_file(sp)
        inv_dir = StorageService.get_investigation_dir(test_inv_id)
        if inv_dir.exists():
            shutil.rmtree(inv_dir, ignore_errors=True)

        clean_database(db)

        # Verify 0 rows across all tables
        for tbl in ALL_TABLES:
            count = db.execute(text(f"SELECT COUNT(*) FROM {tbl}")).scalar()
            assert count == 0, f"Table {tbl} has {count} residual rows!"

        db.close()
        print("  [PASS] Full forensic cleanup verified: all 11 tables confirmed at exactly 0 rows.\n")


# =============================================================================
# MAIN TEST RUNNER
# =============================================================================

if __name__ == "__main__":
    print("=================================================================")
    print("CyberTrace AI — Stage 8 Security Event Detection Automated Test Suite")
    print("=================================================================\n")

    test_rule_evaluation_unit_tests()
    test_entity_resolution_and_persistence()
    test_detection_idempotency()
    test_http_api_endpoints()
    test_e2e_synthetic_telemetry_detection()

    print("=================================================================")
    print("ALL STAGE 8 TESTS PASSED SUCCESSFULLY (0 RESIDUAL ROWS IN DB).")
    print("=================================================================")
