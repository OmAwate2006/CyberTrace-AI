# CyberTrace AI — Dataset Repository & Documentation

**Project:** AI-Powered Cyber Attack Investigation and Attack-Path Reconstruction System (CyberTrace AI)  
**Catalog Status:** Stage 6.5 — Synthetic + Public Benchmark Datasets (Steps 2A–2D Complete)  
**Target Architecture:** Multi-Source Telemetry (SIEM CSV, Windows EDR JSON, RFC 5424 SYSLOG, Network Flows)  

---

## 1. Directory Structure

```
datasets/
├── README.md                                   # Comprehensive catalog & provenance documentation
├── raw/                                        # Unmodified public dataset archives / raw excerpts (read-only)
│   ├── lanl/                                   # Los Alamos National Laboratory Cyber Security raw excerpts
│   │   └── download_meta.json (not present)    # Will be created after user downloads auth.txt.gz
│   └── cicids2017/                             # CICIDS2017 raw PortScan flow sample
│       ├── Friday-PortScan-sample.csv          # 3,000 rows (1,500 BENIGN + 1,500 PortScan)
│       └── download_meta.json                  # Source URL, SHA-256, row counts
├── prepared/                                   # Pre-formatted, validated telemetry (<10 MB, upload-ready)
│   ├── synthetic/                              # Primary 8-host APT simulated demonstration telemetry
│   │   ├── scenario_apt_style_siem.csv
│   │   ├── scenario_apt_style_edr.json
│   │   └── scenario_apt_style_syslog.log
│   ├── lanl/                                   # LANL prepared auth subset (requires user download first)
│   │   └── lanl_preparation_report.json        # ACCESS_RESTRICTED status report
│   └── cicids2017/                             # Formatted CICIDS2017 perimeter netflow subsets
│       ├── cicids2017_network_flows_prepared.csv  # 3,000 rows, 31 columns (30 features + Label)
│       └── cicids2017_preparation_report.json
├── metadata/                                   # Provenance manifests, checksums, and ground-truth attack paths
│   ├── ground_truth_paths.json                 # Formal multi-hop attack transitions & MITRE ATT&CK mapping
│   ├── synthetic_dataset_manifest.json         # Manifest with record counts and SHA-256 checksums
│   └── public_dataset_manifest.json            # LANL + CICIDS2017 access status and checksums
└── tools/                                      # Deterministic generators, preparation scripts, and validators
    ├── generate_synthetic_dataset.py           # Python standard library deterministic generator (Seed: 20261011)
    ├── validate_generated_dataset.py           # In-memory validator using Stage 5 & 6 services
    ├── download_cicids2017_sample.py           # Downloads 3,000 row CICIDS2017 sample from HuggingFace
    ├── prepare_cicids2017_dataset.py           # Normalizes CICIDS2017 raw sample → prepared CSV
    ├── prepare_lanl_dataset.py                 # LANL preparation (runs in ACCESS_RESTRICTED mode until raw files present)
    └── validate_public_datasets.py             # Validates all public + synthetic datasets + DB integrity
```

---

## 2. Distinction Between Synthetic and Public Benchmarks

> [!IMPORTANT]
> **Fictional Simulation Declaration:**  
> The telemetry in `datasets/prepared/synthetic/` is **entirely synthetic and deterministic**. It models an Advanced Persistent Threat (APT) multi-hop intrusion across eight simulated enterprise assets for student engineering design (EDI) and algorithmic evaluation. It does **not** represent real-world compromised infrastructure.

- **Primary Demonstration (Synthetic APT):** Designed to test end-to-end multi-hop causal reasoning across all 5 MITRE tactics from external C2 ingress through internal pivot endpoints to database exfiltration.
- **Benchmark Evaluation (LANL & CICIDS2017):** Real-world enterprise authentication and network flow benchmarks used in later stages to validate detection robustness against high-entropy background noise.

---

## 3. Simulated Enterprise Scenario & Asset Mapping

The synthetic dataset models an intrusion campaign traversing eight defined assets:

| Asset ID | IP Address | Host Role | Scenario Significance |
|---|---|---|---|
| **`Attacker`** | `198.51.100.45` | External Adversary / C2 | Initial lure sender & exfiltration destination dropzone |
| **`MAIL-GW-01`** | `10.0.0.10` | Inbound Mail Gateway | Delivers phishing attachment `INVOICE_OCT2026.pdf.exe` |
| **`PC-01`** | `10.0.1.15` | HR Client Workstation | Initial execution via PowerShell; C2 beacon; LSASS dump |
| **`PC-02`** | `10.0.1.28` | Finance Client Workstation | Pivot endpoint; SMB Pass-The-Hash with `Administrator` NTLM |
| **`SERVER-01`** | `10.0.2.5` | Domain Controller / Core Server | WinRM remote execution; DCSync replication privilege escalation |
| **`DATABASE`** | `10.0.3.100` | Production Database Server | High-value target; SQL bulk query; 4.8 GB egress burst |
| **`EDGE-FW-01`** | `192.168.1.1` | Perimeter Next-Gen Firewall | Logs outbound HTTPS beacons and high-volume egress anomalies |
| **`JUMPBOX-DEV`** | `10.0.1.99` | Administrator Jumpbox | Generates baseline benign administrative activity (LDAP/SSH) |

---

## 4. Prepared Telemetry Files

### 4.1 `scenario_apt_style_siem.csv`
- **Format:** Standard SIEM CSV with headers.
- **Record Count:** 140 rows.
- **Columns:** `timestamp, event_id, source_ip, dest_ip, source_port, dest_port, protocol, event_type, severity, asset_id, user, action, details`.
- **Scope:** 125 benign business records (DNS, NTP, intranet web access, routine logins) interleaved with 15 attack sequence events spanning failed logins, C2 establishment, SMB Pass-The-Hash, WinRM execution, DCSync requests, and exfiltration.

### 4.2 `scenario_apt_style_edr.json`
- **Format:** Newline-Delimited JSON (NDJSON), 1 JSON object per line.
- **Record Count:** 113 records.
- **Scope:** Endpoint process creation, LSASS memory handle access (`svchost_fake.exe`), service installation (`PSEXESVC`), remote WSMAN process activation, and database backup utility execution.

### 4.3 `scenario_apt_style_syslog.log`
- **Format:** RFC 5424 structured syslog text lines.
- **Record Count:** 109 records.
- **Scope:** Perimeter firewall accept/drop audit trails from `EDGE-FW-01`, inbound SMTP transaction logs from `MAIL-GW-01`, and Windows security audit events from `SERVER-01`.

---

## 5. Ground-Truth Attack Path

Full machine-readable ground truth is stored in [`datasets/metadata/ground_truth_paths.json`](file:///C:/Users/OM%20AWATE/Documents/AI-Powered%20Cybersecurity%20Incident%20Investigation/datasets/metadata/ground_truth_paths.json):

```
Hop 1: [Attacker: 198.51.100.45] ──(Phish/C2: 443)──> [PC-01: 10.0.1.15] (User: jdoe)
Hop 2: [PC-01: 10.0.1.15] ──(SMB Pass-The-Hash: 445)─> [PC-02: 10.0.1.28] (User: Administrator)
Hop 3: [PC-02: 10.0.1.28] ──(WinRM / DCSync: 5985)───> [SERVER-01: 10.0.2.5] (User: svc_backup -> SYSTEM)
Hop 4: [SERVER-01: 10.0.2.5] ──(TDS / SQL Query: 1433)─> [DATABASE: 10.0.3.100] (User: db_owner)
Hop 5: [DATABASE: 10.0.3.100] ──(TLS Exfiltration: 443)─> [Attacker: 198.51.100.45] (User: postgres)
```

---

## 6. Regeneration & Verification

### 6.1 Regenerating the Dataset
The dataset can be deterministically re-generated at any time using standard Python without external dependencies:

```powershell
backend\.venv\Scripts\python.exe datasets\tools\generate_synthetic_dataset.py
```

### 6.2 In-Memory Validation Check
Validate the dataset against Stage 5 `ValidationService` and Stage 6 `LogParserService`:

```powershell
backend\.venv\Scripts\python.exe datasets\tools\validate_generated_dataset.py
```

### 6.3 Checksum Verification
Verify the SHA-256 hashes against `datasets/metadata/synthetic_dataset_manifest.json`:

```powershell
Get-FileHash -Algorithm SHA256 datasets\prepared\synthetic\*
```

---

## 7. Ingestion via CyberTrace AI Application

To ingest these datasets into the application during a live demonstration:
1. Open the CyberTrace AI Web UI (`http://localhost:5173`) or use the REST API.
2. Select or create an incident case (e.g. `INC-2026-8842`).
3. Upload `scenario_apt_style_siem.csv`, `scenario_apt_style_edr.json`, and `scenario_apt_style_syslog.log`.
4. Trigger the **Parse Logs** action to ingest raw lines into the PostgreSQL 18 `raw_logs` table.

---

## 8. Public Dataset Summary

| Dataset | Source | Access | Raw File | Rows | Status |
|---|---|---|---|---|---|
| **Synthetic APT** | CyberTrace AI generated | ✅ Open | `datasets/prepared/synthetic/` | 362 total | READY |
| **CICIDS2017** | CIC/UNB via HuggingFace mirror | ✅ Open mirror | `datasets/raw/cicids2017/Friday-PortScan-sample.csv` | 3,000 | READY |
| **LANL Cyber1** | Los Alamos National Lab | 🔒 Email form gate | `datasets/raw/lanl/auth.txt.gz` _(not downloaded)_ | — | ACCESS_RESTRICTED |

### LANL Download Instructions (manual step required)

The LANL dataset requires the user to submit their email and usage description at:

**https://csr.lanl.gov/data/cyber1/**

After submission, download:
- `auth.txt.gz` → `datasets/raw/lanl/auth.txt.gz`
- `redteam.txt.gz` → `datasets/raw/lanl/redteam.txt.gz`

Then run:
```powershell
backend\.venv\Scripts\python.exe datasets\tools\prepare_lanl_dataset.py
```

### CICIDS2017 Validation

```powershell
backend\.venv\Scripts\python.exe datasets\tools\validate_public_datasets.py
```

Expected: **37 PASS | 0 WARN | 0 FAIL**

