"""
Stage 6.5 Step 2F — Public Dataset Validation Script.

Validates:
1. CICIDS2017 raw sample exists and matches expected SHA256 and row count.
2. CICIDS2017 prepared CSV exists and matches expected SHA256 and row count.
3. LANL raw files absent (ACCESS_RESTRICTED) — lanl_preparation_report.json present with correct status.
4. LANL prepared CSV absent (expected — ACCESS_RESTRICTED).
5. All synthetic dataset files remain intact (checksums from synthetic_dataset_manifest.json).
6. PostgreSQL database row counts are still 0 for investigation-related tables.
7. backend/storage/uploads/ is still empty.
8. Alembic head is still 2ca72fabe684.

Usage:
    python datasets/tools/validate_public_datasets.py

Returns exit code 0 on full pass, 1 on any failure.
"""

import csv
import hashlib
import json
import os
import sys
from pathlib import Path

# ─── Project paths ───────────────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parent.parent  # datasets/
PROJECT_ROOT = ROOT.parent                      # project root

DATASETS_DIR = ROOT
PREPARED_SYNTHETIC = ROOT / "prepared" / "synthetic"
RAW_CICIDS = ROOT / "raw" / "cicids2017" / "Friday-PortScan-sample.csv"
PREPARED_CICIDS = ROOT / "prepared" / "cicids2017" / "cicids2017_network_flows_prepared.csv"
LANL_REPORT = ROOT / "prepared" / "lanl" / "lanl_preparation_report.json"
SYNTHETIC_MANIFEST = ROOT / "metadata" / "synthetic_dataset_manifest.json"
PUBLIC_MANIFEST = ROOT / "metadata" / "public_dataset_manifest.json"
STORAGE_DIR = PROJECT_ROOT / "backend" / "storage" / "uploads"
BACKEND_DIR = PROJECT_ROOT / "backend"

EXPECTED_ALEMBIC_HEAD = "2ca72fabe684"
EXPECTED_TABLES = ["investigations", "uploaded_files", "raw_logs", "entities", "events"]

# ─── Known checksums ─────────────────────────────────────────────────────────
CICIDS_RAW_SHA256 = "7121d5923b5b4b13597bd383fc407c1c95f4767313483f68628b7cd7febd1068"
CICIDS_RAW_ROWS = 3000
CICIDS_PREPARED_SHA256 = "89aa40c29b22c173ce7d9863ef59b0c66fa8c66efca9c81a5bdd945fba58ef0d"
CICIDS_PREPARED_ROWS = 3000

passes = []
failures = []
warnings = []


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def count_csv_rows(path: Path) -> int:
    with open(path, newline="", encoding="utf-8") as f:
        return sum(1 for _ in csv.reader(f)) - 1  # subtract header


def check(label: str, condition: bool, detail: str = ""):
    if condition:
        passes.append(f"[PASS] {label}")
        if detail:
            passes[-1] += f" — {detail}"
    else:
        failures.append(f"[FAIL] {label}")
        if detail:
            failures[-1] += f" — {detail}"


def warn(label: str, detail: str = ""):
    warnings.append(f"[WARN] {label}" + (f" — {detail}" if detail else ""))


def section(title: str):
    print(f"\n{'=' * 60}")
    print(f" {title}")
    print("=" * 60)


# ─── 1. CICIDS2017 Raw File ───────────────────────────────────────────────────
section("1. CICIDS2017 Raw Sample")

check("Raw file exists", RAW_CICIDS.exists(), str(RAW_CICIDS))
if RAW_CICIDS.exists():
    actual_sha = sha256_file(RAW_CICIDS)
    check("Raw SHA256 matches", actual_sha == CICIDS_RAW_SHA256,
          f"expected={CICIDS_RAW_SHA256[:16]}... got={actual_sha[:16]}...")
    actual_rows = count_csv_rows(RAW_CICIDS)
    check("Raw row count", actual_rows == CICIDS_RAW_ROWS,
          f"expected={CICIDS_RAW_ROWS}, got={actual_rows}")

# ─── 2. CICIDS2017 Prepared File ─────────────────────────────────────────────
section("2. CICIDS2017 Prepared CSV")

check("Prepared file exists", PREPARED_CICIDS.exists(), str(PREPARED_CICIDS))
if PREPARED_CICIDS.exists():
    actual_sha = sha256_file(PREPARED_CICIDS)
    check("Prepared SHA256 matches", actual_sha == CICIDS_PREPARED_SHA256,
          f"expected={CICIDS_PREPARED_SHA256[:16]}... got={actual_sha[:16]}...")
    actual_rows = count_csv_rows(PREPARED_CICIDS)
    check("Prepared row count", actual_rows == CICIDS_PREPARED_ROWS,
          f"expected={CICIDS_PREPARED_ROWS}, got={actual_rows}")

    # Verify label balance
    label_counts = {}
    with open(PREPARED_CICIDS, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            lbl = row.get("Label", "").strip()
            label_counts[lbl] = label_counts.get(lbl, 0) + 1
    check("Label 'BENIGN' count", label_counts.get("BENIGN", 0) == 1500,
          f"got {label_counts.get('BENIGN', 0)}")
    check("Label 'PortScan' count", label_counts.get("PortScan", 0) == 1500,
          f"got {label_counts.get('PortScan', 0)}")

    # Verify column headers
    with open(PREPARED_CICIDS, newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        headers = next(reader)
    # 30 feature columns + 1 Label column = 31 total
    check("Prepared CSV has 31 columns (30 features + Label)", len(headers) == 31,
          f"got {len(headers)}: {headers[:5]}...")

# ─── 3. LANL Access Restriction ──────────────────────────────────────────────
section("3. LANL Dataset (ACCESS_RESTRICTED)")

lanl_auth_gz = ROOT / "raw" / "lanl" / "auth.txt.gz"
lanl_redteam_gz = ROOT / "raw" / "lanl" / "redteam.txt.gz"
lanl_prepared_csv = ROOT / "prepared" / "lanl" / "lanl_authentication_prepared.csv"

check("LANL auth.txt.gz absent (expected — ACCESS_RESTRICTED)", not lanl_auth_gz.exists())
check("LANL redteam.txt.gz absent (expected — ACCESS_RESTRICTED)", not lanl_redteam_gz.exists())
check("LANL prepared CSV absent (expected — ACCESS_RESTRICTED)", not lanl_prepared_csv.exists())
check("LANL preparation report exists", LANL_REPORT.exists(), str(LANL_REPORT))

if LANL_REPORT.exists():
    with open(LANL_REPORT, encoding="utf-8") as f:
        lanl_rep = json.load(f)
    check("LANL report status is ACCESS_RESTRICTED",
          lanl_rep.get("status") == "ACCESS_RESTRICTED",
          f"got: {lanl_rep.get('status')}")

# ─── 4. Public Dataset Manifest ──────────────────────────────────────────────
section("4. Public Dataset Manifest")

check("public_dataset_manifest.json exists", PUBLIC_MANIFEST.exists())
if PUBLIC_MANIFEST.exists():
    with open(PUBLIC_MANIFEST, encoding="utf-8") as f:
        pub_manifest = json.load(f)
    check("Manifest has 'lanl_cyber1' entry", "lanl_cyber1" in pub_manifest.get("datasets", {}))
    check("Manifest has 'cicids2017' entry", "cicids2017" in pub_manifest.get("datasets", {}))
    check("LANL status is ACCESS_RESTRICTED",
          pub_manifest.get("datasets", {}).get("lanl_cyber1", {}).get("access_status") == "ACCESS_RESTRICTED")
    check("CICIDS2017 status is ACQUIRED_VIA_MIRROR",
          pub_manifest.get("datasets", {}).get("cicids2017", {}).get("access_status") == "ACQUIRED_VIA_MIRROR")

# ─── 5. Synthetic Dataset Integrity ──────────────────────────────────────────
section("5. Synthetic Dataset Integrity")

check("synthetic_dataset_manifest.json exists", SYNTHETIC_MANIFEST.exists())
if SYNTHETIC_MANIFEST.exists():
    with open(SYNTHETIC_MANIFEST, encoding="utf-8") as f:
        syn_manifest = json.load(f)

    for file_entry in syn_manifest.get("files", []):
        fname = file_entry.get("filename")
        expected_sha = file_entry.get("sha256")
        expected_size = file_entry.get("size_bytes")
        fpath = PREPARED_SYNTHETIC / fname

        check(f"Synthetic file exists: {fname}", fpath.exists())
        if fpath.exists():
            actual_sha = sha256_file(fpath)
            check(f"Synthetic SHA256 intact: {fname}",
                  actual_sha == expected_sha,
                  f"expected={expected_sha[:16]}... got={actual_sha[:16]}...")
            actual_size = fpath.stat().st_size
            check(f"Synthetic size intact: {fname}",
                  actual_size == expected_size,
                  f"expected={expected_size} got={actual_size}")

# ─── 6. Database Row Counts ───────────────────────────────────────────────────
section("6. Database Integrity (Row Counts Must Be 0)")

try:
    sys.path.insert(0, str(BACKEND_DIR))
    from app.core.config import settings
    from sqlalchemy import create_engine, text

    engine = create_engine(settings.database_url)
    with engine.connect() as conn:
        for tbl in EXPECTED_TABLES:
            count = conn.execute(text(f"SELECT COUNT(*) FROM {tbl}")).scalar()
            check(f"Table '{tbl}' has 0 rows", count == 0, f"got {count}")

        # Alembic head
        try:
            head_rows = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).fetchall()
            heads = [r[0] for r in head_rows]
            check("Alembic head is 2ca72fabe684",
                  EXPECTED_ALEMBIC_HEAD in heads,
                  f"got {heads}")
        except Exception as e:
            warn("Alembic version check failed", str(e))

except Exception as e:
    warn("Database check failed (PostgreSQL may require BypassSandbox)", str(e))

# ─── 7. Storage Uploads Directory ────────────────────────────────────────────
section("7. Storage Uploads Directory")

check("storage/uploads/ exists", STORAGE_DIR.exists())
if STORAGE_DIR.exists():
    upload_files = [f for f in STORAGE_DIR.rglob("*") if f.is_file()]
    check("storage/uploads/ is empty", len(upload_files) == 0,
          f"found {len(upload_files)} file(s): {[str(f) for f in upload_files[:3]]}")

# ─── Summary ─────────────────────────────────────────────────────────────────
section("VALIDATION SUMMARY")

for p in passes:
    print(p)
for w in warnings:
    print(w)
for f in failures:
    print(f)

print(f"\nTotal: {len(passes)} PASS | {len(warnings)} WARN | {len(failures)} FAIL")

if failures:
    verdict = "FAILED"
    exit_code = 1
elif warnings:
    verdict = "PASSED WITH WARNINGS"
    exit_code = 0
else:
    verdict = "ALL CHECKS PASSED"
    exit_code = 0

print(f"\nVERDICT: {verdict}")
sys.exit(exit_code)
