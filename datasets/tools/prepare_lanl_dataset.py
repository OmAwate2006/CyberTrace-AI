"""
Stage 6.5 Step 2C — LANL Authentication Dataset Preparation Script.

STATUS: ACCESS_RESTRICTED

The LANL Cyber Security Dataset (cyber1) is hosted at:
  https://csr.lanl.gov/data/cyber1/

Download requires submitting a form with:
  - Email address
  - Intended usage description

The form posts to /data-fence/token (JavaScript-driven), which returns a
per-session token that unlocks the actual download links for:
  auth.txt.gz     (7.2 GB)
  redteam.txt.gz  (4.8 KB)
  proc.txt.gz
  flows.txt.gz
  dns.txt.gz

This form CANNOT be completed autonomously. The user must:
1. Visit https://csr.lanl.gov/data/cyber1/
2. Enter their email and usage description
3. Click Submit
4. Download auth.txt.gz and redteam.txt.gz to:
     datasets/raw/lanl/auth.txt.gz
     datasets/raw/lanl/redteam.txt.gz
5. Re-run this script to prepare the dataset.

If raw files are present, this script will:
- Parse auth.txt.gz (headerless CSV)
- Extract a 5000-row window that spans redteam compromise events
- Output datasets/prepared/lanl/lanl_authentication_prepared.csv
- Output datasets/prepared/lanl/lanl_preparation_report.json

Usage:
    python datasets/tools/prepare_lanl_dataset.py [--sample N]
"""

import argparse
import csv
import gzip
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# ─── Paths ───────────────────────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "raw" / "lanl"
AUTH_GZ = RAW_DIR / "auth.txt.gz"
REDTEAM_GZ = RAW_DIR / "redteam.txt.gz"
PREPARED_DIR = ROOT / "prepared" / "lanl"
OUT_CSV = PREPARED_DIR / "lanl_authentication_prepared.csv"
OUT_REPORT = PREPARED_DIR / "lanl_preparation_report.json"

# LANL auth.txt format (no header):
# time, source_user@domain, dest_user@domain, source_comp, dest_comp,
# auth_type, logon_type, auth_orientation, status
OUTPUT_HEADER = [
    "original_timestamp",
    "source_user",
    "destination_user",
    "source_computer",
    "destination_computer",
    "auth_type",
    "logon_type",
    "auth_orientation",
    "status",
    "is_redteam",
]

# LANL redteam.txt format (no header):
# time, user@domain, source_comp, dest_comp
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_redteam_events(redteam_gz: Path) -> set:
    """Load redteam events as a set of (time, user, src_comp, dst_comp) tuples."""
    events = set()
    with gzip.open(redteam_gz, "rt", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parts = line.strip().split(",")
            if len(parts) >= 4:
                events.add((parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3].strip()))
    return events


def prepare(sample_size: int = 5000):
    PREPARED_DIR.mkdir(parents=True, exist_ok=True)

    # Check if raw files exist
    if not AUTH_GZ.exists() or not REDTEAM_GZ.exists():
        missing = []
        if not AUTH_GZ.exists():
            missing.append(str(AUTH_GZ))
        if not REDTEAM_GZ.exists():
            missing.append(str(REDTEAM_GZ))

        report = {
            "tool": "prepare_lanl_dataset.py",
            "stage": "6.5-Step2C",
            "prepared_at": datetime.now(timezone.utc).isoformat(),
            "status": "ACCESS_RESTRICTED",
            "access_condition": (
                "The LANL Cyber Security Dataset (cyber1) download requires the user to submit "
                "a form at https://csr.lanl.gov/data/cyber1/ with their email address and "
                "intended usage description. This form is processed by JavaScript (fence.js) "
                "that calls /data-fence/token and returns a session token to construct the "
                "actual download URL. This cannot be completed autonomously without user action."
            ),
            "required_user_steps": [
                "1. Visit https://csr.lanl.gov/data/cyber1/ in a browser.",
                "2. Enter your email address and usage description in the form.",
                "3. Click Submit to receive a download token.",
                "4. Download auth.txt.gz → datasets/raw/lanl/auth.txt.gz",
                "5. Download redteam.txt.gz → datasets/raw/lanl/redteam.txt.gz",
                "6. Re-run: python datasets/tools/prepare_lanl_dataset.py",
            ],
            "dataset_description": {
                "name": "LANL Comprehensive Multi-Source Cyber-Security Events (cyber1)",
                "published_by": "Los Alamos National Laboratory",
                "reference": "Kent, A. D. (2015). Los Alamos National Laboratory Cyber Security Dataset.",
                "doi": "http://dx.doi.org/10.17021/1179697",
                "license": "CC0 (Public Domain)",
                "files": {
                    "auth.txt.gz": "Authentication events (7.2 GB compressed). Headerless CSV: time,src_user@domain,dst_user@domain,src_comp,dst_comp,auth_type,logon_type,auth_orientation,status",
                    "redteam.txt.gz": "Known red-team compromise events (4.8 KB). Headerless CSV: time,user@domain,src_comp,dst_comp",
                    "proc.txt.gz": "Process start/stop events",
                    "flows.txt.gz": "Network flow events",
                    "dns.txt.gz": "DNS lookup events",
                },
            },
            "missing_files": missing,
        }

        with open(OUT_REPORT, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        print("=" * 60)
        print("STATUS: ACCESS_RESTRICTED")
        print("=" * 60)
        print("The LANL dataset requires manual form submission.")
        print()
        print("Required actions:")
        for step in report["required_user_steps"]:
            print(f"  {step}")
        print()
        print(f"Report written to: {OUT_REPORT}")
        return

    # --- Raw files present: proceed with preparation ---
    print(f"Found: {AUTH_GZ}")
    print(f"Found: {REDTEAM_GZ}")

    # Load redteam events for labeling
    print("Loading redteam events...")
    redteam_events = load_redteam_events(REDTEAM_GZ)
    print(f"  {len(redteam_events)} redteam event(s) loaded.")

    # Find timestamps that bracket redteam events
    redteam_times = sorted(int(e[0]) for e in redteam_events if e[0].isdigit())
    if redteam_times:
        first_rt = redteam_times[0]
        window_start = max(0, first_rt - 500)  # 500 seconds before first attack
        window_end = redteam_times[-1] + 500
        print(f"  Redteam window: {window_start} – {window_end}")
    else:
        window_start = 0
        window_end = 10 ** 9

    input_sha256 = sha256_file(AUTH_GZ)
    input_size = AUTH_GZ.stat().st_size

    rows_read = 0
    rows_written = 0
    rows_failed = 0
    rows_redteam = 0
    status_counts = {}
    collected = []

    print(f"Scanning auth.txt.gz for window rows (target: {sample_size})...")

    with gzip.open(AUTH_GZ, "rt", encoding="utf-8", errors="ignore") as f:
        for line in f:
            rows_read += 1
            if rows_read % 1_000_000 == 0:
                print(f"  ...scanned {rows_read:,} rows, collected {len(collected)}")

            line = line.strip()
            if not line:
                continue

            parts = line.split(",")
            if len(parts) < 9:
                rows_failed += 1
                continue

            try:
                ts = int(parts[0].strip())
            except ValueError:
                rows_failed += 1
                continue

            if ts < window_start or ts > window_end:
                continue

            is_rt = (
                parts[0].strip(),
                parts[1].strip(),
                parts[3].strip(),
                parts[4].strip(),
            ) in redteam_events

            row = {
                "original_timestamp": parts[0].strip(),
                "source_user": parts[1].strip(),
                "destination_user": parts[2].strip(),
                "source_computer": parts[3].strip(),
                "destination_computer": parts[4].strip(),
                "auth_type": parts[5].strip(),
                "logon_type": parts[6].strip(),
                "auth_orientation": parts[7].strip(),
                "status": parts[8].strip(),
                "is_redteam": "1" if is_rt else "0",
            }

            status_counts[row["status"]] = status_counts.get(row["status"], 0) + 1
            if is_rt:
                rows_redteam += 1
            collected.append(row)

            if len(collected) >= sample_size:
                break

    # Write CSV
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as fout:
        writer = csv.DictWriter(fout, fieldnames=OUTPUT_HEADER)
        writer.writeheader()
        for row in collected:
            writer.writerow(row)
            rows_written += 1

    output_sha256 = sha256_file(OUT_CSV)
    output_size = OUT_CSV.stat().st_size

    report = {
        "tool": "prepare_lanl_dataset.py",
        "stage": "6.5-Step2C",
        "prepared_at": datetime.now(timezone.utc).isoformat(),
        "status": "SUCCESS",
        "source": {
            "auth_file": str(AUTH_GZ),
            "auth_size_bytes": input_size,
            "auth_sha256": input_sha256,
            "redteam_file": str(REDTEAM_GZ),
            "origin": "LANL Comprehensive Multi-Source Cyber-Security Events (cyber1)",
            "url": "https://csr.lanl.gov/data/cyber1/",
        },
        "output": {
            "file": str(OUT_CSV),
            "size_bytes": output_size,
            "sha256": output_sha256,
        },
        "statistics": {
            "rows_scanned": rows_read,
            "rows_written": rows_written,
            "rows_failed": rows_failed,
            "rows_redteam": rows_redteam,
            "status_distribution": status_counts,
            "redteam_events_total": len(redteam_events),
            "window_start": window_start,
            "window_end": window_end,
        },
    }

    with open(OUT_REPORT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\nOutput: {OUT_CSV} ({output_size:,} bytes)")
    print(f"SHA256: {output_sha256}")
    print(f"Rows written:  {rows_written}")
    print(f"Rows redteam:  {rows_redteam}")
    print(f"Status dist:   {status_counts}")
    print(f"Report:        {OUT_REPORT}")
    print("PREPARATION COMPLETE.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Prepare LANL authentication dataset.")
    parser.add_argument("--sample", type=int, default=5000, help="Number of rows to extract.")
    args = parser.parse_args()
    prepare(sample_size=args.sample)

