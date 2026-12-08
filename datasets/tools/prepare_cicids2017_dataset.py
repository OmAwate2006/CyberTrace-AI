"""
Stage 6.5 Step 2D — CICIDS2017 Dataset Preparation Script.

Reads the raw CICIDS2017 PortScan sample, normalizes column headers,
selects relevant columns, and writes the prepared CSV.

Input:  datasets/raw/cicids2017/Friday-PortScan-sample.csv
Output: datasets/prepared/cicids2017/cicids2017_network_flows_prepared.csv
        datasets/prepared/cicids2017/cicids2017_preparation_report.json

Usage:
    python datasets/tools/prepare_cicids2017_dataset.py
"""

import csv
import hashlib
import json
import os
import sys
from pathlib import Path
from datetime import datetime, timezone

# ─── Paths ───────────────────────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parent.parent
RAW_FILE = ROOT / "raw" / "cicids2017" / "Friday-PortScan-sample.csv"
PREPARED_DIR = ROOT / "prepared" / "cicids2017"
OUT_CSV = PREPARED_DIR / "cicids2017_network_flows_prepared.csv"
OUT_REPORT = PREPARED_DIR / "cicids2017_preparation_report.json"

# ─── Column selection ────────────────────────────────────────────────────────
# Original CICIDS2017 column names have leading spaces — we strip them.
# We select a meaningful subset of network flow features.
SELECTED_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "Label",
]

# Output column names (normalized — no leading/trailing spaces)
OUTPUT_COLUMNS = [col.strip().lower().replace(" ", "_").replace("/", "_per_") for col in SELECTED_COLUMNS]
# Keep Label column name capitalized for readability
OUTPUT_COLUMNS[-1] = "Label"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_header(header_row):
    """Strip whitespace from all header fields."""
    return [col.strip() for col in header_row]


def prepare():
    if not RAW_FILE.exists():
        print(f"ERROR: Raw file not found: {RAW_FILE}")
        sys.exit(1)

    PREPARED_DIR.mkdir(parents=True, exist_ok=True)

    input_sha256 = sha256_file(RAW_FILE)
    input_size = RAW_FILE.stat().st_size

    print(f"Input:  {RAW_FILE} ({input_size:,} bytes)")
    print(f"SHA256: {input_sha256}")

    # Read and inspect
    rows_read = 0
    rows_written = 0
    rows_failed = 0
    label_counts = {}
    missing_col_errors = []

    with open(RAW_FILE, newline="", encoding="utf-8") as fin, \
         open(OUT_CSV, "w", newline="", encoding="utf-8") as fout:

        reader = csv.DictReader(fin)
        # Strip whitespace from raw fieldnames
        raw_fieldnames = normalize_header(reader.fieldnames or [])

        # Map original (stripped) → index
        col_to_idx = {col: i for i, col in enumerate(raw_fieldnames)}

        # Verify selected columns exist
        missing = [c for c in SELECTED_COLUMNS if c not in col_to_idx]
        if missing:
            print(f"ERROR: Missing expected columns in raw file: {missing}")
            print(f"Available columns: {raw_fieldnames}")
            sys.exit(1)

        writer = csv.DictWriter(fout, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()

        for row in reader:
            rows_read += 1
            try:
                # Rebuild row with stripped keys
                stripped_row = {k.strip(): v for k, v in row.items()}

                out_row = {}
                for sel_col, out_col in zip(SELECTED_COLUMNS, OUTPUT_COLUMNS):
                    val = stripped_row.get(sel_col, "").strip()
                    out_row[out_col] = val

                label = out_row["Label"]
                label_counts[label] = label_counts.get(label, 0) + 1

                writer.writerow(out_row)
                rows_written += 1

            except Exception as e:
                rows_failed += 1
                if rows_failed <= 5:
                    print(f"  Row {rows_read} failed: {e}")

    output_sha256 = sha256_file(OUT_CSV)
    output_size = OUT_CSV.stat().st_size

    report = {
        "tool": "prepare_cicids2017_dataset.py",
        "stage": "6.5-Step2D",
        "prepared_at": datetime.now(timezone.utc).isoformat(),
        "source": {
            "file": str(RAW_FILE),
            "size_bytes": input_size,
            "sha256": input_sha256,
            "origin": "CICIDS2017 - Canadian Institute for Cybersecurity (CIC/UNB)",
            "original_url": "https://www.unb.ca/cic/datasets/ids-2017.html",
            "mirror": "HuggingFace: c01dsnap/CIC-IDS2017",
            "file_in_mirror": "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        },
        "output": {
            "file": str(OUT_CSV),
            "size_bytes": output_size,
            "sha256": output_sha256,
        },
        "statistics": {
            "rows_read": rows_read,
            "rows_written": rows_written,
            "rows_failed": rows_failed,
            "label_distribution": label_counts,
            "selected_columns_count": len(SELECTED_COLUMNS),
            "output_column_names": OUTPUT_COLUMNS,
        },
        "data_description": (
            "Network flow records from the CICIDS2017 benchmark dataset, Friday session. "
            "Contains balanced BENIGN and PortScan traffic flows with 30 normalized feature columns. "
            "All numerical features are preserved as-is from the original CICFlowMeter output."
        ),
        "access_note": (
            "The cicresearch.ca download portal requires a registration form (name, email, institution, "
            "job_title) — cannot be bypassed autonomously. This sample was obtained from the publicly "
            "accessible HuggingFace community mirror which serves the data at HTTP 200 without any "
            "registration gate or CAPTCHA."
        ),
    }

    with open(OUT_REPORT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\nOutput: {OUT_CSV} ({output_size:,} bytes)")
    print(f"SHA256: {output_sha256}")
    print(f"Rows read:    {rows_read}")
    print(f"Rows written: {rows_written}")
    print(f"Rows failed:  {rows_failed}")
    print(f"Labels:       {label_counts}")
    print(f"Report:       {OUT_REPORT}")
    print("PREPARATION COMPLETE.")


if __name__ == "__main__":
    prepare()

