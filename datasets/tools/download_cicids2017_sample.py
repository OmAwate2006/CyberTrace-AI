"""
Stage 6.5 Step 2B/2D — Download CICIDS2017 PortScan sample from HuggingFace mirror.

Source: HuggingFace community mirror of CICIDS2017
  https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv

Original: Canadian Institute for Cybersecurity (CIC), University of New Brunswick
  https://www.unb.ca/cic/datasets/ids-2017.html

The original CICIDS2017 dataset is a publicly known research dataset. The HuggingFace
mirror serves it without registration, form gate, or CAPTCHA.

This script downloads a balanced sample of:
  - 1500 BENIGN flows
  - 1500 PortScan flows
  Total: 3000 rows

Outputs:
  datasets/raw/cicids2017/Friday-PortScan-sample.csv
"""

import urllib.request
import csv
import io
import os
import hashlib
import json
from pathlib import Path

SRC_URL = "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
RAW_DIR = Path(__file__).resolve().parent.parent / "raw" / "cicids2017"
OUT_FILE = RAW_DIR / "Friday-PortScan-sample.csv"
META_FILE = RAW_DIR / "download_meta.json"
TARGET_PER_LABEL = 1500
MAX_STREAM_ROWS = 300000

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def download_sample():
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Streaming from: {SRC_URL}")
    req = urllib.request.Request(SRC_URL, headers={"User-Agent": "Mozilla/5.0"})
    
    rows_by_label = {}
    header = None
    rows_read = 0
    
    with urllib.request.urlopen(req, timeout=120) as res:
        # Stream line by line
        buf = ""
        while True:
            chunk = res.read(65536)
            if not chunk:
                break
            buf += chunk.decode("utf-8", errors="ignore")
            lines = buf.split("\n")
            buf = lines[-1]  # keep partial line
            for line in lines[:-1]:
                line = line.rstrip("\r")
                if not line:
                    continue
                if header is None:
                    header = line
                    continue
                rows_read += 1
                label = line.split(",")[-1].strip()
                if label not in rows_by_label:
                    rows_by_label[label] = []
                if len(rows_by_label[label]) < TARGET_PER_LABEL:
                    rows_by_label[label].append(line)
                if rows_read >= MAX_STREAM_ROWS:
                    break
            
            # check if we have enough
            enough = all(len(rows_by_label.get(lbl, [])) >= TARGET_PER_LABEL for lbl in ["BENIGN", "PortScan"])
            if enough:
                print("Collected enough rows, stopping stream.")
                break
            if rows_read >= MAX_STREAM_ROWS:
                break
    
    print(f"Total rows scanned: {rows_read}")
    for lbl, rows in rows_by_label.items():
        print(f"  {lbl}: {len(rows)} rows collected")
    
    # Write output
    with open(OUT_FILE, "w", newline="", encoding="utf-8") as f:
        f.write(header + "\n")
        for lbl in sorted(rows_by_label.keys()):
            for row in rows_by_label[lbl]:
                f.write(row + "\n")
    
    file_size = OUT_FILE.stat().st_size
    checksum = sha256_file(OUT_FILE)
    total_rows = sum(len(v) for v in rows_by_label.items())
    
    meta = {
        "source_url": SRC_URL,
        "original_dataset": "CICIDS2017 - Canadian Institute for Cybersecurity",
        "original_url": "https://www.unb.ca/cic/datasets/ids-2017.html",
        "mirror_source": "HuggingFace community mirror: c01dsnap/CIC-IDS2017",
        "mirror_note": "Served at HTTP 200 without registration gate or CAPTCHA.",
        "downloaded_file": str(OUT_FILE),
        "file_size_bytes": file_size,
        "sha256": checksum,
        "rows_per_label": {lbl: len(rows) for lbl, rows in rows_by_label.items()},
        "total_rows": sum(len(v) for v in rows_by_label.values()),
        "header": header,
    }
    
    with open(META_FILE, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    
    print(f"\nSaved: {OUT_FILE} ({file_size} bytes)")
    print(f"SHA256: {checksum}")
    print(f"Metadata: {META_FILE}")
    print("DOWNLOAD COMPLETE.")

if __name__ == "__main__":
    download_sample()

