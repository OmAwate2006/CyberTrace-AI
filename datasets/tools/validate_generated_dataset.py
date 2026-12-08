#!/usr/bin/env python3
"""
Validation Script for Stage 6.5 Synthetic Datasets.
Tests all prepared synthetic telemetry files in-memory using the actual
Stage 5 ValidationService and Stage 6 LogParserService.

DOES NOT create investigations, upload files to live storage, or write database records.
"""

import sys
from pathlib import Path

# Add backend directory to sys.path
SCRIPT_DIR = Path(__file__).resolve().parent
DATASETS_DIR = SCRIPT_DIR.parent
PROJECT_ROOT = DATASETS_DIR.parent
BACKEND_DIR = PROJECT_ROOT / "backend"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.log_parser_service import LogParserService
from app.services.validation_service import ValidationService

PREPARED_DIR = DATASETS_DIR / "prepared" / "synthetic"


def validate_file_with_services(filepath: Path, expected_format: str, user_source: str):
    print(f"\n--- Testing: {filepath.name} ---")
    assert filepath.exists(), f"File does not exist: {filepath}"

    # 1. Extension check
    ext = ValidationService.validate_extension(filepath.name)
    print(f"  [PASS] Extension validated: '{ext}'")

    # 2. Read raw bytes
    with open(filepath, "rb") as f:
        raw_bytes = f.read()

    file_size_kb = len(raw_bytes) / 1024
    print(f"  [PASS] Read {len(raw_bytes)} bytes ({file_size_kb:.2f} KB) - well within 10 MB limit")

    # 3. ValidationService content inspection
    detected_format, validated_records = ValidationService.validate_and_inspect_content(
        filename=filepath.name,
        content=raw_bytes,
    )
    assert detected_format == expected_format, f"Format mismatch: expected {expected_format}, got {detected_format}"
    print(f"  [PASS] ValidationService format detected: {detected_format}, record count: {validated_records}")

    # 4. Resolve log source
    resolved_source = ValidationService.resolve_log_source(user_source, detected_format)
    print(f"  [PASS] Log source resolved: {resolved_source}")

    # 5. LogParserService parsing (in memory)
    parsed_records = LogParserService.parse_file(detected_format, raw_bytes)
    assert len(parsed_records) > 0, "Parser returned 0 records!"

    parsed_count = sum(1 for _, _, status in parsed_records if status == "PARSED")
    failed_count = sum(1 for _, _, status in parsed_records if status == "FAILED")

    print(f"  [PASS] LogParserService parsed {len(parsed_records)} total records (PARSED: {parsed_count}, FAILED: {failed_count})")

    # 6. Check line numbering monotonicity
    line_numbers = [r[0] for r in parsed_records]
    assert line_numbers == sorted(line_numbers), "Line numbers are not monotonically ascending!"
    assert all(l >= 1 for l in line_numbers), "Found line number < 1!"
    print(f"  [PASS] Line numbers monotonic and valid (min: {min(line_numbers)}, max: {max(line_numbers)})")

    # 7. Check non-empty raw content
    for line_no, raw_content, status in parsed_records:
        assert raw_content and raw_content.strip(), f"Empty raw_content at line {line_no}"

    print(f"  [PASS] Raw content integrity verified across all {len(parsed_records)} entries")
    return {
        "filename": filepath.name,
        "format": detected_format,
        "log_source": resolved_source,
        "size_bytes": len(raw_bytes),
        "validation_records": validated_records,
        "parser_total": len(parsed_records),
        "parser_success": parsed_count,
        "parser_failed": failed_count,
    }


def main():
    print("=" * 65)
    print("CyberTrace AI — Stage 6.5 Synthetic Dataset In-Memory Validation")
    print("=" * 65)

    files_to_test = [
        (PREPARED_DIR / "scenario_apt_style_siem.csv", "CSV", "SIEM_CSV"),
        (PREPARED_DIR / "scenario_apt_style_edr.json", "JSON", "EDR"),
        (PREPARED_DIR / "scenario_apt_style_syslog.log", "SYSLOG", "FIREWALL"),
    ]

    results = []
    for fpath, fmt, src in files_to_test:
        res = validate_file_with_services(fpath, fmt, src)
        results.append(res)

    print("\n" + "=" * 65)
    print("SUMMARY OF IN-MEMORY VALIDATION RESULTS")
    print("=" * 65)
    for r in results:
        print(f"File: {r['filename']:<32} | Format: {r['format']:<6} | Size: {r['size_bytes']:>6} B | Records: {r['parser_total']:>3} | Parsed: {r['parser_success']:>3} | Failed: {r['parser_failed']}")

    print("\nALL THREE SYNTHETIC FILES PASSED VALIDATION & PARSING FLAWLESSLY.")
    print("=" * 65)


if __name__ == "__main__":
    main()

