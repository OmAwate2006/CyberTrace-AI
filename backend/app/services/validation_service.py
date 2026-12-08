"""
Security Log Validation Service for CyberTrace AI.
Enforces content inspection, size limits, binary rejection, and format verification.
"""

import csv
import io
import json
import os
import re
from typing import Tuple

from app.core.config import settings

# Binary magic bytes to reject immediately
BLOCKED_MAGIC_BYTES = [
    (b"MZ", "Windows PE executable or DLL"),
    (b"\x7fELF", "Linux ELF executable"),
    (b"\xca\xfe\xba\xbe", "Compiled Java class file"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit executable"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit executable"),
    (b"PK\x03\x04", "Compressed archive (ZIP/JAR)"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"\x1f\x8b\x08", "GZIP compressed file"),
    (b"%PDF", "PDF document"),
]


class ValidationService:
    """Validates uploaded security telemetry files for integrity, format, and safety."""

    @staticmethod
    def sanitize_filename(filename: str) -> str:
        """Sanitize filename to prevent directory traversal and injection attacks."""
        base = os.path.basename(filename)
        # Remove any non-alphanumeric chars except dots, underscores, dashes
        clean = re.sub(r"[^A-Za-z0-9_.-]", "_", base)
        return clean.strip("._") or "security_log.log"

    @staticmethod
    def validate_extension(filename: str) -> str:
        """Ensure file extension is in the allowed set."""
        clean_name = ValidationService.sanitize_filename(filename)
        ext = os.path.splitext(clean_name)[1].lower()
        if not ext:
            raise ValueError(
                f"File '{filename}' has no extension. Allowed extensions are: "
                f"{', '.join(sorted(settings.ALLOWED_FILE_EXTENSIONS))}"
            )
        if ext not in settings.ALLOWED_FILE_EXTENSIONS:
            raise ValueError(
                f"Extension '{ext}' is not supported. Allowed extensions are: "
                f"{', '.join(sorted(settings.ALLOWED_FILE_EXTENSIONS))}"
            )
        return ext

    @staticmethod
    def validate_and_inspect_content(
        filename: str, content: bytes
    ) -> Tuple[str, int]:
        """
        Comprehensive content inspection:
        - Validates file size (0 < size <= MAX_UPLOAD_SIZE_BYTES)
        - Rejects binary/executable formats
        - Parses and verifies CSV, JSON, or SYSLOG content
        - Returns (detected_format, record_count)
        """
        # 1. Size check
        size = len(content)
        if size == 0:
            raise ValueError("Uploaded file is empty (0 bytes).")
        if size > settings.MAX_UPLOAD_SIZE_BYTES:
            max_mb = settings.MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)
            raise ValueError(
                f"File size ({size / (1024 * 1024):.2f} MB) exceeds maximum allowed limit of {max_mb} MB."
            )

        # 2. Binary and executable magic bytes check
        for magic, desc in BLOCKED_MAGIC_BYTES:
            if content.startswith(magic):
                raise ValueError(
                    f"Binary or executable content detected ({desc}). Only text-based security logs are permitted."
                )

        # 3. Check for high density of null bytes in the first 2KB (indicates binary)
        sample = content[:2048]
        if sample.count(b"\x00") > 1:
            raise ValueError(
                "Binary null-byte sequence detected. Uploaded security logs must be plain-text format."
            )

        # 4. Text decoding (UTF-8 with BOM or UTF-8 fallback)
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            try:
                text = content.decode("latin-1")
            except Exception as exc:
                raise ValueError(
                    "Unable to decode file content as valid text encoding (UTF-8 required)."
                ) from exc

        text_stripped = text.strip()
        if not text_stripped:
            raise ValueError("Uploaded file contains only whitespace.")

        ext = os.path.splitext(filename)[1].lower()

        # 5. Format-Specific Validation
        # 5A. JSON Validation
        if ext == ".json" or text_stripped.startswith(("[", "{")):
            try:
                parsed = json.loads(text_stripped)
                if isinstance(parsed, list):
                    record_count = len(parsed)
                    if record_count == 0:
                        raise ValueError("JSON log array is empty.")
                    return "JSON", record_count
                elif isinstance(parsed, dict):
                    # Single log entry or envelope with records
                    if "records" in parsed and isinstance(parsed["records"], list):
                        return "JSON", len(parsed["records"])
                    elif "events" in parsed and isinstance(parsed["events"], list):
                        return "JSON", len(parsed["events"])
                    return "JSON", 1
            except json.JSONDecodeError:
                # Try newline-delimited JSON (NDJSON / JSON lines)
                lines = [line.strip() for line in text_stripped.splitlines() if line.strip()]
                valid_ndjson_count = 0
                for line in lines:
                    try:
                        json.loads(line)
                        valid_ndjson_count += 1
                    except json.JSONDecodeError:
                        break
                if valid_ndjson_count == len(lines) and valid_ndjson_count > 0:
                    return "JSON", valid_ndjson_count
                if ext == ".json":
                    raise ValueError("Malformed JSON syntax in uploaded file.")

        # 5B. CSV Validation
        if ext == ".csv" or "," in text_stripped.splitlines()[0] or ";" in text_stripped.splitlines()[0]:
            try:
                # Use csv.reader with StringIO
                f = io.StringIO(text_stripped)
                # Sniff delimiter safely
                first_line = text_stripped.splitlines()[0]
                delimiter = ";" if ";" in first_line and "," not in first_line else ","
                reader = csv.reader(f, delimiter=delimiter)
                rows = [row for row in reader if row and any(field.strip() for field in row)]
                if len(rows) > 0:
                    # If multiple rows, first is typically headers
                    record_count = max(1, len(rows) - 1) if len(rows) > 1 else 1
                    return "CSV", record_count
            except Exception:
                if ext == ".csv":
                    raise ValueError("Malformed CSV syntax in uploaded log file.")

        # 5C. SYSLOG / Plain Text Log Validation
        lines = [line.strip() for line in text_stripped.splitlines() if line.strip()]
        if len(lines) > 0:
            return "SYSLOG", len(lines)

        raise ValueError(
            "Unsupported file format. Security logs must be valid CSV, JSON, or SYSLOG text format."
        )

    @staticmethod
    def resolve_log_source(user_source: str | None, detected_format: str) -> str:
        """Resolve and validate the log_source enum field for UploadedFile model."""
        if user_source:
            normalized = user_source.strip().upper()
            if normalized in settings.ALLOWED_LOG_SOURCES:
                return normalized
            raise ValueError(
                f"Invalid log_source '{user_source}'. Allowed sources are: "
                f"{', '.join(sorted(settings.ALLOWED_LOG_SOURCES))}"
            )

        # Default mapping based on verified format
        if detected_format == "CSV":
            return "SIEM_CSV"
        elif detected_format == "SYSLOG":
            return "SYSLOG"
        elif detected_format == "JSON":
            return "SIEM_CSV"
        return "SIEM_CSV"

