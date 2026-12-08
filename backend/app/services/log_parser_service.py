"""
Security Log Parsing and Raw Log Storage Service for CyberTrace AI.
Parses CSV, JSON, JSON Lines, and SYSLOG telemetry into immutable RawLog records.
Strictly adheres to Stage 6 boundaries: no entity extraction, event correlation, or graph building.
"""

import csv
import io
import json
import logging
from pathlib import Path
from typing import Dict, List, Tuple

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.models.investigation import Investigation
from app.models.raw_log import RawLog
from app.models.uploaded_file import UploadedFile
from app.services.storage_service import StorageService

logger = logging.getLogger(__name__)


class LogParserService:
    """Service for parsing raw telemetry files and storing records in raw_logs table."""

    @staticmethod
    def decode_file_content(raw_bytes: bytes) -> str:
        """Decode raw file bytes safely using UTF-8-sig, UTF-8, or Latin-1."""
        try:
            return raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            try:
                return raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                return raw_bytes.decode("latin-1")

    @classmethod
    def parse_csv(cls, text_content: str) -> List[Tuple[int, str, str]]:
        """
        Parse CSV telemetry.
        Returns list of (line_number, raw_line_content, processing_status).
        Preserves header row content.
        Physical line numbering corresponds to line positions in file.
        """
        lines = text_content.splitlines()
        if not lines:
            return []

        # Find first non-empty line
        first_non_empty = next((l for l in lines if l.strip()), None)
        delimiter = ";" if first_non_empty and ";" in first_non_empty and "," not in first_non_empty else ","

        results: List[Tuple[int, str, str]] = []
        reader = csv.reader(io.StringIO(text_content), delimiter=delimiter)

        # Map csv reader rows to actual physical line numbers
        physical_line_num = 0
        is_first_data_row = True

        for row in reader:
            physical_line_num += 1
            # Skip empty lines in physical count progression
            while physical_line_num <= len(lines) and not lines[physical_line_num - 1].strip():
                physical_line_num += 1

            if physical_line_num > len(lines):
                break

            actual_raw_line = lines[physical_line_num - 1].strip()
            if not actual_raw_line:
                continue

            # First non-empty row in standard CSV is header
            if is_first_data_row and len(lines) > 1:
                is_first_data_row = False
                continue

            # Row validation
            if row and any(field.strip() for field in row):
                status = "PARSED"
            else:
                status = "FAILED"

            results.append((physical_line_num, actual_raw_line, status))

        # Fallback if text only had 1 line (e.g. single log record without header)
        if not results and lines:
            for idx, line in enumerate(lines, start=1):
                clean_l = line.strip()
                if clean_l:
                    results.append((idx, clean_l, "PARSED"))

        return results

    @classmethod
    def parse_json(cls, text_content: str) -> List[Tuple[int, str, str]]:
        """
        Parse JSON telemetry (JSON array, JSON envelope, single object, or NDJSON).
        Returns list of (line_number, raw_record_content, processing_status).
        """
        text_stripped = text_content.strip()
        if not text_stripped:
            return []

        results: List[Tuple[int, str, str]] = []

        # 1. Try standard JSON parse
        try:
            parsed = json.loads(text_stripped)

            # JSON Array: each element is a record
            if isinstance(parsed, list):
                for idx, item in enumerate(parsed, start=1):
                    raw_str = json.dumps(item, ensure_ascii=False)
                    results.append((idx, raw_str, "PARSED"))
                return results

            # JSON Envelope with 'records' or 'events' array
            elif isinstance(parsed, dict):
                items = None
                if "records" in parsed and isinstance(parsed["records"], list):
                    items = parsed["records"]
                elif "events" in parsed and isinstance(parsed["events"], list):
                    items = parsed["events"]

                if items is not None:
                    for idx, item in enumerate(items, start=1):
                        raw_str = json.dumps(item, ensure_ascii=False)
                        results.append((idx, raw_str, "PARSED"))
                    return results

                # Single JSON object
                raw_str = json.dumps(parsed, ensure_ascii=False)
                results.append((1, raw_str, "PARSED"))
                return results

        except json.JSONDecodeError:
            pass

        # 2. Try JSON Lines / NDJSON (line by line)
        lines = text_content.splitlines()
        for physical_line_num, line in enumerate(lines, start=1):
            clean_line = line.strip()
            if not clean_line:
                continue

            try:
                json.loads(clean_line)
                results.append((physical_line_num, clean_line, "PARSED"))
            except json.JSONDecodeError:
                results.append((physical_line_num, clean_line, "FAILED"))

        return results

    @classmethod
    def parse_syslog_or_text(cls, text_content: str) -> List[Tuple[int, str, str]]:
        """
        Parse SYSLOG or plain-text telemetry.
        Each non-empty physical line represents one raw log record.
        Returns list of (line_number, raw_line_content, processing_status).
        """
        results: List[Tuple[int, str, str]] = []
        lines = text_content.splitlines()

        for physical_line_num, line in enumerate(lines, start=1):
            clean_line = line.strip()
            if not clean_line:
                continue
            results.append((physical_line_num, clean_line, "PARSED"))

        return results

    @classmethod
    def parse_file(
        cls, file_format: str, raw_bytes: bytes
    ) -> List[Tuple[int, str, str]]:
        """
        Route file to appropriate parser based on verified file_format.
        Returns list of (line_number, raw_content, status).
        """
        text_content = cls.decode_file_content(raw_bytes)
        fmt = file_format.upper().strip()

        if fmt == "CSV":
            return cls.parse_csv(text_content)
        elif fmt == "JSON":
            return cls.parse_json(text_content)
        elif fmt == "SYSLOG":
            return cls.parse_syslog_or_text(text_content)
        else:
            # Fallback to line-by-line plain text
            return cls.parse_syslog_or_text(text_content)

    @classmethod
    def process_upload(cls, db: Session, upload_id: int) -> UploadedFile:
        """
        Atomically process an uploaded file:
        1. Validates upload and investigation existence.
        2. Retrieves physical file via stored_filename.
        3. Parses telemetry into raw_logs.
        4. Updates UploadedFile counters and status in strict compliance with DB check constraints.
        5. Idempotent: safe against duplicate executions.
        """
        uploaded_file = db.get(UploadedFile, upload_id)
        if not uploaded_file:
            raise ValueError(f"Uploaded file with ID {upload_id} not found.")

        investigation = db.get(Investigation, uploaded_file.investigation_id)
        if not investigation:
            raise ValueError(f"Associated investigation '{uploaded_file.investigation_id}' not found.")

        # Idempotency check: if already completed and has records, return existing
        if uploaded_file.processing_status == "COMPLETED":
            existing_count = db.scalar(
                select(func.count(RawLog.id)).where(RawLog.uploaded_file_id == upload_id)
            )
            if existing_count and existing_count > 0:
                logger.info(
                    "Upload ID %d is already COMPLETED with %d raw records. Skipping re-processing.",
                    upload_id,
                    existing_count,
                )
                return uploaded_file

        if uploaded_file.processing_status == "PROCESSING":
            raise RuntimeError(f"Upload ID {upload_id} is currently being processed.")

        # Ensure physical file identifier exists
        if not uploaded_file.stored_filename:
            uploaded_file.processing_status = "FAILED"
            uploaded_file.error_message = (
                "Cannot process file: uploaded_files record has no stored_filename. "
                "Physical file cannot be verified on disk."
            )
            db.commit()
            raise ValueError(uploaded_file.error_message)

        # Retrieve physical file content
        try:
            raw_bytes = StorageService.read_file_bytes(
                investigation_id=uploaded_file.investigation_id,
                stored_filename=uploaded_file.stored_filename,
            )
        except Exception as read_err:
            uploaded_file.processing_status = "FAILED"
            uploaded_file.error_message = f"Physical file retrieval error: {str(read_err)}"
            db.commit()
            raise FileNotFoundError(uploaded_file.error_message) from read_err

        # Transition to PROCESSING
        uploaded_file.processing_status = "PROCESSING"
        db.commit()

        try:
            # Parse records
            parsed_records = cls.parse_file(uploaded_file.file_format, raw_bytes)

            # Atomic cleanup of any prior partial records for this file
            db.execute(
                delete(RawLog).where(
                    RawLog.uploaded_file_id == upload_id,
                    RawLog.investigation_id == uploaded_file.investigation_id,
                )
            )

            total_count = len(parsed_records)
            success_count = 0
            fail_count = 0

            # Batch insert RawLog entities
            raw_log_objects: List[RawLog] = []
            for line_no, raw_line, status in parsed_records:
                if status == "PARSED":
                    success_count += 1
                else:
                    fail_count += 1

                raw_log = RawLog(
                    investigation_id=uploaded_file.investigation_id,
                    uploaded_file_id=upload_id,
                    line_number=line_no,
                    raw_content=raw_line,
                    processing_status=status,
                )
                raw_log_objects.append(raw_log)

            if raw_log_objects:
                db.add_all(raw_log_objects)

            # Update UploadedFile accounting metrics
            uploaded_file.total_records = total_count
            uploaded_file.successfully_processed = success_count
            uploaded_file.failed_records = fail_count

            if total_count > 0 and success_count > 0:
                uploaded_file.processing_status = "COMPLETED"
                uploaded_file.error_message = None
            else:
                uploaded_file.processing_status = "FAILED"
                uploaded_file.error_message = "File contained zero parseable records or parsing failed."

            db.commit()
            db.refresh(uploaded_file)
            return uploaded_file

        except Exception as exc:
            db.rollback()
            # Mark upload as FAILED safely
            try:
                uploaded_file.processing_status = "FAILED"
                uploaded_file.error_message = f"Parser failure: {str(exc)}"
                db.commit()
                db.refresh(uploaded_file)
            except Exception:
                db.rollback()
            raise RuntimeError(f"Log parsing transaction failed: {str(exc)}") from exc

