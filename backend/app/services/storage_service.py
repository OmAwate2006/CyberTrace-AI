"""
Secure Storage Service for CyberTrace AI.
Handles physical log storage, secure retrieval, path traversal protection, unique naming, and rollback cleanup.
"""

import logging
import os
import shutil
import uuid
from pathlib import Path
from typing import Optional, Tuple

from app.core.config import settings
from app.services.validation_service import ValidationService

logger = logging.getLogger(__name__)


class StorageService:
    """Manages physical storage and retrieval of uploaded telemetry logs on disk."""

    @staticmethod
    def get_investigation_dir(investigation_id: str) -> Path:
        """Resolve and create isolated directory for an investigation's uploads."""
        # Sanitize investigation_id to prevent directory traversal
        safe_inv_id = ValidationService.sanitize_filename(investigation_id)
        target_dir = settings.UPLOAD_STORAGE_DIR / safe_inv_id
        target_dir.mkdir(parents=True, exist_ok=True)
        return target_dir.resolve()

    @staticmethod
    def save_file(
        investigation_id: str, original_filename: str, content: bytes
    ) -> Tuple[Path, str]:
        """
        Saves uploaded file content to disk inside the investigation's storage directory.
        Generates a collision-resistant unique filename.
        Returns: (absolute_file_path, stored_filename)
        """
        target_dir = StorageService.get_investigation_dir(investigation_id)
        clean_name = ValidationService.sanitize_filename(original_filename)

        # Unique prefix using UUID
        unique_prefix = uuid.uuid4().hex[:12]
        stored_filename = f"{unique_prefix}_{clean_name}"

        target_path = (target_dir / stored_filename).resolve()

        # Strict path traversal assertion
        if not str(target_path).startswith(str(target_dir)):
            raise ValueError("Path traversal attempt detected in filename.")

        if target_path.exists():
            # Extra collision protection
            stored_filename = f"{uuid.uuid4().hex}_{clean_name}"
            target_path = (target_dir / stored_filename).resolve()

        # Write content securely
        with open(target_path, "wb") as f:
            f.write(content)

        return target_path, stored_filename

    @staticmethod
    def get_file_path(investigation_id: str, stored_filename: Optional[str]) -> Path:
        """
        Securely resolves and verifies the physical file path for an uploaded log file.

        Enforces:
        - Rejection of NULL or empty stored_filename (no filename guessing).
        - Rejection of path traversal attempts (no '/' or '\\' or '..').
        - Strict containment within the investigation directory.
        - Verification that target exists and is a regular file.
        """
        if not stored_filename or not stored_filename.strip():
            logger.error(
                "Attempted file retrieval with missing stored_filename for investigation '%s'.",
                investigation_id,
            )
            raise ValueError(
                "Uploaded file record has no persisted stored_filename. "
                "File cannot be located on disk without exact physical identifier."
            )

        # Reject path separators in stored_filename itself
        if "/" in stored_filename or "\\" in stored_filename or ".." in stored_filename:
            logger.warning(
                "Path traversal character detected in stored_filename '%s' for investigation '%s'.",
                stored_filename,
                investigation_id,
            )
            raise ValueError("Invalid stored filename: path traversal sequences are forbidden.")

        target_dir = StorageService.get_investigation_dir(investigation_id)
        candidate_path = (target_dir / stored_filename).resolve()

        # Strict containment check
        if not str(candidate_path).startswith(str(target_dir)):
            logger.warning(
                "Resolved file path '%s' escaped investigation directory '%s'.",
                candidate_path,
                target_dir,
            )
            raise ValueError("Path traversal attempt detected: file path escapes investigation directory.")

        if not candidate_path.exists():
            logger.error(
                "Physical file '%s' not found in investigation directory '%s'.",
                stored_filename,
                target_dir,
            )
            raise FileNotFoundError(
                f"Physical log file '{stored_filename}' does not exist in storage."
            )

        if not candidate_path.is_file():
            logger.error(
                "Resolved path '%s' is not a regular file.",
                candidate_path,
            )
            raise ValueError(
                f"Storage path for '{stored_filename}' does not point to a regular file."
            )

        return candidate_path

    @staticmethod
    def read_file_bytes(investigation_id: str, stored_filename: Optional[str]) -> bytes:
        """Safely read and return the raw bytes of an uploaded file."""
        file_path = StorageService.get_file_path(investigation_id, stored_filename)
        with open(file_path, "rb") as f:
            return f.read()

    @staticmethod
    def delete_file(file_path: Path | str | None) -> bool:
        """Safely delete stored file if database insertion fails (rollback cleanup)."""
        if not file_path:
            return False
        try:
            p = Path(file_path)
            if p.exists() and p.is_file():
                p.unlink()
                return True
        except Exception as exc:
            logger.warning("Failed to delete file '%s': %s", file_path, exc)
        return False

    @staticmethod
    def delete_investigation_storage(investigation_id: str) -> int:
        """
        Delete all physical files for an investigation (case deletion lifecycle).
        Returns the count of files deleted. Safe if directory does not exist.
        """
        safe_inv_id = ValidationService.sanitize_filename(investigation_id)
        inv_dir = settings.UPLOAD_STORAGE_DIR / safe_inv_id
        if not inv_dir.exists():
            return 0
        file_count = sum(1 for f in inv_dir.iterdir() if f.is_file())
        shutil.rmtree(inv_dir, ignore_errors=True)
        return file_count
