"""
Application Configuration Module for CyberTrace AI.
Loads application settings from the environment (optional backend/.env).
"""

import json
import os
from pathlib import Path
from dotenv import load_dotenv

# Resolve backend root directory and load .env file
BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
ENV_PATH = BACKEND_DIR / ".env"

# Load environment variables from .env
load_dotenv(dotenv_path=ENV_PATH)


class Settings:
    """Application and database configuration settings."""

    # Application Metadata
    PROJECT_NAME: str = "AI-Powered Cyber Attack Investigation System"
    VERSION: str = "1.0.0"

    # Database: a single SQLite file inside the backend folder (no password needed).
    # Override with DATABASE_URL in .env to use another database.
    DATABASE_FILE: Path = Path(os.getenv("DATABASE_FILE", str(BACKEND_DIR / "cybertrace.db")))
    DATABASE_URL: str = os.getenv("DATABASE_URL", "")

    # Security Log Upload Configuration
    MAX_UPLOAD_SIZE_BYTES: int = int(
        os.getenv("MAX_UPLOAD_SIZE_BYTES", str(10 * 1024 * 1024))
    )  # 10 MB default
    UPLOAD_STORAGE_DIR: Path = Path(
        os.getenv("UPLOAD_STORAGE_DIR", str(BACKEND_DIR / "storage" / "uploads"))
    )
    ALLOWED_FILE_EXTENSIONS: set[str] = {".csv", ".json", ".log", ".syslog", ".txt"}
    ALLOWED_FORMATS: set[str] = {"CSV", "JSON", "SYSLOG"}
    ALLOWED_LOG_SOURCES: set[str] = {
        "SIEM_CSV",
        "SYSLOG",
        "AUTH_LOG",
        "FIREWALL",
        "EDR",
    }

    # CORS Configuration for Frontend Integration
    CORS_ORIGINS: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:3000",
        ).split(",")
        if origin.strip()
    ]

    # Optional asset inventory: JSON object mapping internal IP -> hostname,
    # e.g. {"10.0.1.15": "PC-01"}. Lets logs that only carry an IP resolve to a
    # named host. Leave the file out to rely solely on hostnames found in logs.
    ASSET_INVENTORY_FILE: Path = Path(
        os.getenv("ASSET_INVENTORY_FILE", str(BACKEND_DIR / "asset_inventory.json"))
    )

    def __init__(self) -> None:
        self.KNOWN_ASSET_IPS: dict[str, str] = self._load_asset_inventory()
        # Ensure upload storage directory exists
        self.UPLOAD_STORAGE_DIR.mkdir(parents=True, exist_ok=True)

    def _load_asset_inventory(self) -> dict[str, str]:
        if not self.ASSET_INVENTORY_FILE.is_file():
            return {}
        try:
            data = json.loads(self.ASSET_INVENTORY_FILE.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"Could not read asset inventory {self.ASSET_INVENTORY_FILE}: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise ValueError("Asset inventory must be a JSON object of ip -> hostname.")
        return {str(ip).strip(): str(host).strip().upper() for ip, host in data.items()}

    @property
    def database_url(self) -> str:
        if self.DATABASE_URL:
            return self.DATABASE_URL
        return f"sqlite:///{self.DATABASE_FILE.resolve().as_posix()}"


settings = Settings()
