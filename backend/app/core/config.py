"""
Application Configuration Module for CyberTrace AI.
Loads database and application settings from the environment (.env).
"""

import os
from pathlib import Path
from dotenv import load_dotenv
from sqlalchemy.engine import URL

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

    # PostgreSQL Database Credentials
    DB_HOST: str = os.getenv("DB_HOST", "localhost")
    DB_PORT: str = os.getenv("DB_PORT", "5432")
    DB_NAME: str = os.getenv("DB_NAME", "")
    DB_USER: str = os.getenv("DB_USER", "")
    DB_PASSWORD: str = os.getenv("DB_PASSWORD", "")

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

    def __init__(self) -> None:
        self._validate()
        # Ensure upload storage directory exists
        self.UPLOAD_STORAGE_DIR.mkdir(parents=True, exist_ok=True)

    def _validate(self) -> None:
        """Validate that all required database environment variables exist."""
        required_fields = {
            "DB_HOST": self.DB_HOST,
            "DB_PORT": self.DB_PORT,
            "DB_NAME": self.DB_NAME,
            "DB_USER": self.DB_USER,
            "DB_PASSWORD": self.DB_PASSWORD,
        }
        missing = [key for key, val in required_fields.items() if not val]
        if missing:
            raise ValueError(
                f"Missing required database environment variable(s): {', '.join(missing)}. "
                f"Please ensure they are defined in {ENV_PATH}"
            )

        try:
            self.parsed_port = int(self.DB_PORT)
        except ValueError as exc:
            raise ValueError(
                f"DB_PORT must be a valid integer, got '{self.DB_PORT}'"
            ) from exc

    @property
    def database_url(self) -> URL:
        """Construct PostgreSQL connection URL safely using SQLAlchemy URL.create()."""
        return URL.create(
            drivername="postgresql+psycopg",
            username=self.DB_USER,
            password=self.DB_PASSWORD,
            host=self.DB_HOST,
            port=self.parsed_port,
            database=self.DB_NAME,
        )


settings = Settings()
