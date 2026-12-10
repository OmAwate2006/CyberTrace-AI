"""
One-time PostgreSQL setup for CyberTrace AI.

Creates the application role and database named in backend/.env (if they do
not exist yet), then applies all Alembic migrations.

Usage (from the backend folder):
    .venv\\Scripts\\python scripts\\init_db.py

You will be asked for the password of the PostgreSQL superuser ("postgres" by
default, override with --admin-user). It is used only for this connection.
"""

import argparse
import getpass
import subprocess
import sys
from pathlib import Path

import psycopg
from psycopg import sql

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402  (loads and validates .env)


def ensure_role_and_database(admin_user: str, admin_password: str) -> None:
    conninfo = dict(
        host=settings.DB_HOST,
        port=settings.parsed_port,
        user=admin_user,
        password=admin_password,
        dbname="postgres",
        autocommit=True,
    )
    with psycopg.connect(**conninfo) as conn:
        role_exists = conn.execute(
            "SELECT 1 FROM pg_roles WHERE rolname = %s", (settings.DB_USER,)
        ).fetchone()
        if role_exists:
            conn.execute(
                sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
                    sql.Identifier(settings.DB_USER), sql.Literal(settings.DB_PASSWORD)
                )
            )
            print(f"Role '{settings.DB_USER}' exists; password synced with .env.")
        else:
            conn.execute(
                sql.SQL("CREATE ROLE {} WITH LOGIN PASSWORD {}").format(
                    sql.Identifier(settings.DB_USER), sql.Literal(settings.DB_PASSWORD)
                )
            )
            print(f"Created role '{settings.DB_USER}'.")

        db_exists = conn.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s", (settings.DB_NAME,)
        ).fetchone()
        if db_exists:
            print(f"Database '{settings.DB_NAME}' already exists.")
        else:
            conn.execute(
                sql.SQL("CREATE DATABASE {} OWNER {} ENCODING 'UTF8'").format(
                    sql.Identifier(settings.DB_NAME), sql.Identifier(settings.DB_USER)
                )
            )
            print(f"Created database '{settings.DB_NAME}'.")


def run_migrations() -> None:
    print("Applying Alembic migrations...")
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=BACKEND_DIR,
        check=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--admin-user", default="postgres")
    parser.add_argument(
        "--skip-create",
        action="store_true",
        help="Only run migrations (role and database already exist).",
    )
    args = parser.parse_args()

    if not args.skip_create:
        admin_password = getpass.getpass(
            f"Password for PostgreSQL superuser '{args.admin_user}': "
        )
        ensure_role_and_database(args.admin_user, admin_password)
    run_migrations()
    print("Database ready.")


if __name__ == "__main__":
    main()
