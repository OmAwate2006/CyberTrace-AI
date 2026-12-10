"""
Read-only database browser: lists every table with its row count and returns
rows as plain columns + values, for the "Database" page in the frontend.
"""

from datetime import datetime
from decimal import Decimal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import Base, get_db

router = APIRouter(prefix="/api/database", tags=["Database Browser"])


def _plain(value):
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    return value


@router.get("/tables", summary="List tables with row counts")
def list_tables(db: Session = Depends(get_db)):
    return [
        {
            "name": name,
            "rows": db.scalar(select(func.count()).select_from(table)) or 0,
            "columns": [c.name for c in table.columns],
        }
        for name, table in sorted(Base.metadata.tables.items())
    ]


@router.get("/tables/{table_name}", summary="Rows of one table")
def get_table_rows(
    table_name: str,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    table = Base.metadata.tables.get(table_name)
    if table is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Unknown table '{table_name}'.")
    pk = list(table.primary_key.columns)
    stmt = select(table).order_by(*(c.desc() for c in pk)).limit(limit).offset(offset)
    rows = db.execute(stmt).mappings().all()
    return {
        "name": table_name,
        "total": db.scalar(select(func.count()).select_from(table)) or 0,
        "columns": [c.name for c in table.columns],
        "rows": [{k: _plain(v) for k, v in row.items()} for row in rows],
        "limit": limit,
        "offset": offset,
    }
