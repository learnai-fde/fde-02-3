"""Read-only SQL validation and safe SQLite query execution."""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from fde_02_3.schemas import QueryExecutionResult, _require_non_blank

_FORBIDDEN_KEYWORDS = {
    "insert",
    "update",
    "delete",
    "drop",
    "alter",
    "create",
    "attach",
    "detach",
    "replace",
    "truncate",
    "pragma",
    "vacuum",
    "reindex",
    "savepoint",
    "release",
}


def extract_referenced_tables(sql: str) -> set[str]:
    """Extract lowercase table identifiers following FROM or JOIN clauses."""
    cleaned = re.sub(r"--[^\n]*", " ", sql)
    cleaned = re.sub(r"/\*.*?\*/", " ", cleaned, flags=re.DOTALL)
    matches = re.findall(
        r"\b(?:from|join)\s+([a-zA-Z_][a-zA-Z0-9_]*)",
        cleaned.lower(),
    )
    return set(matches)


def validate_read_only_sql(sql: str, allowed_tables: set[str] | None = None) -> str:
    """Validate that SQL is a single read-only SELECT/WITH query on allowed tables."""
    _require_non_blank(sql, "sql")
    stripped = sql.strip()
    without_trailing_semi = stripped[:-1].strip() if stripped.endswith(";") else stripped
    if ";" in without_trailing_semi:
        raise ValueError("Multiple SQL statements are not allowed")

    lowered = without_trailing_semi.lower()
    tokens = re.findall(r"[a-z_]+", lowered)
    if not tokens:
        raise ValueError("SQL query must contain keywords")

    first_kw = tokens[0]
    if first_kw not in {"select", "with"}:
        raise ValueError(
            f"Only read-only SELECT or WITH queries are allowed, got: {first_kw}"
        )

    for kw in _FORBIDDEN_KEYWORDS:
        if kw in tokens:
            raise ValueError(f"Forbidden SQL keyword detected: {kw}")

    if allowed_tables is not None:
        normalized_allowed = {t.lower() for t in allowed_tables}
        referenced = extract_referenced_tables(without_trailing_semi)
        disallowed = sorted(referenced - normalized_allowed)
        if disallowed:
            raise ValueError(f"Query references disallowed tables: {', '.join(disallowed)}")

    return without_trailing_semi


def execute_safe_read_only_query(
    conn: sqlite3.Connection,
    sql: str,
    params: tuple[Any, ...] = (),
    allowed_tables: set[str] | None = None,
    max_rows: int = 100,
) -> QueryExecutionResult:
    """Execute a validated read-only SQLite query with parameterized bindings and row cap."""
    if max_rows < 1:
        raise ValueError("max_rows must be at least 1")

    validated_sql = validate_read_only_sql(sql, allowed_tables=allowed_tables)
    cursor = conn.cursor()
    cursor.execute(validated_sql, params)
    raw_columns = [col[0] for col in (cursor.description or ())]
    fetched = cursor.fetchmany(max_rows + 1)

    truncated = len(fetched) > max_rows
    kept = fetched[:max_rows]
    rows = [dict(zip(raw_columns, row)) for row in kept]

    return QueryExecutionResult(
        sql=validated_sql,
        row_count=len(rows),
        columns=raw_columns,
        rows=rows,
        truncated=truncated,
    )
