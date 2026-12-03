"""Defense-in-depth read-only SQL validation and safe SQLite query execution."""

from __future__ import annotations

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

_ALLOWED_SQL_FUNCTIONS = {
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "total",
    "coalesce",
    "ifnull",
    "nullif",
    "abs",
    "round",
    "lower",
    "upper",
    "trim",
    "ltrim",
    "rtrim",
    "length",
    "substr",
    "substring",
}


def _scan_sql_outside_literals_and_comments(sql: str) -> tuple[list[str], int, bool]:
    """Return SQL keywords outside strings, quoted identifiers, and comments."""
    tokens: list[str] = []
    semicolons = 0
    last_significant_is_semicolon = False
    i = 0
    n = len(sql)
    word_buf: list[str] = []

    def _flush_word() -> None:
        if word_buf:
            tokens.append("".join(word_buf).lower())
            word_buf.clear()

    while i < n:
        ch = sql[i]
        if ch.isspace():
            _flush_word()
            i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            _flush_word()
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            _flush_word()
            close = sql.find("*/", i + 2)
            if close == -1:
                raise ValueError("Unterminated SQL block comment")
            i = close + 2
            continue
        if ch in {"'", '"', "`", "["}:
            _flush_word()
            closing = "]" if ch == "[" else ch
            i += 1
            while i < n:
                if sql[i] == closing:
                    if closing != "]" and i + 1 < n and sql[i + 1] == closing:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise ValueError("Unterminated SQL string or quoted identifier")
            last_significant_is_semicolon = False
            continue
        if ch == ";":
            _flush_word()
            semicolons += 1
            last_significant_is_semicolon = True
            i += 1
            continue
        if ch.isalnum() or ch == "_":
            word_buf.append(ch)
            last_significant_is_semicolon = False
        else:
            _flush_word()
            last_significant_is_semicolon = False
        i += 1

    _flush_word()
    return tokens, semicolons, last_significant_is_semicolon


def validate_read_only_sql(sql: str) -> str:
    """Preliminary read-only SQL check ignoring string literals, identifiers, and comments."""
    _require_non_blank(sql, "sql")
    stripped = sql.strip()
    tokens, semicolons, trailing_semicolon = _scan_sql_outside_literals_and_comments(stripped)
    if semicolons > 1 or (semicolons == 1 and not trailing_semicolon):
        raise ValueError("Multiple SQL statements are not allowed")
    without_trailing_semi = stripped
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

    return without_trailing_semi.strip()


def execute_safe_read_only_query(
    conn: sqlite3.Connection,
    sql: str,
    params: tuple[Any, ...] = (),
    allowed_tables: set[str] | None = None,
    max_rows: int = 100,
) -> QueryExecutionResult:
    """Execute a read-only SQLite query using PRAGMA query_only and set_authorizer."""
    if max_rows < 1:
        raise ValueError("max_rows must be at least 1")
    if allowed_tables is None or len(allowed_tables) == 0:
        raise ValueError("allowed_tables must be a non-empty set of table names")

    normalized_allowed: set[str] = set()
    for tbl in allowed_tables:
        _require_non_blank(tbl, "allowed_tables entry")
        normalized_allowed.add(tbl.strip().lower())

    validated_sql = validate_read_only_sql(sql)
    blocked_tables: list[str] = []
    blocked_functions: list[str] = []

    def _authorizer(
        action_code: int,
        arg1: str | None,
        arg2: str | None,
        db_name: str | None,
        _trigger_name: str | None,
    ) -> int:
        if action_code == sqlite3.SQLITE_READ:
            table_name = (arg1 or "").lower()
            schema_name = (db_name or "").lower()
            disallowed_db = db_name is not None and schema_name != "main"
            if disallowed_db or table_name not in normalized_allowed:
                label = (
                    f"{schema_name}.{table_name}"
                    if (disallowed_db and table_name)
                    else table_name
                )
                if label and label not in blocked_tables:
                    blocked_tables.append(label)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        if action_code == sqlite3.SQLITE_FUNCTION:
            fn_name = (arg2 or "").lower()
            if fn_name not in _ALLOWED_SQL_FUNCTIONS:
                if fn_name not in blocked_functions:
                    blocked_functions.append(fn_name)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        if action_code == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    conn.execute("PRAGMA query_only = ON")
    conn.set_authorizer(_authorizer)
    try:
        cursor = conn.cursor()
        cursor.execute(validated_sql, params)
        raw_columns = [col[0] for col in (cursor.description or ())]
        fetched = cursor.fetchmany(max_rows + 1)
    except sqlite3.DatabaseError as exc:
        if blocked_tables:
            raise ValueError(
                f"Query references disallowed tables: {', '.join(sorted(blocked_tables))}"
            ) from exc
        if blocked_functions:
            raise ValueError(
                f"Query references disallowed SQL functions: {', '.join(sorted(blocked_functions))}"
            ) from exc
        raise ValueError(f"Blocked or invalid read-only SQL query: {exc}") from exc
    finally:
        conn.set_authorizer(None)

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
