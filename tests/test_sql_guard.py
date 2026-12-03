"""Tests for read-only SQL validation and safe SQLite query execution."""

import sqlite3
import pytest

from fde_02_3.sql_guard import execute_safe_read_only_query, validate_read_only_sql


def _make_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE shipments (id TEXT, status TEXT, weight_kg REAL)")
    conn.execute("CREATE TABLE audit_secrets (id TEXT, token TEXT)")
    conn.executemany(
        "INSERT INTO shipments VALUES (?, ?, ?)",
        [
            ("s-1", "delivered", 120.0),
            ("s-2", "delayed", 340.5),
            ("s-3", "delivered", 85.0),
        ],
    )
    conn.execute("INSERT INTO audit_secrets VALUES ('a-1', 'top-secret')")
    return conn


def test_execute_safe_read_only_query_with_params_and_truncation() -> None:
    conn = _make_db()
    res = execute_safe_read_only_query(
        conn,
        "SELECT id, status FROM shipments WHERE status = ? ORDER BY id;",
        params=("delivered",),
        allowed_tables={"shipments"},
        max_rows=1,
    )
    assert res.row_count == 1
    assert res.columns == ["id", "status"]
    assert res.rows == [{"id": "s-1", "status": "delivered"}]
    assert res.truncated is True


def test_validate_and_execute_reject_mutations_and_disallowed_tables() -> None:
    conn = _make_db()

    for bad_sql in [
        "DELETE FROM shipments;",
        "DROP TABLE shipments;",
        "SELECT * FROM shipments; DELETE FROM shipments;",
        "SELECT * FROM audit_secrets;",
    ]:
        with pytest.raises(ValueError):
            execute_safe_read_only_query(
                conn,
                bad_sql,
                allowed_tables={"shipments"},
            )

    assert validate_read_only_sql("SELECT id FROM shipments", {"shipments"}) == "SELECT id FROM shipments"
