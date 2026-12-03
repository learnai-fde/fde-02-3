"""Tests for defense-in-depth read-only SQL execution and table/function allow-lists."""

import sqlite3
import pytest

from fde_02_3.sql_guard import execute_safe_read_only_query, validate_read_only_sql


def _make_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE shipments (id TEXT, status TEXT, weight_kg REAL)")
    conn.execute("CREATE TABLE secret_records (id TEXT, token TEXT)")
    conn.executemany(
        "INSERT INTO shipments VALUES (?, ?, ?)",
        [
            ("s-1", "delivered", 120.0),
            ("s-2", "delayed", 340.5),
            ("s-3", "delivered", 85.0),
        ],
    )
    conn.execute("INSERT INTO secret_records VALUES ('a-1', 'top-secret')")
    conn.commit()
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


def test_quoted_cte_subquery_and_string_literal_queries() -> None:
    conn = _make_db()
    cte_sql = """
    WITH filtered AS (
        SELECT id, status FROM "shipments" WHERE status != ?
    )
    SELECT id FROM [filtered] WHERE id IN (SELECT id FROM `shipments` WHERE weight_kg > ?)
    ORDER BY id
    """
    res = execute_safe_read_only_query(
        conn,
        cte_sql,
        params=("cancelled", 50.0),
        allowed_tables={"shipments"},
        max_rows=10,
    )
    assert [r["id"] for r in res.rows] == ["s-1", "s-2", "s-3"]

    lit_res = execute_safe_read_only_query(
        conn,
        "-- comment mentioning delete or drop\nSELECT 'update; drop' AS note, COUNT(id) AS cnt FROM shipments",
        allowed_tables={"shipments"},
    )
    assert lit_res.row_count == 1
    assert lit_res.rows[0]["note"] == "update; drop"


def test_blocks_attached_database_even_with_allowed_table_name() -> None:
    conn = _make_db()
    conn.execute("ATTACH DATABASE ':memory:' AS archive_db")
    conn.execute("CREATE TABLE archive_db.shipments (id TEXT, status TEXT, weight_kg REAL)")
    conn.execute("INSERT INTO archive_db.shipments VALUES ('arch-1', 'archived', 999.0)")
    conn.commit()

    with pytest.raises(ValueError):
        execute_safe_read_only_query(
            conn,
            "SELECT id FROM archive_db.shipments",
            allowed_tables={"shipments"},
        )


def test_rejects_trailing_content_duplicate_columns_and_unsafe_sql() -> None:
    conn = _make_db()

    with pytest.raises(ValueError):
        validate_read_only_sql("SELECT id FROM shipments; /* trailing comment */")

    with pytest.raises(ValueError):
        execute_safe_read_only_query(
            conn,
            "SELECT id, id FROM shipments",
            allowed_tables={"shipments"},
        )

    for bad_sql in [
        "SELECT id FROM shipments; /* another statement */",
        'SELECT * FROM "secret_records";',
        "SELECT * FROM `secret_records`;",
        "SELECT * FROM [secret_records];",
        "DELETE FROM shipments;",
        "DROP TABLE shipments;",
        "SELECT * FROM shipments; DELETE FROM shipments;",
    ]:
        with pytest.raises(ValueError):
            execute_safe_read_only_query(
                conn,
                bad_sql,
                allowed_tables={"shipments"},
            )

    assert validate_read_only_sql("SELECT id FROM shipments") == "SELECT id FROM shipments"


def test_requires_allowed_tables_and_blocks_disallowed_tables_or_functions() -> None:
    conn = _make_db()

    with pytest.raises(ValueError):
        execute_safe_read_only_query(conn, "SELECT id FROM shipments")

    with pytest.raises(ValueError):
        execute_safe_read_only_query(conn, "SELECT id FROM shipments", allowed_tables=set())

    with pytest.raises(ValueError):
        execute_safe_read_only_query(
            conn,
            "SELECT id FROM shipments",
            allowed_tables={"shipments"},
            max_rows=0,
        )

    with pytest.raises(ValueError):
        execute_safe_read_only_query(
            conn,
            "SELECT sqlite_version() AS ver FROM shipments",
            allowed_tables={"shipments"},
        )
