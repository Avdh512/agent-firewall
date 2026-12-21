"""Tests for sqlglot-backed SQL structural analysis."""

from __future__ import annotations

import pytest

from engine.sql_analysis import analyze_sql


@pytest.mark.parametrize(
    ("sql", "operation", "has_where", "is_write", "statements"),
    [
        ("SELECT * FROM customers", "select", False, False, 1),
        ("SELECT * FROM customers WHERE id = 1", "select", True, False, 1),
        ("INSERT INTO logs (id) VALUES (1)", "insert", False, True, 1),
        ("UPDATE customers SET name = 'x' WHERE id = 1", "update", True, True, 1),
        ("DELETE FROM customers WHERE id = 1", "delete", True, True, 1),
        ("DELETE FROM customers", "delete", False, True, 1),
        ("DROP TABLE customers", "drop", False, True, 1),
        ("ALTER TABLE customers ADD COLUMN x INT", "alter", False, True, 1),
        ("CREATE TABLE t (id INT)", "create", False, True, 1),
        ("TRUNCATE TABLE customers", "truncate", False, True, 1),
    ],
)
def test_basic_operations(
    sql: str, operation: str, has_where: bool, is_write: bool, statements: int
) -> None:
    result = analyze_sql(sql)
    assert result["valid"] is True
    assert result["operation"] == operation
    assert result["has_where"] is has_where
    assert result["is_write"] is is_write
    assert result["statement_count"] == statements


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM customers",
        "DELETE FROM customers -- WHERE id = 1",
        "DELETE FROM customers /* WHERE id = 1 */",
        "WITH doomed AS (SELECT * FROM customers) DELETE FROM customers",
        "DELETE FROM customers RETURNING *",
    ],
)
def test_delete_without_where_is_detected_despite_comments_or_ctes(sql: str) -> None:
    result = analyze_sql(sql)
    assert result["valid"] is True
    assert result["operation"] == "delete"
    assert result["has_where"] is False
    assert result["delete_without_where"] is True


def test_where_in_string_literal_is_still_a_where_clause() -> None:
    result = analyze_sql("DELETE FROM customers WHERE note = 'WHERE id = 1'")
    assert result["has_where"] is True
    assert result["delete_without_where"] is False


def test_update_without_where_is_detected() -> None:
    result = analyze_sql("UPDATE customers SET vip = true")
    assert result["valid"] is True
    assert result["operation"] == "update"
    assert result["has_where"] is False
    assert result["update_without_where"] is True


def test_multi_statement_is_never_a_single_select() -> None:
    result = analyze_sql("SELECT 1; DROP TABLE customers")
    assert result["valid"] is True
    assert result["operation"] == "multiple"
    assert result["operations"] == ["select", "drop"]
    assert result["statement_count"] == 2
    assert result["is_write"] is True


def test_multiple_selects_are_multiple_not_select() -> None:
    result = analyze_sql("SELECT 1; SELECT 2")
    assert result["operation"] == "multiple"
    assert result["statement_count"] == 2
    assert result["is_write"] is False


def test_tables_are_extracted() -> None:
    result = analyze_sql(
        "SELECT c.id FROM customers c JOIN orders o ON o.customer_id = c.id WHERE c.active = true"
    )
    assert result["tables"] == ["customers", "orders"]


@pytest.mark.parametrize("sql", ["SELEC * FROM customers", "DELETE FROM", "", "   ", "-- just a comment"])
def test_invalid_or_empty_sql_is_unparseable_and_write_by_default(sql: str) -> None:
    result = analyze_sql(sql)
    assert result["valid"] is False
    assert result["operation"] == "unparseable"
    assert result["is_write"] is True
    assert result["statement_count"] == 0


def test_non_string_sql_is_invalid() -> None:
    result = analyze_sql(None)
    assert result["valid"] is False
    assert result["is_write"] is True


def test_analyze_sql_returns_a_fresh_copy() -> None:
    first = analyze_sql("SELECT 1")
    first["valid"] = False
    second = analyze_sql("SELECT 1")
    assert second["valid"] is True
