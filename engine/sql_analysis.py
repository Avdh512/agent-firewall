"""Real SQL analysis for policy rules, powered by sqlglot."""

from __future__ import annotations

import logging
from functools import lru_cache
from typing import Any

import sqlglot
from sqlglot import exp


class _DropParserWarningWithSQL(logging.Filter):
    """sqlglot's unsupported-syntax warning includes the raw SQL text.

    SQL arguments can contain personal data, so drop that log record; the analysis
    already fails closed (the statement becomes an ``other`` operation and is denied).
    """

    def filter(self, record: logging.LogRecord) -> bool:
        return "contains unsupported syntax" not in record.getMessage()


logging.getLogger("sqlglot").addFilter(_DropParserWarningWithSQL())

# sqlglot expression key -> normalized operation name
_OPERATION_MAP = {
    "select": "select",
    "union": "select",
    "intersect": "select",
    "except": "select",
    "insert": "insert",
    "update": "update",
    "delete": "delete",
    "merge": "merge",
    "create": "create",
    "drop": "drop",
    "alter": "alter",
    "truncate": "truncate",
    "truncate_table": "truncate",
    "truncatetable": "truncate",
    "command": "command",
    "grant": "grant",
    "revoke": "revoke",
    "copy": "copy",
    "load_data": "load",
    "attach": "attach",
    "detach": "detach",
    "transaction": "transaction",
    "commit": "transaction",
    "rollback": "transaction",
}

_READ_ONLY_OPERATIONS = frozenset({"select", "show", "describe", "explain"})


def _invalid(reason: str) -> dict[str, Any]:
    return {
        "valid": False,
        "operation": "unparseable",
        "operations": [],
        "has_where": False,
        "statement_count": 0,
        "tables": [],
        "is_write": True,
        "delete_without_where": False,
        "update_without_where": False,
        "error": reason,
    }


@lru_cache(maxsize=2048)
def _analyze_sql_cached(sql: str) -> dict[str, Any]:
    return _analyze_sql_uncached(sql)


def _analyze_sql_uncached(sql: str) -> dict[str, Any]:
    if not isinstance(sql, str) or not sql.strip():
        return _invalid("empty SQL")
    if len(sql) > 100_000:
        return _invalid("SQL is too long")
    try:
        parsed = sqlglot.parse(sql)
    except Exception as exc:  # sqlglot raises several parse/token errors
        return _invalid(f"parse error: {type(exc).__name__}")

    statements = [statement for statement in parsed if statement is not None]
    if not statements:
        return _invalid("no statement found")
    if len(statements) > 50:
        return _invalid("too many statements")

    operations: list[str] = []
    tables: set[str] = set()
    where_flags: list[bool] = []
    delete_without_where = False
    update_without_where = False

    for statement in statements:
        key = (statement.key or "").lower()
        operation = _OPERATION_MAP.get(key, "other")
        operations.append(operation)

        has_where = statement.args.get("where") is not None
        where_flags.append(has_where)
        if operation == "delete" and not has_where:
            delete_without_where = True
        if operation == "update" and not has_where:
            update_without_where = True

        for table in statement.find_all(exp.Table):
            if table.name:
                tables.add(table.name)

    operation = operations[0] if len(operations) == 1 else "multiple"
    is_write = any(op not in _READ_ONLY_OPERATIONS for op in operations)

    return {
        "valid": True,
        "operation": operation,
        "operations": operations,
        "has_where": bool(where_flags) and all(where_flags),
        "statement_count": len(statements),
        "tables": sorted(tables),
        "is_write": is_write,
        "delete_without_where": delete_without_where,
        "update_without_where": update_without_where,
        "error": None,
    }


def analyze_sql(sql: Any) -> dict[str, Any]:
    """Parse SQL and return structural facts safe for policy expressions.

    ``operation`` is the single statement's operation, or ``"multiple"`` when a
    string contains more than one statement. ``has_where`` is true only when
    every statement has a WHERE clause. Unparseable SQL yields
    ``valid=False`` and ``is_write=True`` so default-deny rules still apply.
    """
    if not isinstance(sql, str):
        return _invalid("SQL is not a string")
    return dict(_analyze_sql_cached(sql))
