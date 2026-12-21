"""Tests for the sandboxed policy expression language."""

from __future__ import annotations

import pytest

from engine.expressions import ExpressionError, evaluate_condition, validate_expression


def env(**overrides):
    base = {
        "args": {"amount": 500, "currency": "INR", "order_id": "ORD-1", "items": [1, 2, 3]},
        "sql": {"valid": True, "operation": "delete", "has_where": False, "tables": ["customers"]},
        "tool": "payments.refund",
        "agent": {"id": "agt_support", "owner": "Support"},
        "user": {"id": "usr_1"},
        "user_id": "usr_1",
        "request": {"id": "req_1", "tenant_id": "ten_demo"},
        "data_classification": "confidential",
    }
    base.update(overrides)
    return base


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("args.amount <= 2000 and args.currency == 'INR'", True),
        ("args.amount <= 2000 and args.currency == 'USD'", False),
        ("args.amount > 2000", False),
        ("args.amount >= 500", True),
        ("args.amount != 500", False),
        ("args.amount < 500", False),
        ("args.amount == 500.0", True),
        ("2000 >= args.amount > 100", True),
        ("args.currency in ['INR', 'USD']", True),
        ("args.currency not in ['USD', 'EUR']", True),
        ("'amount' in args", True),
        ("args['amount'] == 500", True),
        ("args['items'][1] == 2", True),
        ("not (args.amount > 2000)", True),
        ("args.amount > 200 or args.currency == 'USD'", True),
        ("args.amount > 200 and args.currency == 'INR'", True),
        ("(args.amount + 10) * 2 == 1020", True),
        ("args.amount % 2 == 0", True),
        ("args.amount / 2 == 250", True),
        ("-args.amount == -500", True),
        ("lower(args.currency) == 'inr'", True),
        ("upper(args.currency) == 'INR'", True),
        ("startswith(args.currency, 'IN')", True),
        ("endswith(args.currency, 'R')", True),
        ("contains(args.currency, 'N')", True),
        ("len(args.items) == 3", True),
        ("len(args.currency) == 3", True),
        ("abs(-5) == 5", True),
        ("min(args.items) == 1", True),
        ("max(args.items) == 3", True),
        ("min(3, 1, 2) == 1", True),
        ("upper('x') + lower('Y') == 'Xy'", True),
        ("true", True),
        ("false", False),
        ("null is None", True),
        ("args.amount == True", False),
    ],
)
def test_expressions_evaluate(expression: str, expected: bool) -> None:
    assert evaluate_condition(expression, env()) is expected


def test_sql_rule_expression() -> None:
    expression = "sql.operation == 'delete' and not sql.has_where"
    assert evaluate_condition(expression, env()) is True
    assert evaluate_condition(expression, env(sql={"operation": "delete", "has_where": True})) is False
    assert evaluate_condition(expression, env(sql={"operation": "select", "has_where": False})) is False


def test_sql_valid_expression() -> None:
    expression = "sql.valid and sql.operation == 'select'"
    assert evaluate_condition(expression, env(sql={"valid": True, "operation": "select"})) is True
    assert evaluate_condition(expression, env(sql={"valid": False, "operation": "select"})) is False


def test_environment_roots() -> None:
    e = env()
    assert evaluate_condition("tool == 'payments.refund'", e) is True
    assert evaluate_condition("agent.id == 'agt_support'", e) is True
    assert evaluate_condition("agent.owner == 'Support'", e) is True
    assert evaluate_condition("user.id == 'usr_1'", e) is True
    assert evaluate_condition("user_id == 'usr_1'", e) is True
    assert evaluate_condition("request.tenant_id == 'ten_demo'", e) is True
    assert evaluate_condition("data_classification == 'confidential'", e) is True


def test_missing_values_are_falsy_and_comparisons_fail() -> None:
    e = env(args={})
    assert evaluate_condition("args.amount <= 2000", e) is False
    assert evaluate_condition("args.amount > 2000", e) is False
    assert evaluate_condition("args.currency == 'INR'", e) is False
    assert evaluate_condition("args.currency != 'INR'", e) is False
    assert evaluate_condition("args.missing.deep", e) is False
    assert evaluate_condition("len(args.items) > 0", e) is False
    assert evaluate_condition("args.missing is None", e) is False


def test_runtime_type_errors_make_condition_false() -> None:
    e = env(args={"amount": "lots", "items": 5})
    assert evaluate_condition("args.amount > 2000", e) is False
    assert evaluate_condition("len(args.items) > 0", e) is False
    assert evaluate_condition("1 / 0 == 0", e) is False
    assert evaluate_condition("args.amount + 1 > 2", e) is False


@pytest.mark.parametrize(
    "expression",
    [
        "__import__('os').system('echo pwned') == 0",
        "open('secrets.txt')",
        "args.__class__.__mro__",
        "args.__dict__",
        "(lambda: 1)()",
        "[x for x in args]",
        "{x: x for x in args}",
        "args.amount if true else 0",
        "unknown_root.amount",
        "args.amount = 5",
        "args.amount := 5",
        "lower(x=1) == '1'",
        "args.amount | 1",
        "args.amount ** 2",
        "",
        "   ",
        "args.amount >",
        "(",
        "1e999",
        "'" + "a" * 3000 + "'",
        "1 + " + "1 + " * 1500 + "1",
    ],
)
def test_unsafe_or_invalid_expressions_are_rejected(expression: str) -> None:
    with pytest.raises(ExpressionError):
        validate_expression(expression)


def test_evaluate_condition_rejects_unsafe_expression() -> None:
    with pytest.raises(ExpressionError):
        evaluate_condition("__import__('os').system('echo pwned')", env())


def test_validate_expression_returns_input() -> None:
    expression = "args.amount <= 2000 and args.currency == 'INR'"
    assert validate_expression(expression) == expression


def test_boolean_operators_short_circuit_and_return_operands() -> None:
    e = env(args={"a": 0, "b": "fallback"})
    assert evaluate_condition("(args.a or args.b) == 'fallback'", e) is True
    assert evaluate_condition("(args.a and args.b) == 0", e) is True
