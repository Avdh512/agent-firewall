"""A deliberately tiny, sandboxed expression language for policy ``when`` clauses.

No ``eval``/``exec``, no comprehensions, no lambdas, no calls except a small
whitelist of pure helpers, and no attribute access to names starting with ``_``.
Missing values behave as a falsy sentinel: any comparison involving a missing
value is false, so an incomplete argument set cannot accidentally match a rule.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from functools import lru_cache
from typing import Any

MAX_EXPRESSION_LENGTH = 4000
MAX_LITERAL_LENGTH = 2000
MAX_COLLECTION_SIZE = 100

ROOT_NAMES = frozenset(
    {
        "args",
        "sql",
        "tool",
        "agent",
        "user",
        "user_id",
        "request",
        "data_classification",
    }
)
_CONSTANT_NAMES: dict[str, Any] = {"true": True, "false": False, "null": None}


class ExpressionError(ValueError):
    """Raised when an expression is syntactically or structurally invalid."""


class _EvalError(Exception):
    """Internal: a runtime type error. Policy rules treat this as 'did not match'."""


class _Missing:
    __slots__ = ()

    def __bool__(self) -> bool:
        return False

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<missing>"


MISSING = _Missing()


# ---------------------------------------------------------------------------
# Safe helper functions
# ---------------------------------------------------------------------------


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise _EvalError(f"{name} expects a string")
    return value


def _fn_len(value: Any) -> int:
    if isinstance(value, (str, list, tuple, dict, set)):
        return len(value)
    raise _EvalError("len expects a sized value")


def _fn_lower(value: Any) -> str:
    return _require_str(value, "lower").lower()


def _fn_upper(value: Any) -> str:
    return _require_str(value, "upper").upper()


def _fn_startswith(value: Any, prefix: Any) -> bool:
    return _require_str(value, "startswith").startswith(_require_str(prefix, "startswith"))


def _fn_endswith(value: Any, suffix: Any) -> bool:
    return _require_str(value, "endswith").endswith(_require_str(suffix, "endswith"))


def _fn_contains(container: Any, item: Any) -> bool:
    if isinstance(container, (str, list, tuple, dict, set)):
        try:
            return item in container
        except TypeError as exc:
            raise _EvalError("contains received an unhashable value") from exc
    raise _EvalError("contains expects a container")


def _fn_abs(value: Any) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _EvalError("abs expects a number")
    return abs(value)


def _fn_min(*values: Any) -> Any:
    return _minmax(values, minimum=True)


def _fn_max(*values: Any) -> Any:
    return _minmax(values, minimum=False)


def _minmax(values: tuple[Any, ...], *, minimum: bool) -> Any:
    candidates: list[Any] = list(values)
    if len(candidates) == 1 and isinstance(candidates[0], (list, tuple)):
        candidates = list(candidates[0])
    if not candidates:
        raise _EvalError("min/max expects at least one value")
    try:
        return min(candidates) if minimum else max(candidates)
    except TypeError as exc:
        raise _EvalError("min/max values are not comparable") from exc


SAFE_FUNCTIONS: dict[str, Any] = {
    "len": _fn_len,
    "lower": _fn_lower,
    "upper": _fn_upper,
    "startswith": _fn_startswith,
    "endswith": _fn_endswith,
    "contains": _fn_contains,
    "abs": _fn_abs,
    "min": _fn_min,
    "max": _fn_max,
}


# ---------------------------------------------------------------------------
# Parsing and validation
# ---------------------------------------------------------------------------

_ALLOWED_COMPARE_OPS = (
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.Is,
    ast.IsNot,
)
_ALLOWED_BIN_OPS = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod)


def _validate(node: ast.AST) -> None:
    if isinstance(node, ast.Constant):
        value = node.value
        if not isinstance(value, (type(None), bool, int, float, str)):
            raise ExpressionError("only JSON-like literals are allowed")
        if isinstance(value, str) and len(value) > MAX_LITERAL_LENGTH:
            raise ExpressionError("string literal is too long")
        if isinstance(value, (int, float)) and not isinstance(value, bool) and abs(value) > 10**18:
            raise ExpressionError("numeric literal is too large")
        return

    if isinstance(node, ast.Name):
        if node.id not in ROOT_NAMES and node.id not in _CONSTANT_NAMES:
            raise ExpressionError(f"unknown name '{node.id}'")
        return

    if isinstance(node, ast.Attribute):
        if node.attr.startswith("_"):
            raise ExpressionError("attribute names starting with '_' are not allowed")
        _validate(node.value)
        return

    if isinstance(node, ast.Subscript):
        _validate(node.value)
        _validate(node.slice)
        return

    if isinstance(node, ast.Slice):
        for part in (node.lower, node.upper, node.step):
            if part is not None:
                _validate(part)
        return

    if isinstance(node, ast.UnaryOp):
        if not isinstance(node.op, (ast.Not, ast.USub, ast.UAdd)):
            raise ExpressionError("unsupported unary operator")
        _validate(node.operand)
        return

    if isinstance(node, ast.BoolOp):
        if not isinstance(node.op, (ast.And, ast.Or)):
            raise ExpressionError("unsupported boolean operator")
        if len(node.values) > 50:
            raise ExpressionError("too many boolean operands")
        for value in node.values:
            _validate(value)
        return

    if isinstance(node, ast.BinOp):
        if not isinstance(node.op, _ALLOWED_BIN_OPS):
            raise ExpressionError("unsupported arithmetic operator")
        _validate(node.left)
        _validate(node.right)
        return

    if isinstance(node, ast.Compare):
        if len(node.ops) > 10:
            raise ExpressionError("too many chained comparisons")
        if not all(isinstance(op, _ALLOWED_COMPARE_OPS) for op in node.ops):
            raise ExpressionError("unsupported comparison operator")
        _validate(node.left)
        for comparator in node.comparators:
            _validate(comparator)
        return

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        if len(node.elts) > MAX_COLLECTION_SIZE:
            raise ExpressionError("collection literal is too large")
        for elt in node.elts:
            _validate(elt)
        return

    if isinstance(node, ast.Dict):
        if len(node.keys) > MAX_COLLECTION_SIZE:
            raise ExpressionError("dictionary literal is too large")
        for key, value in zip(node.keys, node.values, strict=True):
            if key is None:
                raise ExpressionError("dictionary unpacking is not allowed")
            _validate(key)
            _validate(value)
        return

    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.func.id not in SAFE_FUNCTIONS:
            raise ExpressionError("only whitelisted helper functions may be called")
        if node.keywords:
            raise ExpressionError("keyword arguments are not allowed")
        if len(node.args) > 8:
            raise ExpressionError("too many function arguments")
        for arg in node.args:
            _validate(arg)
        return

    raise ExpressionError(f"unsupported expression element: {type(node).__name__}")


@lru_cache(maxsize=2048)
def _parse_and_validate(expression: str) -> ast.Expression:
    if not isinstance(expression, str):
        raise ExpressionError("expression must be a string")
    if len(expression) > MAX_EXPRESSION_LENGTH:
        raise ExpressionError("expression is too long")
    if not expression.strip():
        raise ExpressionError("expression is empty")
    try:
        tree = ast.parse(expression, mode="eval")
    except SyntaxError as exc:
        raise ExpressionError(f"invalid syntax: {exc.msg}") from exc
    _validate(tree.body)
    return tree


def validate_expression(expression: str) -> str:
    """Validate an expression, raising ExpressionError when it is unsafe."""
    _parse_and_validate(expression)
    return expression


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def _truthy(value: Any) -> bool:
    if value is MISSING:
        return False
    try:
        return bool(value)
    except Exception:  # pragma: no cover - defensive
        return False


def _compare(op: ast.cmpop, left: Any, right: Any) -> bool:
    if left is MISSING or right is MISSING:
        return False
    if isinstance(op, ast.Is):
        return left is right
    if isinstance(op, ast.IsNot):
        return left is not right
    try:
        if isinstance(op, ast.Eq):
            return bool(left == right)
        if isinstance(op, ast.NotEq):
            return bool(left != right)
        if isinstance(op, ast.Lt):
            return bool(left < right)
        if isinstance(op, ast.LtE):
            return bool(left <= right)
        if isinstance(op, ast.Gt):
            return bool(left > right)
        if isinstance(op, ast.GtE):
            return bool(left >= right)
        if isinstance(op, ast.In):
            return bool(left in right)
        if isinstance(op, ast.NotIn):
            return bool(left not in right)
    except TypeError as exc:
        raise _EvalError("incompatible types in comparison") from exc
    raise _EvalError("unsupported comparison")


def _eval(node: ast.AST, env: Mapping[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value

    if isinstance(node, ast.Name):
        if node.id in _CONSTANT_NAMES:
            return _CONSTANT_NAMES[node.id]
        if node.id in env:
            return env[node.id]
        if node.id in ROOT_NAMES:
            return MISSING
        raise _EvalError(f"unknown name '{node.id}'")

    if isinstance(node, ast.Attribute):
        base = _eval(node.value, env)
        if base is MISSING:
            return MISSING
        if isinstance(base, Mapping):
            return base.get(node.attr, MISSING)
        return MISSING

    if isinstance(node, ast.Subscript):
        base = _eval(node.value, env)
        if base is MISSING:
            return MISSING
        key = _eval(node.slice, env)
        if key is MISSING:
            return MISSING
        if isinstance(base, Mapping):
            try:
                return base.get(key, MISSING)
            except TypeError:
                return MISSING
        if isinstance(base, (list, tuple, str)):
            if not isinstance(key, (int, slice)):
                raise _EvalError("sequence index must be an integer or slice")
            try:
                return base[key]
            except (IndexError, TypeError) as exc:
                raise _EvalError("invalid sequence index") from exc
        raise _EvalError("value is not subscriptable")

    if isinstance(node, ast.Slice):
        lower = None if node.lower is None else _eval(node.lower, env)
        upper = None if node.upper is None else _eval(node.upper, env)
        step = None if node.step is None else _eval(node.step, env)
        if MISSING in (lower, upper, step):
            return MISSING
        if any(part is not None and not isinstance(part, int) for part in (lower, upper, step)):
            raise _EvalError("slice bounds must be integers")
        return slice(lower, upper, step)

    if isinstance(node, ast.UnaryOp):
        operand = _eval(node.operand, env)
        if isinstance(node.op, ast.Not):
            return not _truthy(operand)
        if operand is MISSING:
            return MISSING
        if isinstance(operand, bool) or not isinstance(operand, (int, float)):
            raise _EvalError("unary +/- expects a number")
        return -operand if isinstance(node.op, ast.USub) else +operand

    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            result: Any = True
            for value in node.values:
                result = _eval(value, env)
                if not _truthy(result):
                    return result
            return result
        result = False
        for value in node.values:
            result = _eval(value, env)
            if _truthy(result):
                return result
        return result

    if isinstance(node, ast.BinOp):
        left = _eval(node.left, env)
        right = _eval(node.right, env)
        if left is MISSING or right is MISSING:
            return MISSING
        try:
            if isinstance(node.op, ast.Add) and isinstance(left, str) and isinstance(right, str):
                return left + right
            if isinstance(left, bool) or isinstance(right, bool):
                raise _EvalError("boolean arithmetic is not allowed")
            if not isinstance(left, (int, float, str)) or not isinstance(
                right, (int, float, str)
            ):
                raise _EvalError("unsupported arithmetic operands")
            if isinstance(left, str) or isinstance(right, str):
                # Only string concatenation is allowed for strings; everything else is numeric.
                if not (
                    isinstance(node.op, ast.Add)
                    and isinstance(left, str)
                    and isinstance(right, str)
                ):
                    raise _EvalError("unsupported string arithmetic")
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.Div):
                return left / right
            if isinstance(node.op, ast.Mod):
                return left % right
        except _EvalError:
            raise
        except (TypeError, ZeroDivisionError, OverflowError, ValueError) as exc:
            raise _EvalError("arithmetic error") from exc
        raise _EvalError("unsupported arithmetic operator")

    if isinstance(node, ast.Compare):
        left = _eval(node.left, env)
        for op, comparator_node in zip(node.ops, node.comparators, strict=True):
            right = _eval(comparator_node, env)
            if not _compare(op, left, right):
                return False
            left = right
        return True

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        values = [_eval(elt, env) for elt in node.elts]
        if isinstance(node, ast.List):
            return values
        if isinstance(node, ast.Tuple):
            return tuple(values)
        try:
            return set(values)
        except TypeError as exc:
            raise _EvalError("set literal contains an unhashable value") from exc

    if isinstance(node, ast.Dict):
        result_dict: dict[Any, Any] = {}
        for key_node, value_node in zip(node.keys, node.values, strict=True):
            key = _eval(key_node, env)
            value = _eval(value_node, env)
            if key is MISSING:
                raise _EvalError("dictionary key is missing")
            try:
                result_dict[key] = value
            except TypeError as exc:
                raise _EvalError("dictionary key is unhashable") from exc
        return result_dict

    if isinstance(node, ast.Call):
        assert isinstance(node.func, ast.Name)
        func = SAFE_FUNCTIONS[node.func.id]
        args = [_eval(arg, env) for arg in node.args]
        if any(arg is MISSING for arg in args):
            return MISSING
        try:
            return func(*args)
        except _EvalError:
            raise
        except (TypeError, ValueError, OverflowError) as exc:
            raise _EvalError("helper function failed") from exc

    raise _EvalError(f"unsupported expression element: {type(node).__name__}")


def evaluate_condition(expression: str, env: Mapping[str, Any]) -> bool:
    """Evaluate a policy ``when`` expression in a sandboxed interpreter.

    Structural errors raise :class:`ExpressionError`; runtime type errors simply
    make the condition false so a rule never matches by accident.
    """
    tree = _parse_and_validate(expression)
    try:
        return _truthy(_eval(tree.body, env))
    except _EvalError:
        return False
    except RecursionError:
        return False
