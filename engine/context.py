"""Build the read-only expression environment handed to policy rules."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from engine.policies import build_sql_env


def build_rule_env(
    *,
    args: Mapping[str, Any],
    tool: str,
    agent: Mapping[str, Any] | None,
    user_id: str | None,
    request: Mapping[str, Any] | None,
    data_classification: str = "internal",
) -> dict[str, Any]:
    return {
        "args": args,
        "sql": build_sql_env(args),
        "tool": tool,
        "agent": dict(agent or {}),
        "user": {"id": user_id} if user_id is not None else {},
        "user_id": user_id,
        "request": dict(request or {}),
        "data_classification": data_classification,
    }
