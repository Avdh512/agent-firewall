"""Shared state carried through the LangGraph decision workflow."""

from __future__ import annotations

from typing import Any, TypedDict


class FirewallState(TypedDict, total=False):
    # Core state described in the product spec.
    request_id: str
    tenant_id: str
    agent_id: str
    user_id: str | None
    tool: str
    args: dict[str, Any]
    args_hash: str
    matched_rules: list[dict[str, Any]]
    risk: dict[str, Any] | None
    decision: str | None
    approval: dict[str, Any] | None
    result: dict[str, Any] | None

    # Supporting fields used by the workflow, persistence and audit trail.
    status: str
    reason: str
    rule_id: str | None
    policy_version: int | None
    effective_args: dict[str, Any]
    effective_args_hash: str
    approvers: list[str]
    expires_in_seconds: int | None
    needs_risk_judge: bool
    judge_config: dict[str, Any]
    usage_entries: list[dict[str, Any]]
    modifications: list[dict[str, Any]]
    recheck: dict[str, Any] | None
    error: str | None
    idempotency_key: str
    metadata: dict[str, Any]
    execution_skipped: bool
