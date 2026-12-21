"""Pydantic request and response schemas for the public API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ToolCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: str = Field(min_length=1, max_length=200)
    args: dict[str, Any] = Field(default_factory=dict)
    user_id: str | None = Field(default=None, max_length=200)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal["approve", "reject"]
    comment: str | None = Field(default=None, max_length=1000)


class PolicyPublishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    yaml: str = Field(min_length=1)


class PolicySimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    yaml: str = Field(min_length=1)
    since: datetime | None = None
    max_calls: int = Field(default=1000, ge=1, le=5000)


class ToolCallResponse(BaseModel):
    request_id: str
    status: str
    decision: str | None = None
    reason: str | None = None
    rule_id: str | None = None
    policy_version: int | None = None
    matched_rules: list[dict[str, Any]] = Field(default_factory=list)
    risk: dict[str, Any] | None = None
    approval_id: str | None = None
    expires_at: str | None = None
    approvers: list[str] = Field(default_factory=list)
    args_hash: str | None = None
    effective_args_hash: str | None = None
    args_preview: dict[str, Any] | None = None
    effective_args_preview: dict[str, Any] | None = None
    args: dict[str, Any] | None = None
    effective_args: dict[str, Any] | None = None
    result: dict[str, Any] | None = None
    result_preview: dict[str, Any] | None = None
    error: str | None = None
    recheck: dict[str, Any] | None = None
    created_at: str | None = None
    updated_at: str | None = None


class ToolCallSummary(BaseModel):
    request_id: str
    agent_id: str
    user_id: str | None = None
    tool: str
    status: str
    decision: str | None = None
    reason: str | None = None
    rule_id: str | None = None
    policy_version: int | None = None
    approval_id: str | None = None
    args_preview: dict[str, Any] = Field(default_factory=dict)
    effective_args_preview: dict[str, Any] | None = None
    args_hash: str
    effective_args_hash: str | None = None
    result_preview: dict[str, Any] | None = None
    error: str | None = None
    created_at: str
    updated_at: str


class ToolCallListResponse(BaseModel):
    items: list[ToolCallSummary]
    total: int
    limit: int
    offset: int


class ApprovalView(BaseModel):
    approval_id: str
    request_id: str
    status: str
    verdict: str | None = None
    approver_id: str | None = None
    comment: str | None = None
    required_roles: list[str] = Field(default_factory=list)
    allowed: bool | None = None
    reason: str
    rule_id: str | None = None
    policy_version: int | None = None
    args_hash: str
    expires_at: str
    created_at: str
    decided_at: str | None = None
    tool: str | None = None
    agent_id: str | None = None
    user_id: str | None = None
    args_preview: dict[str, Any] | None = None
    effective_args_preview: dict[str, Any] | None = None


class ApprovalListResponse(BaseModel):
    items: list[ApprovalView]
    total: int
    limit: int
    offset: int


class PolicyView(BaseModel):
    policy_id: str
    version: int
    author: str
    active: bool
    body_hash: str
    created_at: str
    activated_at: str
    body: str | None = None


class PolicyListResponse(BaseModel):
    items: list[PolicyView]
    total: int


class SimulatedChange(BaseModel):
    request_id: str
    tool: str
    agent_id: str
    old_decision: str | None = None
    new_decision: str
    old_rule_id: str | None = None
    new_rule_id: str | None = None
    new_reason: str
    direction: str
    judge_required: bool = False
    effective_args_preview: dict[str, Any] | None = None


class SimulationSummary(BaseModel):
    total_calls: int
    evaluated: int
    truncated: bool
    unchanged: int
    changed: int
    to_deny: int
    to_require_approval: int
    to_allow_or_modify: int
    newly_judge_required: int


class SimulationResponse(BaseModel):
    draft_hash: str
    summary: SimulationSummary
    transitions: list[dict[str, Any]]
    changes: list[SimulatedChange]


class AuditEventView(BaseModel):
    id: str
    seq: int
    call_id: str | None = None
    type: str
    payload: dict[str, Any]
    previous_hash: str
    hash: str
    created_at: str


class AuditListResponse(BaseModel):
    items: list[AuditEventView]
    total: int
    limit: int
    offset: int
    order: str


class VerifyAuditResponse(BaseModel):
    valid: bool
    tenant_id: str
    events: int
    events_checked: int
    head_seq: int | None = None
    head_hash: str | None = None
    broken_at_seq: int | None = None
    reason: str | None = None
