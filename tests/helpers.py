"""Shared test helpers."""

from __future__ import annotations

from typing import Any


def op_headers(tokens: dict[str, str], key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens[key]}"}


def agent_headers(tokens: dict[str, str], key: str = "agent_support") -> dict[str, str]:
    return {"X-API-Key": tokens[key]}


def refund_args(
    amount: float = 500,
    currency: str = "INR",
    order_id: str = "ORD-1",
    **extra: Any,
) -> dict[str, Any]:
    return {"amount": amount, "currency": currency, "order_id": order_id, **extra}


def submit_call(
    client: Any,
    tokens: dict[str, str],
    *,
    tool: str = "payments.refund",
    args: dict[str, Any] | None = None,
    user_id: str | None = "usr_1",
    agent_key: str = "agent_support",
    idempotency_key: str | None = None,
    extra_headers: dict[str, str] | None = None,
):
    headers = dict(agent_headers(tokens, agent_key))
    if extra_headers:
        headers.update(extra_headers)
    body: dict[str, Any] = {"tool": tool, "args": args if args is not None else refund_args()}
    if user_id is not None:
        body["user_id"] = user_id
    if idempotency_key is not None:
        body["idempotency_key"] = idempotency_key
    return client.post("/v1/tool-calls", headers=headers, json=body)


def event_types(events: list[dict[str, Any]]) -> list[str]:
    return [event["type"] for event in events]


def short_expiry_policy(expires_in: str = "1s") -> str:
    """A draft policy (published as v2 by the test API factory) with a short approval expiry."""
    return f"""
default: deny
rules:
  - id: short-approval
    description: "Needs quick approval"
    tool: payments.refund
    when: args.amount > 0 and args.currency == 'INR'
    effect: require_approval
    approvers: [finance_lead]
    expires_in: {expires_in}
"""


def budget_policy(
    *,
    budget_max: float = 1000,
    rate_max: int = 100,
    scope: str = "tenant",
    on_exceed: str = "require_approval",
) -> str:
    """Draft policy for budget/limit tests (published as v2 by the test API factory)."""
    return f"""
default: deny
rules:
  - id: refund-limits
    description: "Refund limits"
    tool: payments.refund
    when: args.currency == 'INR'
    effect: allow
    approvers: [finance_lead]
    expires_in: 1h
    limits:
      rate:
        max: {rate_max}
        window: 1h
        on_exceed: {on_exceed}
        scope: agent
      budget:
        field: args.amount
        max: {budget_max}
        window: 1d
        on_exceed: {on_exceed}
        scope: {scope}
  - id: tiny-refunds
    description: "Tiny refunds"
    tool: payments.refund
    when: args.amount <= 100 and args.currency == 'INR'
    effect: allow
"""
