"""Deterministic mock tools for local development, tests and the demo."""

from __future__ import annotations

import hashlib
from typing import Any

from engine.sql_analysis import analyze_sql
from executor.base import ToolExecutor


def _digest(*parts: Any) -> str:
    raw = "|".join(str(part) for part in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def mock_refund(args: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
    order_id = str(args.get("order_id") or "unknown")
    refund_id = "rfnd_" + _digest("payments.refund", idempotency_key, order_id)[:12]
    return {
        "refund_id": refund_id,
        "order_id": order_id,
        "amount": args.get("amount"),
        "currency": args.get("currency"),
        "status": "processed",
    }


def mock_db_execute(args: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
    analysis = analyze_sql(args.get("sql", ""))
    return {
        "executed": True,
        "simulation_id": "sql_" + _digest("db.execute", idempotency_key)[:12],
        "operation": analysis["operation"],
        "operations": analysis["operations"],
        "tables": analysis["tables"],
        "statement_count": analysis["statement_count"],
        "has_where": analysis["has_where"],
    }


def mock_send_email(args: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
    return {
        "message_id": "msg_" + _digest("support.send_email", idempotency_key)[:12],
        "to": args.get("to"),
        "subject": args.get("subject"),
        "status": "sent",
    }


def mock_add_note(args: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
    return {
        "note_id": "note_" + _digest("support.add_note", idempotency_key)[:12],
        "ticket_id": args.get("ticket_id"),
        "customer_email": args.get("customer_email"),
        "note": args.get("note"),
        "status": "added",
    }


def mock_lookup_customer(args: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
    email = str(args.get("email") or "").lower()
    return {
        "customer_id": "cus_" + _digest("lookup", email)[:10],
        "email": args.get("email"),
        "plan": "pro",
        "open_tickets": 2,
    }


DEFAULT_HANDLERS = {
    "payments.refund": mock_refund,
    "db.execute": mock_db_execute,
    "support.send_email": mock_send_email,
    "support.add_note": mock_add_note,
    "support.lookup_customer": mock_lookup_customer,
}


def build_default_executor(*, timeout_seconds: float = 10.0) -> ToolExecutor:
    return ToolExecutor(
        dict(DEFAULT_HANDLERS),
        default_timeout_seconds=timeout_seconds,
        name="agent-firewall-tools",
    )
