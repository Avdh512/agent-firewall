"""Demo tenant seeding: tools, agents, operators, and the starting policy."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from engine.policies import canonical_policy_yaml, load_policy_yaml
from engine.serialization import sha256_text
from engine.timeutil import utcnow
from gateway.audit import append_event
from gateway.db import Agent, Operator, PolicyRecord, Tenant, Tool
from gateway.security import generate_token, hash_token

DEMO_TENANT_ID = "ten_demo"
DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "demo.yaml"

TOKEN_ENV_KEYS = {
    "agent_support": "AGENT_FIREWALL_DEMO_AGENT_SUPPORT_KEY",
    "agent_finance_ops": "AGENT_FIREWALL_DEMO_AGENT_FINANCE_OPS_KEY",
    "operator_admin": "AGENT_FIREWALL_DEMO_OPERATOR_ADMIN_KEY",
    "operator_security": "AGENT_FIREWALL_DEMO_OPERATOR_SECURITY_KEY",
    "operator_finance": "AGENT_FIREWALL_DEMO_OPERATOR_FINANCE_KEY",
    "operator_approver": "AGENT_FIREWALL_DEMO_OPERATOR_APPROVER_KEY",
    "operator_auditor": "AGENT_FIREWALL_DEMO_OPERATOR_AUDITOR_KEY",
}

_EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

TOOL_DEFS: list[dict[str, Any]] = [
    {
        "id": "tool_payments_refund",
        "name": "payments.refund",
        "description": "Issue a refund against an order.",
        "args_schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["amount", "currency", "order_id"],
            "properties": {
                "amount": {"type": "number", "exclusiveMinimum": 0},
                "currency": {"type": "string", "enum": ["INR", "USD", "EUR"]},
                "order_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "reason": {"type": "string", "maxLength": 500},
            },
        },
        "risk_tier": "high",
        "read_only": False,
        "data_classification": "confidential",
        "handler": "payments.refund",
    },
    {
        "id": "tool_db_execute",
        "name": "db.execute",
        "description": "Run a SQL statement against the customer database.",
        "args_schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["sql"],
            "properties": {"sql": {"type": "string", "minLength": 1, "maxLength": 20000}},
        },
        "risk_tier": "critical",
        "read_only": False,
        "data_classification": "confidential",
        "handler": "db.execute",
    },
    {
        "id": "tool_support_send_email",
        "name": "support.send_email",
        "description": "Send an email to a customer.",
        "args_schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["to", "subject", "body"],
            "properties": {
                "to": {
                    "type": "string",
                    "format": "email",
                    "pattern": _EMAIL_PATTERN,
                    "maxLength": 320,
                },
                "subject": {"type": "string", "minLength": 1, "maxLength": 200},
                "body": {"type": "string", "minLength": 1, "maxLength": 5000},
            },
        },
        "risk_tier": "medium",
        "read_only": False,
        "data_classification": "confidential",
        "handler": "support.send_email",
    },
    {
        "id": "tool_support_add_note",
        "name": "support.add_note",
        "description": "Add an internal note to a support ticket.",
        "args_schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["ticket_id", "note", "customer_email"],
            "properties": {
                "ticket_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "note": {"type": "string", "minLength": 1, "maxLength": 2000},
                "customer_email": {"type": "string", "minLength": 3, "maxLength": 320},
            },
        },
        "risk_tier": "low",
        "read_only": False,
        "data_classification": "confidential",
        "handler": "support.add_note",
    },
    {
        "id": "tool_support_lookup_customer",
        "name": "support.lookup_customer",
        "description": "Look up a customer profile by email.",
        "args_schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["email"],
            "properties": {
                "email": {
                    "type": "string",
                    "format": "email",
                    "pattern": _EMAIL_PATTERN,
                    "maxLength": 320,
                }
            },
        },
        "risk_tier": "medium",
        "read_only": True,
        "data_classification": "confidential",
        "handler": "support.lookup_customer",
    },
]

AGENT_DEFS = [
    {
        "id": "agt_support",
        "name": "Support Agent",
        "owner": "Customer Support",
        "token_key": "agent_support",
    },
    {
        "id": "agt_finance_ops",
        "name": "Finance Ops Agent",
        "owner": "Finance Operations",
        "token_key": "agent_finance_ops",
    },
]

OPERATOR_DEFS = [
    {
        "id": "op_admin",
        "name": "Demo Admin",
        "email": "admin@demo.local",
        "role": "admin",
        "token_key": "operator_admin",
    },
    {
        "id": "op_security",
        "name": "Security Engineer",
        "email": "security@demo.local",
        "role": "security_engineer",
        "token_key": "operator_security",
    },
    {
        "id": "op_finance",
        "name": "Finance Lead",
        "email": "finance@demo.local",
        "role": "finance_lead",
        "token_key": "operator_finance",
    },
    {
        "id": "op_approver",
        "name": "Backup Approver",
        "email": "approver@demo.local",
        "role": "approver",
        "token_key": "operator_approver",
    },
    {
        "id": "op_auditor",
        "name": "Auditor",
        "email": "auditor@demo.local",
        "role": "auditor",
        "token_key": "operator_auditor",
    },
]


def seed_demo(
    session_factory: sessionmaker[Session],
    *,
    policy_path: Path | None = None,
) -> dict[str, str]:
    """Create or refresh the demo tenant. Returns freshly generated plaintext keys.

    Safe to run repeatedly in local development: principals are upserted, keys
    are rotated, tools are refreshed, and a policy is installed only when the
    tenant has none (so a published v2 is never silently overwritten).
    """
    tokens: dict[str, str] = {}
    now = utcnow()
    with session_factory() as session:
        tenant = session.get(Tenant, DEMO_TENANT_ID)
        if tenant is None:
            tenant = Tenant(id=DEMO_TENANT_ID, name="Demo Tenant", created_at=now)
            session.add(tenant)
            session.flush()

        for agent_def in AGENT_DEFS:
            token = generate_token("agent")
            tokens[agent_def["token_key"]] = token
            agent = session.get(Agent, agent_def["id"])
            if agent is None:
                session.add(
                    Agent(
                        id=agent_def["id"],
                        tenant_id=DEMO_TENANT_ID,
                        name=agent_def["name"],
                        owner=agent_def["owner"],
                        credential_hash=hash_token(token),
                        status="active",
                        created_at=now,
                    )
                )
            else:
                agent.name = agent_def["name"]
                agent.owner = agent_def["owner"]
                agent.credential_hash = hash_token(token)
                agent.status = "active"

        for operator_def in OPERATOR_DEFS:
            token = generate_token("operator")
            tokens[operator_def["token_key"]] = token
            operator = session.get(Operator, operator_def["id"])
            if operator is None:
                session.add(
                    Operator(
                        id=operator_def["id"],
                        tenant_id=DEMO_TENANT_ID,
                        name=operator_def["name"],
                        email=operator_def["email"],
                        role=operator_def["role"],
                        token_hash=hash_token(token),
                        status="active",
                        created_at=now,
                    )
                )
            else:
                operator.name = operator_def["name"]
                operator.email = operator_def["email"]
                operator.role = operator_def["role"]
                operator.token_hash = hash_token(token)
                operator.status = "active"

        for tool_def in TOOL_DEFS:
            tool = session.scalar(
                select(Tool).where(
                    Tool.tenant_id == DEMO_TENANT_ID, Tool.name == tool_def["name"]
                )
            )
            if tool is None:
                session.add(
                    Tool(
                        id=tool_def["id"],
                        tenant_id=DEMO_TENANT_ID,
                        name=tool_def["name"],
                        description=tool_def["description"],
                        args_schema=tool_def["args_schema"],
                        risk_tier=tool_def["risk_tier"],
                        read_only=tool_def["read_only"],
                        data_classification=tool_def["data_classification"],
                        handler=tool_def["handler"],
                        created_at=now,
                    )
                )
            else:
                tool.description = tool_def["description"]
                tool.args_schema = tool_def["args_schema"]
                tool.risk_tier = tool_def["risk_tier"]
                tool.read_only = tool_def["read_only"]
                tool.data_classification = tool_def["data_classification"]
                tool.handler = tool_def["handler"]

        existing_policy = session.scalar(
            select(PolicyRecord).where(PolicyRecord.tenant_id == DEMO_TENANT_ID).limit(1)
        )
        if existing_policy is None:
            path = policy_path or DEFAULT_POLICY_PATH
            parsed = load_policy_yaml(path.read_text(encoding="utf-8"))
            if parsed.version is not None and parsed.version != 1:
                raise ValueError("Demo policy must omit 'version' or start at version 1")
            body = canonical_policy_yaml(parsed, 1)
            policy = PolicyRecord(
                id="pol_demo_v1",
                tenant_id=DEMO_TENANT_ID,
                version=1,
                body=body,
                author="seed",
                active=True,
                created_at=now,
                activated_at=now,
            )
            session.add(policy)
            session.flush()
            append_event(
                session,
                tenant_id=DEMO_TENANT_ID,
                event_type="policy.published",
                payload={
                    "policy_id": policy.id,
                    "version": 1,
                    "previous_version": None,
                    "author": "seed",
                    "body_hash": sha256_text(body),
                    "rule_count": len(parsed.rules),
                    "rule_ids": [rule.id for rule in parsed.rules],
                },
                call_id=None,
                created_at=now,
            )
        session.commit()
    return tokens


def format_env_demo(tokens: dict[str, str]) -> str:
    lines = [
        "# Generated by scripts/seed_demo.py for local development only.",
        "# Do not commit this file or use these keys in production.",
    ]
    for token_key, env_key in TOKEN_ENV_KEYS.items():
        if token_key in tokens:
            lines.append(f"{env_key}={tokens[token_key]}")
    return "\n".join(lines) + "\n"
