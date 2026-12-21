"""Authentication for agents and operators.

Agents present ``af_agent_…`` keys (hashed at rest). Operators present
``af_op_…`` bearer tokens, which are a local-development stand-in for OIDC
sessions. Every lookup is a SHA-256 hash match plus an active-status check.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from fastapi import Depends, Request
from sqlalchemy import select

from gateway.db import Agent, Operator
from gateway.errors import ApiError
from gateway.security import (
    AGENT_TOKEN_PREFIX,
    OPERATOR_TOKEN_PREFIX,
    hash_token,
)

POLICY_ROLES = ("admin", "security_engineer")
AUDIT_ROLES = ("admin", "auditor")


@dataclass(frozen=True)
class Principal:
    kind: Literal["agent", "operator"]
    id: str
    tenant_id: str
    name: str
    role: str

    @property
    def is_operator(self) -> bool:
        return self.kind == "operator"

    @property
    def is_agent(self) -> bool:
        return self.kind == "agent"


def _extract_token(request: Request) -> str:
    api_key = request.headers.get("x-api-key")
    if api_key:
        return api_key.strip()
    authorization = request.headers.get("authorization")
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            return value.strip()
    raise ApiError(
        401,
        "unauthenticated",
        "Missing API key or bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )


def authenticate_token(request: Request, token: str) -> Principal:
    if not token or len(token) > 512:
        raise ApiError(401, "invalid_credentials", "Invalid credentials")
    session_factory = request.app.state.session_factory
    token_hash = hash_token(token)
    with session_factory() as session:
        if token.startswith(AGENT_TOKEN_PREFIX):
            agent = session.scalar(select(Agent).where(Agent.credential_hash == token_hash))
            if agent is None or agent.status != "active":
                raise ApiError(401, "invalid_credentials", "Invalid or inactive agent credentials")
            return Principal(
                kind="agent",
                id=agent.id,
                tenant_id=agent.tenant_id,
                name=agent.name,
                role="agent",
            )
        if token.startswith(OPERATOR_TOKEN_PREFIX):
            operator = session.scalar(select(Operator).where(Operator.token_hash == token_hash))
            if operator is None or operator.status != "active":
                raise ApiError(
                    401, "invalid_credentials", "Invalid or inactive operator credentials"
                )
            return Principal(
                kind="operator",
                id=operator.id,
                tenant_id=operator.tenant_id,
                name=operator.name,
                role=operator.role,
            )
    raise ApiError(401, "invalid_credentials", "Invalid credentials")


def get_principal(request: Request) -> Principal:
    return authenticate_token(request, _extract_token(request))


def require_operator(*roles: str) -> Callable[..., Principal]:
    allowed = tuple(roles)

    def dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if principal.kind != "operator":
            raise ApiError(403, "forbidden", "Operator credentials are required")
        if allowed and principal.role not in allowed:
            raise ApiError(
                403,
                "forbidden",
                f"This action requires one of these roles: {', '.join(allowed)}",
            )
        return principal

    return dependency


def require_agent(principal: Principal = Depends(get_principal)) -> Principal:
    if principal.kind != "agent":
        raise ApiError(403, "forbidden", "An agent API key is required to submit tool calls")
    return principal
