"""Database-backed usage accounting for rate limits and budgets."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from engine.timeutil import ensure_utc
from gateway.db import RuleUsage


class DatabaseUsageProvider:
    """Counts and sums prior reservations for one tenant inside a time window."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def _conditions(
        self,
        *,
        tenant_id: str,
        rule_id: str,
        agent_id: str | None,
        since: datetime,
        until: datetime,
        exclude_call_id: str | None,
    ) -> list:
        conditions = [
            RuleUsage.tenant_id == tenant_id,
            RuleUsage.rule_id == rule_id,
            RuleUsage.created_at >= ensure_utc(since),
            RuleUsage.created_at <= ensure_utc(until),
        ]
        if agent_id is not None:
            conditions.append(RuleUsage.agent_id == agent_id)
        if exclude_call_id is not None:
            conditions.append(RuleUsage.call_id != exclude_call_id)
        return conditions

    def rate_count(
        self,
        *,
        tenant_id: str,
        rule_id: str,
        agent_id: str | None,
        since: datetime,
        until: datetime,
        exclude_call_id: str | None = None,
    ) -> int:
        conditions = self._conditions(
            tenant_id=tenant_id,
            rule_id=rule_id,
            agent_id=agent_id,
            since=since,
            until=until,
            exclude_call_id=exclude_call_id,
        )
        with self._session_factory() as session:
            return int(session.scalar(select(func.count(RuleUsage.id)).where(*conditions)) or 0)

    def budget_sum(
        self,
        *,
        tenant_id: str,
        rule_id: str,
        agent_id: str | None,
        since: datetime,
        until: datetime,
        exclude_call_id: str | None = None,
    ) -> float:
        conditions = self._conditions(
            tenant_id=tenant_id,
            rule_id=rule_id,
            agent_id=agent_id,
            since=since,
            until=until,
            exclude_call_id=exclude_call_id,
        )
        conditions.append(RuleUsage.amount.is_not(None))
        with self._session_factory() as session:
            value = session.scalar(
                select(func.coalesce(func.sum(RuleUsage.amount), 0.0)).where(*conditions)
            )
            return float(value or 0.0)
